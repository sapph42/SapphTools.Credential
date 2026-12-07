using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Windows.Win32.Security.Credentials;

namespace SapphTools.Credential;

public sealed class Credential : IDisposable, IEquatable<Credential>, IEquatable<SafeMemoryHandle> {
    private const int CREDUIWIN_DO_NOT_PACK_AAD_AUTHORITY = 0x00040000;

    private readonly SemaphoreSlim _gate = new(1, 1);

    private bool _disposedValue;
    private SafeMemoryHandle _credHandle;
    private SafeMemoryHandle? _keyHandle;
    private bool _credentialEncrypted;
    private bool _keyEncrypted;

    private static readonly CREDUIWIN_FLAGS BASIC = (CREDUIWIN_FLAGS)((int)CREDUIWIN_FLAGS.CREDUIWIN_GENERIC | CREDUIWIN_DO_NOT_PACK_AAD_AUTHORITY);

    public CredentialType Type { get; private set; }

    public interface ICredBuffer : IDisposable {
        string? GetUserName(bool withDomain = true);
        SafeMemoryHandle GetPassword();
    }
    private sealed class CredProxy(SafeMemoryHandle handle) : ICredBuffer {
        private readonly SafeMemoryHandle _credHandle = handle;
        private bool _valid = true;
        public SafeMemoryHandle SuppliedPassword = SafeMemoryHandle.Zero;
        private bool disposedValue;

        private void EnsureValid() {
            if (!_valid) {
                throw new ObjectDisposedException(nameof(CredProxy), "Credential is no longer usable.");
            }
        }
        public void Invalidate() => _valid = false;

        public SafeMemoryHandle GetPassword() {
            EnsureValid();
            SuppliedPassword?.Dispose();
            SuppliedPassword = CredApi.UnpackAuthBuffer(_credHandle, true).Password;
            return SuppliedPassword;
        }
        public string? GetUserName(bool withDomain = true) {
            EnsureValid();
            if (_credHandle.IsInvalid) {
                return null;
            }
            CredApi.CredentialPack cred = CredApi.UnpackAuthBuffer(_credHandle, false);
            if (!withDomain) {
                return cred.UserName.ToString();
            } else if (cred.UserName.ToString().Contains('\\')) {
                return cred.UserName.ToString();
            } else {
                return string.Concat(cred.Domain.ToString(), @"\", cred.UserName.ToString());
            }
        }

        private void Dispose(bool disposing) {
            if (!disposedValue) {
                if (disposing) {
                    // TODO: dispose managed state (managed objects)
                }
                SuppliedPassword.Dispose();
                Invalidate();
                disposedValue = true;
            }
        }
        ~CredProxy() {
            Dispose(disposing: false);
        }
        public void Dispose() {
            Dispose(disposing: true);
            GC.SuppressFinalize(this);
        }
    }

    public Credential(IntPtr? callerHandle, string promptText, string? userName = null) {
        try {
            using SafeMemoryHandle prePack = CredApi.PackCredential(userName);
            _credHandle = CredApi.WindowsCredentialsPrompt(promptText, callerHandle, prePack, BASIC);
            EncryptCred();
            _credentialEncrypted = true;
            Type = CredentialType.User;
        } catch {
            if (!_credHandle?.IsInvalid ?? true) {
                _credHandle?.Dispose();
            }
            _credHandle = SafeMemoryHandle.Zero;
        }
    }
    public Credential(ref SafeMemoryHandle handle) {
        SafeMemoryHandle transferred =
            Interlocked.Exchange(ref handle!, null)
            ?? throw new ArgumentNullException(nameof(handle));
        if (transferred.Type == SafeMemoryHandle.MemoryType.CoTaskMem) {
            _credHandle = transferred;
        } else {
            _ = SafeMemoryHandle.MigrateHandle(
                ref transferred,
                out _credHandle,
                SafeMemoryHandle.MemoryType.CoTaskMem
            );
        }
        EncryptCred();
        _credentialEncrypted = true;
    }
    public Credential(string userName, CredentialType type) {
        Type = type;
        using SafeMemoryHandle prePack = type switch {
            CredentialType.SecretOnly => CredApi.PackCredential("N/A"),
            CredentialType.User => CredApi.PackCredential(userName),
            _ => SafeMemoryHandle.Zero
        };
        _credHandle = CredApi.WindowsCredentialsPrompt(string.Empty, null, prePack, BASIC);
        EncryptCred();
        _credentialEncrypted = true;
    }
    public ReadOnlySpan<byte> Decrypt(byte[] encryptedBytes) {
        if (_keyHandle is null || _keyHandle.IsInvalid) {
            return [];
        }
        _gate.Wait();
        try {
            byte[] iv = encryptedBytes[0..16];
            byte[] cryptBytes = encryptedBytes[16..];
            if (_keyHandle is null || _keyHandle.IsInvalid || _keyHandle.IsClosed || _keyHandle == SafeMemoryHandle.Zero) {
                if (!StoreKey(iv)) {
                    throw new CryptographicException("Could not generate key!");
                }
            }
            if (_keyEncrypted) {
                DecryptKey();
            }
            byte[] key = new byte[_keyHandle.Length];
            try {
                _keyHandle.CopyTo(key);
                using Aes aesAlg = Aes.Create();
                aesAlg.IV = iv;
                ICryptoTransform decryptor = aesAlg.CreateDecryptor(key, iv);
                using MemoryStream msDecrypt = new(cryptBytes);
                using CryptoStream csDecrypt = new(msDecrypt, decryptor, CryptoStreamMode.Read);
                using MemoryStream msPlain = new(checked((int)msDecrypt.Length));
                csDecrypt.CopyTo(msPlain);
                if (!msPlain.TryGetBuffer(out ArraySegment<byte> segment)) {
                    throw new InvalidOperationException("Buffer is not publicly exposable.");
                }
                return segment;
            } finally {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(iv);
            }
        } finally {
            EncryptKey();
            _ = _gate.Release();
        }
    }
    public ReadOnlySpan<byte> Encrypt(ReadOnlySpan<byte> clearBytes) {
        if (_credHandle.IsInvalid) {
            return [];
        }
        _gate.Wait();
        byte[] iv = [];
        try {
            using Aes aesAlg = Aes.Create();
            aesAlg.GenerateIV();
            iv = aesAlg.IV;
            if (_keyHandle is null || _keyHandle.IsInvalid || _keyHandle.IsClosed || _keyHandle == SafeMemoryHandle.Zero) {
                if (!StoreKey(iv)) {
                    throw new CryptographicException("Could not generate key!");
                }
            }
            if (_keyEncrypted) {
                DecryptKey();
            }
            byte[] key = new byte[_keyHandle!.Length];
            try {
                _keyHandle.CopyTo(key);

                ICryptoTransform encryptor = aesAlg.CreateEncryptor(key, iv);
                byte[] cryptBytes = new byte[clearBytes.Length + 16];
                iv.CopyTo(cryptBytes);
                using MemoryStream msEncrypt = new();
                using CryptoStream csEncrypt = new(msEncrypt, encryptor, CryptoStreamMode.Write);
                csEncrypt.Write(clearBytes);
                msEncrypt.ToArray().CopyTo(cryptBytes, 16);
                return cryptBytes;
            } finally {
                CryptographicOperations.ZeroMemory(key);
            }
        } finally {
            EncryptKey();
            CryptographicOperations.ZeroMemory(iv);
            _ = _gate.Release();
        }
    }
    [MemberNotNullWhen(true, nameof(_keyHandle))]
    private bool StoreKey(byte[] salt) {
        if (_credHandle.IsInvalid) {
            return false;
        }
        try {
            if (_credentialEncrypted) {
                DecryptCred();
            }
            using CredProxy proxy = new(_credHandle);
            int secretLen = CredApi.GetPassLength(_credHandle);
            int secretLenW = secretLen * sizeof(char);
            char[] chars = new char[secretLen - 1];
            Span<byte> secret = new byte[secretLenW];
            Span<byte> key = [];
            try {
                SafeMemoryHandle pass = proxy.GetPassword();
                pass.CopyTo(secret, secretLenW);
                for (int i = 0; i < chars.Length; i++) {
                    if (secret[i * 2] == 0) {
                        continue;
                    }
                    chars[i] = (char)secret[i * 2];
                }
                CryptographicOperations.ZeroMemory(secret);
                secret = new byte[secretLen - 1];
                for (int i = 0; i < chars.Length; i++) {
                    secret[i] = (byte)chars[i];
                }
                key = Rfc2898DeriveBytes.Pbkdf2(secret, salt, 600_000, HashAlgorithmName.SHA256, 32);
                _keyHandle = SafeMemoryHandle.CreateCoTaskMem((uint)key.Length);
                _keyHandle.CopyFrom(key);
                return true;
            } catch (Exception ex) {
                Debug.WriteLine(ex.Message);
                return false;
            } finally {
                CryptographicOperations.ZeroMemory(secret);
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(chars.AsSpan()));
                CryptographicOperations.ZeroMemory(key);
            }
        } catch (Exception ex) {
            Debug.WriteLine(ex.Message);
            return false;
        } finally {
            EncryptCred();
            EncryptKey();
        }
    }
    private void DecryptCred() {
        if (_credHandle.IsInvalid || !_credentialEncrypted) {
            return;
        }
        try {
            _credHandle.Decrypt();
            _credentialEncrypted = false;
        } catch { }
    }
    private void EncryptCred() {
        if (_credHandle.IsInvalid || _credentialEncrypted) {
            return;
        }
        try {
            _credHandle = _credHandle.Encrypt(true);
            _credentialEncrypted = true;
        } catch { }
    }
    private void DecryptKey() {
        if (_keyHandle is null || _keyHandle.IsInvalid || !_keyEncrypted) {
            return;
        }
        try {
            _keyHandle.Decrypt();
            _keyEncrypted = false;
        } catch { }
    }
    private void EncryptKey() {
        if (_keyHandle is null || _keyHandle.IsInvalid || _keyEncrypted) {
            return;
        }
        try {
            _keyHandle = _keyHandle.Encrypt(true);
            _keyEncrypted = true;
        } catch { }
    }
    public void Dispose(bool disposing) {
        if (!_disposedValue) {
            if (disposing) {
                // dispose managed state (managed objects)
            }
            _credHandle.Dispose();
            _keyHandle?.Dispose();
            _gate.Dispose();
            _disposedValue = true;
        }
    }
    ~Credential() {
        Dispose(disposing: false);
    }
    public void Dispose() {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }
    public bool Equals(Credential? other) => _credHandle.Equals(other?._credHandle);
    public bool Equals(SafeMemoryHandle? other) => _credHandle.Equals(other);
    public override bool Equals(object? obj) => Equals(obj as Credential);
    public override int GetHashCode() => _credHandle.GetHashCode();
}