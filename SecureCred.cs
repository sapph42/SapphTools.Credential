using SapphTools.SecureIO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Windows.Win32.Security.Credentials;

namespace SapphTools.Credential;

public sealed class SecureCred : IDisposable, IEquatable<SecureCred>, IEquatable<SafeMemoryHandle> {
    private const int CREDUIWIN_DO_NOT_PACK_AAD_AUTHORITY = 0x00040000;
    private readonly Lock _gate = new();
    private bool _disposedValue;
    private SafeMemoryHandle _credHandle = SafeMemoryHandle.Zero;

    // Version 1 fixes the KDF parameters and lays out version | salt | nonce | ciphertext | tag.
    private const byte PayloadVersion = 1;
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int HeaderSize = 1 + SaltSize + NonceSize;
    private const int KeySize = 32;
    private const int Iterations = 600_000;

    private static readonly CREDUIWIN_FLAGS BASIC = (CREDUIWIN_FLAGS)((int)CREDUIWIN_FLAGS.CREDUIWIN_GENERIC | CREDUIWIN_DO_NOT_PACK_AAD_AUTHORITY);

    public bool IsValid => !_disposedValue && !_credHandle.IsInvalid && !_credHandle.IsClosed;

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
                int domainMark = cred.UserName.IndexOf('\\');
                if (domainMark == -1) {
                    return cred.UserName.ToString();
                }
                domainMark++;
                return cred.UserName[domainMark..].ToString();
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

    public SecureCred(IntPtr? callerHandle, string promptText, string? userName = null) {
        try {
            using SafeMemoryHandle prePack = CredApi.PackCredential(userName);
            _credHandle = CredApi.WindowsCredentialsPrompt(promptText, callerHandle, prePack, BASIC);
            ProtectCredential();
            Type = CredentialType.User;
        } catch {
            if (!_credHandle?.IsInvalid ?? true) {
                _credHandle?.Dispose();
            }
            _credHandle = SafeMemoryHandle.Zero;
        }
    }
    public SecureCred(ref SafeMemoryHandle handle) {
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
        ProtectCredential();
    }
    public SecureCred(string userName, CredentialType type) {
        Type = type;
        using SafeMemoryHandle prePack = type switch {
            CredentialType.SecretOnly => CredApi.PackCredential("N/A"),
            CredentialType.User => CredApi.PackCredential(userName),
            _ => SafeMemoryHandle.Zero
        };
        _credHandle = CredApi.WindowsCredentialsPrompt(string.Empty, null, prePack, BASIC);
        ProtectCredential();
    }

    public Span<byte> Decrypt(byte[] encryptedBytes) {
        ArgumentNullException.ThrowIfNull(encryptedBytes);
        lock (_gate) {
            EnsureUsable();
            ReadOnlySpan<byte> payload = encryptedBytes;
            if (payload.Length < HeaderSize + TagSize || payload[0] != PayloadVersion) {
                throw new CryptographicException("Invalid or unsupported encrypted credential payload.");
            }

            ReadOnlySpan<byte> header = payload[..HeaderSize];
            ReadOnlySpan<byte> ciphertext = payload[HeaderSize..^TagSize];
            byte[] plaintext = new byte[ciphertext.Length];
            Span<byte> key = stackalloc byte[KeySize];
            try {
                DeriveKey(header.Slice(1, SaltSize), key);
                using AesGcm aes = new(key, TagSize);
                aes.Decrypt(header.Slice(1 + SaltSize, NonceSize), ciphertext, payload[^TagSize..], plaintext, header);
                return plaintext;
            } catch {
                CryptographicOperations.ZeroMemory(plaintext);
                throw;
            } finally {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }
    public Span<byte> Encrypt(Span<byte> clearBytes, bool zeroOnEncrypt = false) {
        lock (_gate) {
            EnsureUsable();
            byte[] payload = new byte[checked(HeaderSize + clearBytes.Length + TagSize)];
            Span<byte> header = payload.AsSpan(0, HeaderSize);
            header[0] = PayloadVersion;
            Span<byte> salt = header.Slice(1, SaltSize);
            Span<byte> nonce = header.Slice(1 + SaltSize, NonceSize);
            RandomNumberGenerator.Fill(salt);
            RandomNumberGenerator.Fill(nonce);

            Span<byte> key = stackalloc byte[KeySize];
            try {
                DeriveKey(salt, key);
                using AesGcm aes = new(key, TagSize);
                aes.Encrypt(nonce, clearBytes, payload.AsSpan(HeaderSize, clearBytes.Length), payload.AsSpan(^TagSize), header);
                return payload;
            } finally {
                CryptographicOperations.ZeroMemory(key);
                if (zeroOnEncrypt) {
                    CryptographicOperations.ZeroMemory(clearBytes);
                }
            }
        }
    }
    public string? GetUserName(bool withDomain = true) {
        lock (_gate) {
            EnsureUsable();
            try {
                _credHandle.Decrypt();
                using CredProxy proxy = new(_credHandle);
                return proxy.GetUserName(withDomain);
            } finally {
                ProtectCredential();
            }
        }
    }

    private void EnsureUsable() {
        ObjectDisposedException.ThrowIf(_disposedValue, this);
        if (_credHandle.IsInvalid) {
            throw new CryptographicException("No credential was supplied.");
        }
    }

    private void DeriveKey(ReadOnlySpan<byte> salt, Span<byte> key) {
        _credHandle.Decrypt();
        try {
            using CredProxy proxy = new(_credHandle);
            SafeMemoryHandle password = proxy.GetPassword();
            if (password.Length == 0) {
                throw new CryptographicException("Could not get the credential password length.");
            }

            char[] characters = new char[checked((int)password.Length) / sizeof(char)];
            Span<byte> passwordBytes = MemoryMarshal.AsBytes(characters.AsSpan());
            try {
                password.CopyTo(passwordBytes);
                ReadOnlySpan<char> secret = characters;
                if (secret[^1] == '\0') {
                    secret = secret[..^1];
                }
                Rfc2898DeriveBytes.Pbkdf2(secret, salt, key, Iterations, HashAlgorithmName.SHA256);
            } finally {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        } finally {
            ProtectCredential();
        }
    }

    private void ProtectCredential() {
        if (_credHandle.IsInvalid) {
            return;
        }
        try {
            _credHandle = _credHandle.Encrypt();
        } catch {
            _credHandle.Dispose();
            _credHandle = SafeMemoryHandle.Zero;
            throw;
        }
    }

    public void Dispose(bool disposing) {
        lock (_gate) {
            if (!_disposedValue) {
                _credHandle.Dispose();
                _disposedValue = true;
            }
        }
    }

    ~SecureCred() {
        Dispose(disposing: false);
    }
    public void Dispose() {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }
    public bool Equals(SecureCred? other) => _credHandle.Equals(other?._credHandle);
    public bool Equals(SafeMemoryHandle? other) => _credHandle.Equals(other);
    public override bool Equals(object? obj) => Equals(obj as SecureCred);
    public override int GetHashCode() => _credHandle.GetHashCode();
}