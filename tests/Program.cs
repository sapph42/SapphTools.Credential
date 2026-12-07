using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SapphTools.Credential;

const string password = "journal-Ā";
byte[] firstPayload;
byte[] secondPayload;
byte[] emptyPayload;
using (Credential writer = CreateCredential(password)) {
    firstPayload = writer.Encrypt("first save"u8).ToArray();
    secondPayload = writer.Encrypt("second save"u8).ToArray();
    emptyPayload = writer.Encrypt([]).ToArray();
}

using Credential reader = CreateCredential(password);
Check(reader.Decrypt(secondPayload).SequenceEqual("second save"u8), "Second save did not reopen.");
Check(reader.Decrypt(firstPayload).SequenceEqual("first save"u8), "First save did not reopen.");
Check(reader.Decrypt(emptyPayload).IsEmpty, "An empty payload did not round-trip.");

// These passwords differ only in a UTF-16 high byte.
using Credential wrongPassword = CreateCredential("journal-Ȁ");
ExpectCryptoFailure(() => wrongPassword.Decrypt(firstPayload));

byte[] tampered = (byte[])firstPayload.Clone();
tampered[^1] ^= 1;
ExpectCryptoFailure(() => reader.Decrypt(tampered));
ExpectCryptoFailure(() => reader.Decrypt(firstPayload[..16]));

Console.WriteLine("Credential encryption regression tests passed.");

static void Check(bool condition, string message) {
    if (!condition) {
        throw new InvalidOperationException(message);
    }
}

static void ExpectCryptoFailure(Action decrypt) {
    try {
        decrypt();
    } catch (CryptographicException) {
        return;
    }
    throw new InvalidOperationException("Decryption accepted an invalid payload or password.");
}

static Credential CreateCredential(string password) {
    const int ErrorInsufficientBuffer = 122;
    uint size = 0;
    if (PackCredential(0, "journal", password, IntPtr.Zero, ref size) ||
        Marshal.GetLastWin32Error() != ErrorInsufficientBuffer) {
        throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    SafeMemoryHandle buffer = SafeMemoryHandle.CreateCoTaskMem(size);
    if (!PackCredential(0, "journal", password, buffer.DangerousGetHandle(), ref size)) {
        int error = Marshal.GetLastWin32Error();
        buffer.Dispose();
        throw new Win32Exception(error);
    }
    return new Credential(ref buffer);
}

[DllImport("credui.dll", CharSet = CharSet.Unicode, EntryPoint = "CredPackAuthenticationBufferW",
    ExactSpelling = true, SetLastError = true)]
[return: MarshalAs(UnmanagedType.Bool)]
static extern bool PackCredential(uint flags, string userName, string password, IntPtr buffer, ref uint size);
