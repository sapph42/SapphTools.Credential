using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;

namespace SapphTools.Credential;

public class Privacy {
    public PrivacyProtocol Algorithm { get; private set; }
    public required Authentication Auth { get; init; }
    public int PrivacyParametersLength { get; private set; }
    public int KeyLength { get; private set; }
    public Privacy(PrivacyProtocol algo) {
        if (algo == PrivacyProtocol.None) {
            throw new ArgumentException("PrivacyProtocol.None is not valid for object construction.", nameof(algo));
        }
        Algorithm = algo;
        KeyLength = GetNewInstance().MinimumKeyLength;
        PrivacyParametersLength = algo switch {
            PrivacyProtocol.AES128 => PrivacyAES.PrivacyParametersLength,
            PrivacyProtocol.AES192 => PrivacyAES.PrivacyParametersLength,
            PrivacyProtocol.AES256 => PrivacyAES.PrivacyParametersLength,
            _ => throw new UnreachableException()
        };
    }
    [SetsRequiredMembers]
    public Privacy(PrivacyProtocol algo, Authentication auth) : this(algo) {
        Auth = auth;
    }
    public ReadOnlySpan<byte> Decrypt(
            ReadOnlySpan<byte> encryptedData,
            Span<byte> key,
            int engineBoots,
            int engineTime,
            Span<byte> privacyParameters
    ) => GetNewInstance().Decrypt(encryptedData, key, engineBoots, engineTime, privacyParameters);
    public ReadOnlySpan<byte> Encrypt(
            ReadOnlySpan<byte> unencryptedData,
            Span<byte> key,
            int engineBoots,
            int engineTime,
            out byte[] privacyParameters
    ) => GetNewInstance().Encrypt(unencryptedData, key, engineBoots, engineTime, out privacyParameters);
    internal IPrivacyProtocol GetNewInstance() {
        return Algorithm switch {
            PrivacyProtocol.AES128 => new PrivacyAES128(Auth),
            PrivacyProtocol.AES192 => new PrivacyAES192(Auth),
            PrivacyProtocol.AES256 => new PrivacyAES256(Auth),
            PrivacyProtocol.None => throw new NotImplementedException(),
            _ => throw new UnreachableException()
        };
    }
}