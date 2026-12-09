using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Signs remote commands with an ECDSA P-256 key so that an endpoint only executes instructions
/// that were issued by this server. The private key is supplied through configuration
/// (CommandSigning:Pkcs8PrivateKeyBase64). When it is missing, command creation fails with a
/// clear error instead of issuing unsigned instructions.
/// </summary>
public sealed class CommandSigner
{
    public const string PayloadVersion = "BECETTI-COMMAND-V1";

    private readonly ECDsa? _key;

    public CommandSigner(IConfiguration configuration)
    {
        var raw = configuration["CommandSigning:Pkcs8PrivateKeyBase64"];
        if (string.IsNullOrWhiteSpace(raw))
            return;

        try
        {
            var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(Convert.FromBase64String(raw.Trim()), out _);
            _key = key;
            PublicKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
            // Key id: first 16 hex characters of SHA-256 over the SPKI DER bytes.
            KeyId = Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(PublicKey))).ToLowerInvariant()[..16];
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            throw new InvalidOperationException(
                "CommandSigning:Pkcs8PrivateKeyBase64 is not a valid base64 PKCS#8 ECDSA P-256 private key.", ex);
        }
    }

    public bool IsConfigured => _key is not null;

    public string? PublicKey { get; }

    public string? KeyId { get; }

    /// <summary>
    /// The exact byte string that is signed. The endpoint agent rebuilds it from the fields it
    /// receives, so the format is part of the protocol and must not change without a version bump.
    /// </summary>
    public static string CanonicalPayload(
        Guid id,
        Guid organizationId,
        Guid deviceRecordId,
        string type,
        string? parametersJson,
        DateTimeOffset createdAt,
        DateTimeOffset expiresAt,
        string keyId)
        => string.Join(
            "\n",
            PayloadVersion,
            id.ToString("D"),
            organizationId.ToString("D"),
            deviceRecordId.ToString("D"),
            type,
            parametersJson ?? string.Empty,
            createdAt.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture),
            expiresAt.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture),
            keyId);

    public string Sign(string payload)
    {
        if (_key is null)
            throw new InvalidOperationException("Command signing is not configured.");
        return Convert.ToBase64String(_key.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256));
    }

    /// <summary>Verifies a signature against a base64 SPKI public key. Never throws.</summary>
    public static bool Verify(string payload, string signatureBase64, string publicKeySpkiBase64)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpkiBase64), out _);
            return ecdsa.VerifyData(
                Encoding.UTF8.GetBytes(payload),
                Convert.FromBase64String(signatureBase64),
                HashAlgorithmName.SHA256);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }
}
