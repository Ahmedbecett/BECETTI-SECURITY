using System.Security.Cryptography;
using System.Text;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Endpoint-side verification of remote commands. A command is executed only when its
/// ECDSA P-256 signature matches the server's public key, its key id matches that key, it has
/// not expired and it was not issued far in the future (clock skew).
///
/// The canonical payload format is part of the protocol (BECETTI-COMMAND-V1) and must stay
/// byte-identical to the server's <c>CommandSigner.CanonicalPayload</c>.
/// </summary>
public static class CommandSignatureVerifier
{
    public const string PayloadVersion = "BECETTI-COMMAND-V1";
    private static readonly TimeSpan MaxClockSkew = TimeSpan.FromMinutes(5);

    public static string CanonicalPayload(AgentCommand command) => string.Join(
        "\n",
        PayloadVersion,
        command.Id.ToString("D"),
        command.OrganizationId.ToString("D"),
        command.DeviceRecordId.ToString("D"),
        command.Type,
        command.ParametersJson ?? string.Empty,
        command.CreatedAt.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
        command.ExpiresAt.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture),
        command.KeyId);

    /// <summary>The key id the server derives from a public key: first 16 hex chars of SHA-256(SPKI).</summary>
    public static string KeyIdFor(string publicKeySpkiBase64) =>
        Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(publicKeySpkiBase64))).ToLowerInvariant()[..16];

    public static bool Verify(AgentCommand command, string publicKeySpkiBase64, DateTimeOffset now, out string reason)
    {
        reason = string.Empty;

        if (string.IsNullOrWhiteSpace(command.Signature) || string.IsNullOrWhiteSpace(command.KeyId))
        {
            reason = "The command is not signed.";
            return false;
        }

        if (command.ExpiresAt <= now)
        {
            reason = "The command has expired.";
            return false;
        }

        if (command.CreatedAt > now.Add(MaxClockSkew))
        {
            reason = "The command was issued in the future.";
            return false;
        }

        try
        {
            if (!string.Equals(command.KeyId, KeyIdFor(publicKeySpkiBase64), StringComparison.OrdinalIgnoreCase))
            {
                reason = "The command was signed with an unknown key.";
                return false;
            }

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpkiBase64), out _);
            var valid = ecdsa.VerifyData(
                Encoding.UTF8.GetBytes(CanonicalPayload(command)),
                Convert.FromBase64String(command.Signature),
                HashAlgorithmName.SHA256);
            if (!valid)
                reason = "The command signature is invalid.";
            return valid;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            reason = "The command signature could not be checked: " + ex.Message;
            return false;
        }
    }
}
