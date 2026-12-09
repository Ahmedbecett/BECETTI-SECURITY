using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Second-factor verification shared by sign-in and by the account-security endpoints: a TOTP
/// code, or a single-use recovery code that is consumed when it is accepted.
/// </summary>
public sealed class AccountSecurityService
{
    private readonly AppDbContext _db;
    private readonly SecretProtector _protector;

    public AccountSecurityService(AppDbContext db, SecretProtector protector)
    {
        _db = db;
        _protector = protector;
    }

    public static string HashRecoveryCode(string code) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code.Trim().ToLowerInvariant()))).ToLowerInvariant();

    /// <summary>
    /// Checks a TOTP code, or consumes a recovery code. Returns false when neither is valid. A
    /// consumed recovery code is removed from the stored list; the caller saves the user.
    /// </summary>
    public async Task<bool> ConsumeSecondFactorAsync(User user, string? code, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(code) || user.MfaSecretCipher is null)
            return false;

        var trimmed = code.Trim();
        try
        {
            if (TotpService.Verify(_protector.Unprotect(user.MfaSecretCipher), trimmed, DateTimeOffset.UtcNow))
                return true;

            if (user.MfaRecoveryCodesCipher is null)
                return false;

            var hashes = JsonSerializer.Deserialize<List<string>>(_protector.Unprotect(user.MfaRecoveryCodesCipher)) ?? new List<string>();
            var candidate = HashRecoveryCode(trimmed);
            var index = hashes.FindIndex(h => CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(h), Encoding.UTF8.GetBytes(candidate)));
            if (index < 0)
                return false;

            hashes.RemoveAt(index);
            user.MfaRecoveryCodesCipher = _protector.Protect(JsonSerializer.Serialize(hashes));
            await _db.SaveChangesAsync(ct);
            return true;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or JsonException or ArgumentException)
        {
            return false;
        }
    }
}
