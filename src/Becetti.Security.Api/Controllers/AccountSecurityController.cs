using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

public sealed class MfaSetupResponse
{
    /// <summary>Base32 secret to enter in the authenticator app if the QR code cannot be scanned.</summary>
    public string Secret { get; set; } = string.Empty;

    public string OtpAuthUri { get; set; } = string.Empty;

    /// <summary>Shown once; each code can be used instead of a TOTP code exactly once.</summary>
    public List<string> RecoveryCodes { get; set; } = new();
}

public sealed class MfaCodeRequest
{
    [Required, MaxLength(32)]
    public string Code { get; set; } = string.Empty;
}

public sealed class ForgotPasswordRequest
{
    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;
}

public sealed class ResetPasswordRequest
{
    [Required, MaxLength(256)]
    public string Token { get; set; } = string.Empty;

    [Required, MinLength(10), MaxLength(128)]
    public string NewPassword { get; set; } = string.Empty;
}

public sealed class VerifyEmailRequest
{
    [Required, MaxLength(256)]
    public string Token { get; set; } = string.Empty;
}

/// <summary>
/// Account security: TOTP multi-factor authentication with recovery codes, password reset and
/// e-mail verification. Every token is single-use, stored only as a SHA-256 hash and expires.
/// </summary>
[ApiController]
[Route("api/v1/auth")]
[EnableRateLimiting("auth")]
public sealed class AccountSecurityController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly PasswordService _passwords;
    private readonly SecretProtector _protector;
    private readonly IEmailSender _email;
    private readonly IConfiguration _configuration;
    private readonly AccountSecurityService _security;

    public AccountSecurityController(
        AppDbContext db,
        PasswordService passwords,
        SecretProtector protector,
        IEmailSender email,
        IConfiguration configuration,
        AccountSecurityService security)
    {
        _db = db;
        _passwords = passwords;
        _protector = protector;
        _email = email;
        _configuration = configuration;
        _security = security;
    }

    // ------------------------------- multi-factor authentication -------------------------------

    [HttpPost("mfa/setup")]
    [Authorize]
    public async Task<ActionResult<MfaSetupResponse>> SetupMfa(CancellationToken ct)
    {
        var user = await GetCurrentUserAsync(ct);
        if (user is null)
            return Unauthorized();
        if (user.MfaEnabled)
            return Conflict(new { error = "Multi-factor authentication is already enabled." });
        if (!_protector.IsConfigured)
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = "The server master key is not configured, so the authenticator secret cannot be stored safely." });

        var secret = TotpService.GenerateSecret();
        var recoveryCodes = Enumerable.Range(0, 10)
            .Select(_ => $"{RandomNumberGenerator.GetInt32(0x10000000, 0x7FFFFFFF):x8}-{RandomNumberGenerator.GetInt32(0x10000000, 0x7FFFFFFF):x8}")
            .ToList();

        user.MfaSecretCipher = _protector.Protect(secret);
        user.MfaRecoveryCodesCipher = _protector.Protect(
            JsonSerializer.Serialize(recoveryCodes.Select(HashRecoveryCode).ToList()));
        await _db.SaveChangesAsync(ct);
        await AuditAsync(user.Id, "auth.mfa.setup", "Authenticator enrolled (pending confirmation)", ct);

        return new MfaSetupResponse
        {
            Secret = secret,
            OtpAuthUri = TotpService.OtpAuthUri(secret, user.Email),
            RecoveryCodes = recoveryCodes
        };
    }

    [HttpPost("mfa/confirm")]
    [Authorize]
    public async Task<IActionResult> ConfirmMfa([FromBody] MfaCodeRequest request, CancellationToken ct)
    {
        var user = await GetCurrentUserAsync(ct);
        if (user is null)
            return Unauthorized();
        if (user.MfaEnabled)
            return Conflict(new { error = "Multi-factor authentication is already enabled." });
        if (user.MfaSecretCipher is null)
            return Conflict(new { error = "Start the enrollment with mfa/setup first." });

        string secret;
        try
        {
            secret = _protector.Unprotect(user.MfaSecretCipher);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return Conflict(new { error = "The stored secret could not be read; start the enrollment again." });
        }

        if (!TotpService.Verify(secret, request.Code, DateTimeOffset.UtcNow))
            return BadRequest(new { error = "The code is not valid for this authenticator." });

        user.MfaEnabled = true;
        await _db.SaveChangesAsync(ct);
        await AuditAsync(user.Id, "auth.mfa.enabled", "Multi-factor authentication enabled", ct);
        return NoContent();
    }

    [HttpPost("mfa/disable")]
    [Authorize]
    public async Task<IActionResult> DisableMfa([FromBody] MfaCodeRequest request, CancellationToken ct)
    {
        var user = await GetCurrentUserAsync(ct);
        if (user is null)
            return Unauthorized();
        if (!user.MfaEnabled)
            return Conflict(new { error = "Multi-factor authentication is not enabled." });

        if (!await _security.ConsumeSecondFactorAsync(user, request.Code, ct))
            return BadRequest(new { error = "The code is not valid." });

        user.MfaEnabled = false;
        user.MfaSecretCipher = null;
        user.MfaRecoveryCodesCipher = null;
        await _db.SaveChangesAsync(ct);
        await AuditAsync(user.Id, "auth.mfa.disabled", "Multi-factor authentication disabled", ct);
        return NoContent();
    }

    // ------------------------------- password reset -------------------------------

    [HttpPost("password/forgot")]
    public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordRequest request, CancellationToken ct)
    {
        if (!_email.IsConfigured || string.IsNullOrWhiteSpace(_configuration["Public:BaseUrl"]))
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = "Password reset e-mail is not configured on this server (Smtp:*, Public:BaseUrl)." });

        var email = request.Email.Trim().ToLowerInvariant();
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == email, ct);
        if (user is not null)
        {
            var raw = NewToken();
            _db.UserTokens.Add(new UserToken
            {
                UserId = user.Id,
                Purpose = "PasswordReset",
                TokenHash = TokenService.HashToken(raw),
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30)
            });
            await _db.SaveChangesAsync(ct);

            var link = $"{_configuration["Public:BaseUrl"]!.TrimEnd('/')}/reset-password?token={Uri.EscapeDataString(raw)}";
            var sent = await _email.SendAsync(user.Email, "BECETTI SECURITY - password reset",
                $"A password reset was requested for this account.\n\n{link}\n\nThe link expires in 30 minutes and can be used once.\n" +
                "If you did not request this, you can ignore this message.", ct);
            await AuditAsync(user.Id, "auth.password.forgot", sent ? "Reset link sent" : "Reset link could not be sent", ct);
        }

        // The same answer whether or not the account exists.
        return Accepted(new { message = "If the account exists, a reset link was sent." });
    }

    [HttpPost("password/reset")]
    public async Task<IActionResult> ResetPassword([FromBody] ResetPasswordRequest request, CancellationToken ct)
    {
        var hash = TokenService.HashToken(request.Token.Trim());
        var token = await _db.UserTokens
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.Purpose == "PasswordReset", ct);
        if (token is null || token.ConsumedAt is not null || token.ExpiresAt <= DateTimeOffset.UtcNow || token.UserId is not Guid userId)
            return BadRequest(new { error = "The reset link is invalid or has expired." });

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
            return BadRequest(new { error = "The reset link is invalid or has expired." });

        token.ConsumedAt = DateTimeOffset.UtcNow;
        user.PasswordHash = _passwords.Hash(request.NewPassword);
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;

        // Every existing session ends: a reset must not leave old refresh tokens usable.
        var sessions = await _db.RefreshTokens
            .Where(r => r.UserId == user.Id && r.RevokedAt == null)
            .ToListAsync(ct);
        foreach (var session in sessions)
            session.RevokedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);
        await AuditAsync(user.Id, "auth.password.reset", "Password reset completed", ct);
        return NoContent();
    }

    // ------------------------------- e-mail verification -------------------------------

    [HttpPost("email/send")]
    [Authorize]
    public async Task<IActionResult> SendVerification(CancellationToken ct)
    {
        var user = await GetCurrentUserAsync(ct);
        if (user is null)
            return Unauthorized();
        if (user.EmailVerified)
            return Conflict(new { error = "The e-mail address is already verified." });
        if (!_email.IsConfigured || string.IsNullOrWhiteSpace(_configuration["Public:BaseUrl"]))
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = "Verification e-mail is not configured on this server (Smtp:*, Public:BaseUrl)." });

        var raw = NewToken();
        _db.UserTokens.Add(new UserToken
        {
            UserId = user.Id,
            Purpose = "EmailVerification",
            TokenHash = TokenService.HashToken(raw),
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(24)
        });
        await _db.SaveChangesAsync(ct);

        var link = $"{_configuration["Public:BaseUrl"]!.TrimEnd('/')}/verify-email?token={Uri.EscapeDataString(raw)}";
        var sent = await _email.SendAsync(user.Email, "BECETTI SECURITY - verify your e-mail",
            $"Confirm this address for your BECETTI SECURITY account.\n\n{link}\n\nThe link expires in 24 hours.", ct);
        await AuditAsync(user.Id, "auth.email.send", sent ? "Verification link sent" : "Verification link could not be sent", ct);
        return sent
            ? Accepted(new { message = "A verification link was sent." })
            : StatusCode(StatusCodes.Status502BadGateway, new { error = "The verification e-mail could not be sent." });
    }

    [HttpPost("email/verify")]
    public async Task<IActionResult> VerifyEmail([FromBody] VerifyEmailRequest request, CancellationToken ct)
    {
        var hash = TokenService.HashToken(request.Token.Trim());
        var token = await _db.UserTokens
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.Purpose == "EmailVerification", ct);
        if (token is null || token.ConsumedAt is not null || token.ExpiresAt <= DateTimeOffset.UtcNow || token.UserId is not Guid userId)
            return BadRequest(new { error = "The verification link is invalid or has expired." });

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
            return BadRequest(new { error = "The verification link is invalid or has expired." });

        token.ConsumedAt = DateTimeOffset.UtcNow;
        user.EmailVerified = true;
        await _db.SaveChangesAsync(ct);
        await AuditAsync(user.Id, "auth.email.verified", "E-mail address verified", ct);
        return NoContent();
    }

    // ------------------------------- shared -------------------------------

    internal static string HashRecoveryCode(string code) => AccountSecurityService.HashRecoveryCode(code);

    private static string NewToken() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private Task<User?> GetCurrentUserAsync(CancellationToken ct)
    {
        var sub = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");
        return Guid.TryParse(sub, out var id) ? _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct) : Task.FromResult<User?>(null);
    }

    private async Task AuditAsync(Guid userId, string action, string detail, CancellationToken ct)
    {
        _db.AuditLogs.Add(new AuditLog
        {
            UserId = userId,
            Action = action,
            Detail = detail,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString()
        });
        await _db.SaveChangesAsync(ct);
    }
}
