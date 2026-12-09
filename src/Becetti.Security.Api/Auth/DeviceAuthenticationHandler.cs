using System.Security.Claims;
using System.Text.Encodings.Web;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Becetti.Security.Api.Auth;

/// <summary>
/// Authenticates an enrolled endpoint with its device credential
/// ("Authorization: Device &lt;token&gt;"). Only the SHA-256 hash is stored, and a credential can be
/// revoked at any time - unlike a JWT, a stolen device token stops working immediately.
/// </summary>
public sealed class DeviceAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "Device";
    public const string DeviceRecordIdClaim = "device_record_id";
    public const string OrganizationIdClaim = "organization_id";

    private readonly AppDbContext _db;

    public DeviceAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        AppDbContext db)
        : base(options, logger, encoder)
    {
        _db = db;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers.Authorization.ToString();
        if (string.IsNullOrWhiteSpace(header) || !header.StartsWith("Device ", StringComparison.OrdinalIgnoreCase))
            return AuthenticateResult.NoResult();

        var raw = header["Device ".Length..].Trim();
        if (raw.Length is < 32 or > 256)
            return AuthenticateResult.Fail("The device credential is malformed.");

        var hash = TokenService.HashToken(raw);
        var credential = await _db.DeviceCredentials.AsNoTracking()
            .FirstOrDefaultAsync(c => c.TokenHash == hash && c.RevokedAt == null, Context.RequestAborted);
        if (credential is null)
            return AuthenticateResult.Fail("The device credential is invalid or revoked.");

        var device = await _db.Devices.AsNoTracking()
            .FirstOrDefaultAsync(d => d.Id == credential.DeviceRecordId, Context.RequestAborted);
        if (device is null)
            return AuthenticateResult.Fail("The device no longer exists.");

        // Record usage at most every five minutes; every agent call would otherwise be a write.
        var now = DateTimeOffset.UtcNow;
        if (credential.LastUsedAt < now.AddMinutes(-5))
        {
            var tracked = await _db.DeviceCredentials.FirstOrDefaultAsync(c => c.Id == credential.Id, Context.RequestAborted);
            if (tracked is not null)
            {
                tracked.LastUsedAt = now;
                await _db.SaveChangesAsync(Context.RequestAborted);
            }
        }

        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, device.Id.ToString()),
            new Claim(DeviceRecordIdClaim, device.Id.ToString()),
            new Claim(OrganizationIdClaim, device.OrganizationId.ToString()),
            new Claim("device_id", device.DeviceId)
        };
        var identity = new ClaimsIdentity(claims, SchemeName);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }
}
