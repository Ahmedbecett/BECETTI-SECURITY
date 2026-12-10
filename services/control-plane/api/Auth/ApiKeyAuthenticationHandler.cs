using System.Security.Claims;
using System.Text.Encodings.Web;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Becetti.Security.Api.Auth;

/// <summary>
/// Authenticates an integration with an organization API key ("X-Api-Key: &lt;key&gt;" or
/// "Authorization: ApiKey &lt;key&gt;"). The key is scoped to one tenant and to the scopes
/// "read", "write" and/or "admin".
/// </summary>
public sealed class ApiKeyAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "ApiKey";

    private readonly AppDbContext _db;

    public ApiKeyAuthenticationHandler(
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
        var raw = Request.Headers["X-Api-Key"].ToString();
        if (string.IsNullOrWhiteSpace(raw))
        {
            var header = Request.Headers.Authorization.ToString();
            if (header.StartsWith("ApiKey ", StringComparison.OrdinalIgnoreCase))
                raw = header["ApiKey ".Length..].Trim();
        }

        if (string.IsNullOrWhiteSpace(raw))
            return AuthenticateResult.NoResult();
        if (raw.Length is < 32 or > 256)
            return AuthenticateResult.Fail("The API key is malformed.");

        var hash = TokenService.HashToken(raw);
        var key = await _db.ApiKeys.AsNoTracking()
            .FirstOrDefaultAsync(k => k.KeyHash == hash && k.RevokedAt == null, Context.RequestAborted);
        if (key is null)
            return AuthenticateResult.Fail("The API key is invalid or revoked.");

        var now = DateTimeOffset.UtcNow;
        if (key.LastUsedAt is null || key.LastUsedAt < now.AddMinutes(-5))
        {
            var tracked = await _db.ApiKeys.FirstOrDefaultAsync(k => k.Id == key.Id, Context.RequestAborted);
            if (tracked is not null)
            {
                tracked.LastUsedAt = now;
                await _db.SaveChangesAsync(Context.RequestAborted);
            }
        }

        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, "apikey:" + key.Id),
            new Claim("api_key_org", key.OrganizationId.ToString()),
            new Claim("api_key_scopes", key.Scopes),
            new Claim("api_key_name", key.Name)
        };
        var identity = new ClaimsIdentity(claims, SchemeName);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }
}
