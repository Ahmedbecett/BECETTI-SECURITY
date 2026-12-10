using System.Collections.Concurrent;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace Becetti.Security.Api.Services;

public sealed class SsoDiscovery
{
    public string AuthorizationEndpoint { get; init; } = string.Empty;
    public string TokenEndpoint { get; init; } = string.Empty;
    public string Issuer { get; init; } = string.Empty;
    public string JwksUri { get; init; } = string.Empty;
}

/// <summary>Caches the identity provider's discovery document and signing keys for one hour.</summary>
public sealed class SsoDiscoveryCache
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);
    private readonly ConcurrentDictionary<string, (SsoDiscovery Discovery, string Jwks, DateTimeOffset ExpiresAt)> _cache = new();
    private readonly IHttpClientFactory _clients;

    public SsoDiscoveryCache(IHttpClientFactory clients)
    {
        _clients = clients;
    }

    /// <summary>The HTTP client used for every call to the identity provider.</summary>
    public HttpClient CreateClient() => _clients.CreateClient("sso");

    public async Task<(SsoDiscovery Discovery, string Jwks)?> GetAsync(string authority, CancellationToken ct)
    {
        var key = authority.TrimEnd('/');
        if (_cache.TryGetValue(key, out var cached) && cached.ExpiresAt > DateTimeOffset.UtcNow)
            return (cached.Discovery, cached.Jwks);

        var client = _clients.CreateClient("sso");
        string document;
        try
        {
            using var response = await client.GetAsync(key + "/.well-known/openid-configuration", ct);
            if (!response.IsSuccessStatusCode)
                return null;
            document = await response.Content.ReadAsStringAsync(ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return null;
        }

        SsoDiscovery discovery;
        string jwks;
        try
        {
            using var json = JsonDocument.Parse(document);
            var root = json.RootElement;
            discovery = new SsoDiscovery
            {
                AuthorizationEndpoint = root.GetProperty("authorization_endpoint").GetString() ?? string.Empty,
                TokenEndpoint = root.GetProperty("token_endpoint").GetString() ?? string.Empty,
                Issuer = root.GetProperty("issuer").GetString() ?? string.Empty,
                JwksUri = root.GetProperty("jwks_uri").GetString() ?? string.Empty
            };
            if (discovery.AuthorizationEndpoint.Length == 0 || discovery.TokenEndpoint.Length == 0 ||
                discovery.Issuer.Length == 0 || discovery.JwksUri.Length == 0)
                return null;

            using var keysResponse = await client.GetAsync(discovery.JwksUri, ct);
            if (!keysResponse.IsSuccessStatusCode)
                return null;
            jwks = await keysResponse.Content.ReadAsStringAsync(ct);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or HttpRequestException or TaskCanceledException)
        {
            return null;
        }

        _cache[key] = (discovery, jwks, DateTimeOffset.UtcNow.Add(Lifetime));
        return (discovery, jwks);
    }
}

public sealed class SsoStartResult
{
    public int StatusCode { get; init; }
    public string? Error { get; init; }
    public SsoStartResponse? Response { get; init; }
}

public sealed class SsoLoginResult
{
    public int StatusCode { get; init; }
    public string? Error { get; init; }
    public TokenResponse? Tokens { get; init; }
}

/// <summary>
/// OpenID Connect authorization-code flow with PKCE against the configured identity provider
/// (Microsoft Entra ID in practice). The provider is fixed by server configuration; the
/// organization only decides whether it is required and which e-mail domains may join. The ID
/// token's signature, issuer, audience, lifetime and nonce are all validated before an identity
/// is linked to a user, and the one-time login state is stored encrypted and consumed once.
/// </summary>
public sealed class SsoService
{
    public const string ProviderName = "EntraId";
    private static readonly TimeSpan StateLifetime = TimeSpan.FromMinutes(10);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly AppDbContext _db;
    private readonly TokenService _tokens;
    private readonly SecretProtector _protector;
    private readonly PasswordService _passwords;
    private readonly SsoDiscoveryCache _discovery;
    private readonly IConfiguration _configuration;

    public SsoService(
        AppDbContext db,
        TokenService tokens,
        SecretProtector protector,
        PasswordService passwords,
        SsoDiscoveryCache discovery,
        IConfiguration configuration)
    {
        _db = db;
        _tokens = tokens;
        _protector = protector;
        _passwords = passwords;
        _discovery = discovery;
        _configuration = configuration;
    }

    public string? Authority => _configuration["Sso:Authority"];
    public string? ClientId => _configuration["Sso:ClientId"];
    public string? ClientSecret => _configuration["Sso:ClientSecret"];
    public bool IsConfigured => !string.IsNullOrWhiteSpace(Authority) && !string.IsNullOrWhiteSpace(ClientId);

    public async Task<SsoStartResult> StartAsync(Guid organizationId, string redirectUri, CancellationToken ct)
    {
        if (!IsConfigured)
            return new SsoStartResult
            {
                StatusCode = StatusCodes.Status503ServiceUnavailable,
                Error = "Single sign-on is not configured on this server (Sso:Authority, Sso:ClientId)."
            };
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out var redirect) ||
            (redirect.Scheme != Uri.UriSchemeHttps && redirect.Scheme != Uri.UriSchemeHttp))
            return new SsoStartResult { StatusCode = StatusCodes.Status400BadRequest, Error = "The redirect URI must be absolute." };

        var organization = await _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null)
            return new SsoStartResult { StatusCode = StatusCodes.Status404NotFound, Error = "Organization not found." };

        var found = await _discovery.GetAsync(Authority!, ct);
        if (found is null)
            return new SsoStartResult
            {
                StatusCode = StatusCodes.Status502BadGateway,
                Error = "The identity provider's discovery document could not be loaded."
            };

        var state = Base64Url(RandomNumberGenerator.GetBytes(32));
        var nonce = Base64Url(RandomNumberGenerator.GetBytes(32));
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(48));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

        var payload = _protector.IsConfigured
            ? _protector.Protect(JsonSerializer.Serialize(new
            {
                nonce,
                verifier,
                organizationId,
                redirectUri = redirect.ToString()
            }, Json))
            : null;
        if (payload is null)
            return new SsoStartResult
            {
                StatusCode = StatusCodes.Status503ServiceUnavailable,
                Error = "The server master key is not configured, so the login state cannot be stored safely."
            };

        _db.UserTokens.Add(new UserToken
        {
            Purpose = "SsoState",
            TokenHash = TokenService.HashToken(state),
            Payload = payload,
            ExpiresAt = DateTimeOffset.UtcNow.Add(StateLifetime)
        });
        await _db.SaveChangesAsync(ct);

        var query = new StringBuilder();
        query.Append("?client_id=").Append(Uri.EscapeDataString(ClientId!));
        query.Append("&response_type=code");
        query.Append("&response_mode=query");
        query.Append("&redirect_uri=").Append(Uri.EscapeDataString(redirect.ToString()));
        query.Append("&scope=").Append(Uri.EscapeDataString("openid profile email"));
        query.Append("&state=").Append(Uri.EscapeDataString(state));
        query.Append("&nonce=").Append(Uri.EscapeDataString(nonce));
        query.Append("&code_challenge=").Append(Uri.EscapeDataString(challenge));
        query.Append("&code_challenge_method=S256");

        return new SsoStartResult
        {
            StatusCode = StatusCodes.Status200OK,
            Response = new SsoStartResponse
            {
                AuthorizeUrl = found.Value.Discovery.AuthorizationEndpoint + query,
                State = state
            }
        };
    }

    public async Task<SsoLoginResult> CompleteAsync(string code, string state, string? remoteIp, CancellationToken ct)
    {
        if (!IsConfigured)
            return new SsoLoginResult
            {
                StatusCode = StatusCodes.Status503ServiceUnavailable,
                Error = "Single sign-on is not configured on this server."
            };

        var hash = TokenService.HashToken(state.Trim());
        var stored = await _db.UserTokens.FirstOrDefaultAsync(t => t.TokenHash == hash && t.Purpose == "SsoState", ct);
        if (stored is null || stored.ConsumedAt is not null || stored.ExpiresAt <= DateTimeOffset.UtcNow || stored.Payload is null)
            return new SsoLoginResult { StatusCode = StatusCodes.Status401Unauthorized, Error = "The sign-in request is invalid or has expired." };

        // One-time use, whatever happens next.
        stored.ConsumedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        string nonce, verifier, redirectUri;
        Guid organizationId;
        try
        {
            using var payload = JsonDocument.Parse(_protector.Unprotect(stored.Payload));
            var root = payload.RootElement;
            nonce = root.GetProperty("nonce").GetString() ?? string.Empty;
            verifier = root.GetProperty("verifier").GetString() ?? string.Empty;
            redirectUri = root.GetProperty("redirectUri").GetString() ?? string.Empty;
            organizationId = root.GetProperty("organizationId").GetGuid();
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or FormatException or CryptographicException)
        {
            return new SsoLoginResult { StatusCode = StatusCodes.Status401Unauthorized, Error = "The sign-in request could not be read." };
        }

        var found = await _discovery.GetAsync(Authority!, ct);
        if (found is null)
            return new SsoLoginResult
            {
                StatusCode = StatusCodes.Status502BadGateway,
                Error = "The identity provider's discovery document could not be loaded."
            };

        var (discovery, jwks) = found.Value;
        var idToken = await ExchangeCodeAsync(discovery.TokenEndpoint, code, verifier, redirectUri, ct);
        if (idToken is null)
            return new SsoLoginResult { StatusCode = StatusCodes.Status401Unauthorized, Error = "The identity provider rejected the authorization code." };

        ClaimsPrincipal principal;
        try
        {
            var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
            var parameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = discovery.Issuer,
                ValidateAudience = true,
                ValidAudience = ClientId,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromMinutes(2),
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = new JsonWebKeySet(jwks).GetSigningKeys(),
                RequireSignedTokens = true
            };
            principal = handler.ValidateToken(idToken, parameters, out _);
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
        {
            return new SsoLoginResult { StatusCode = StatusCodes.Status401Unauthorized, Error = "The ID token is not valid: " + ex.Message };
        }

        var tokenNonce = principal.FindFirst("nonce")?.Value;
        if (string.IsNullOrEmpty(tokenNonce) || !CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(tokenNonce), Encoding.UTF8.GetBytes(nonce)))
            return new SsoLoginResult { StatusCode = StatusCodes.Status401Unauthorized, Error = "The ID token nonce does not match the sign-in request." };

        var subject = principal.FindFirst("oid")?.Value ?? principal.FindFirst("sub")?.Value;
        var email = (principal.FindFirst("email")?.Value ?? principal.FindFirst("preferred_username")?.Value)?.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(subject) || string.IsNullOrWhiteSpace(email))
            return new SsoLoginResult { StatusCode = StatusCodes.Status403Forbidden, Error = "The identity provider did not return a subject and an e-mail address." };

        return await SignInExternalAsync(ProviderName, subject, email, organizationId,
            string.Equals(_configuration["Sso:AutoProvision"], "true", StringComparison.OrdinalIgnoreCase), remoteIp, ct);
    }

    /// <summary>
    /// Links a verified external identity (OpenID Connect or SAML) to a user in the organization
    /// and issues this API's own tokens. The caller must have verified the provider's assertion
    /// first: nothing here checks a signature, only the organization's own rules.
    /// </summary>
    public async Task<SsoLoginResult> SignInExternalAsync(
        string provider, string subject, string email, Guid organizationId, bool autoProvision, string? remoteIp, CancellationToken ct)
    {
        var organization = await _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null)
            return new SsoLoginResult { StatusCode = StatusCodes.Status404NotFound, Error = "Organization not found." };

        if (!IsDomainAllowed(organization.AllowedEmailDomains, email))
            return new SsoLoginResult
            {
                StatusCode = StatusCodes.Status403Forbidden,
                Error = "This e-mail domain is not allowed to sign in to this organization."
            };

        var identity = await _db.ExternalIdentities
            .FirstOrDefaultAsync(i => i.Provider == provider && i.Subject == subject, ct);
        User? user = identity is null
            ? null
            : await _db.Users.FirstOrDefaultAsync(u => u.Id == identity.UserId, ct);

        if (user is null)
        {
            user = await _db.Users.FirstOrDefaultAsync(u => u.Email == email, ct);
            if (user is null)
            {
                if (!autoProvision)
                    return new SsoLoginResult
                    {
                        StatusCode = StatusCodes.Status403Forbidden,
                        Error = "No account is linked to this identity. Ask an administrator to invite you, or enable Sso:AutoProvision."
                    };

                var role = _configuration["Sso:DefaultRole"] is { Length: > 0 } configured &&
                           new[] { "Viewer", "Analyst", "Admin" }.Contains(configured)
                    ? configured
                    : "Viewer";

                user = new User
                {
                    Email = email,
                    // The account can only be used through the identity provider.
                    PasswordHash = _passwords.Hash(Base64Url(RandomNumberGenerator.GetBytes(32)))
                };
                _db.Users.Add(user);
                _db.OrganizationMemberships.Add(new OrganizationMembership
                {
                    OrganizationId = organizationId,
                    User = user,
                    Role = role,
                    AddedByUserId = organization.CreatedByUserId
                });
            }

            if (identity is null)
            {
                identity = new ExternalIdentity
                {
                    UserId = user.Id,
                    Provider = provider,
                    Subject = subject,
                    Email = email
                };
                _db.ExternalIdentities.Add(identity);
            }
            else
            {
                identity.UserId = user.Id;
                identity.Email = email;
            }

            await _db.SaveChangesAsync(ct);
        }

        var isMember = await _db.OrganizationMemberships.AnyAsync(
            m => m.UserId == user.Id && m.OrganizationId == organizationId, ct);
        if (!isMember)
            return new SsoLoginResult
            {
                StatusCode = StatusCodes.Status403Forbidden,
                Error = "This account is not a member of the organization."
            };

        var (accessToken, expiresAt) = _tokens.CreateAccessToken(user);
        var refreshToken = _tokens.CreateRefreshToken();
        var refreshDays = int.TryParse(_configuration["Jwt:RefreshTokenDays"], out var days) && days > 0 ? days : 30;
        _db.RefreshTokens.Add(new RefreshToken
        {
            UserId = user.Id,
            TokenHash = TokenService.HashToken(refreshToken),
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(refreshDays)
        });
        _db.AuditLogs.Add(new AuditLog
        {
            UserId = user.Id,
            OrganizationId = organizationId,
            Action = "auth.sso.login",
            Detail = $"Signed in through {provider} as {email}",
            IpAddress = remoteIp
        });
        await _db.SaveChangesAsync(ct);

        return new SsoLoginResult
        {
            StatusCode = StatusCodes.Status200OK,
            Tokens = new TokenResponse { AccessToken = accessToken, RefreshToken = refreshToken, ExpiresAt = expiresAt }
        };
    }

    public static bool IsDomainAllowed(string? allowedDomains, string email)
    {
        if (string.IsNullOrWhiteSpace(allowedDomains))
            return true;
        var domain = email.Contains('@') ? email[(email.IndexOf('@') + 1)..] : string.Empty;
        return allowedDomains
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(allowed => string.Equals(allowed.TrimStart('@'), domain, StringComparison.OrdinalIgnoreCase));
    }

    private async Task<string?> ExchangeCodeAsync(
        string tokenEndpoint, string code, string verifier, string redirectUri, CancellationToken ct)
    {
        var form = new Dictionary<string, string>
        {
            ["client_id"] = ClientId!,
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier
        };
        if (!string.IsNullOrWhiteSpace(ClientSecret))
            form["client_secret"] = ClientSecret;

        try
        {
            var client = _discovery.CreateClient();
            using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
            {
                Content = new FormUrlEncodedContent(form)
            };
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var response = await client.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
                return null;

            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            return json.RootElement.TryGetProperty("id_token", out var token) ? token.GetString() : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
