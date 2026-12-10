using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Single sign-on through the identity provider configured on the server (OpenID Connect
/// authorization code with PKCE). The browser is sent to the provider by <c>start</c> and comes
/// back to <c>callback</c> with a code that is exchanged and validated server-side.
/// </summary>
[ApiController]
[Route("api/v1/auth/sso")]
[EnableRateLimiting("auth")]
public sealed class SsoController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly SsoService _sso;
    private readonly SamlService _saml;

    public SsoController(AppDbContext db, SsoService sso, SamlService saml)
    {
        _db = db;
        _sso = sso;
        _saml = saml;
    }

    /// <summary>
    /// The organizations that require single sign-on for an e-mail address, so a sign-in page can
    /// offer the right identity provider. Only names are returned - no members, no settings - and
    /// only organizations that have switched single sign-on on.
    /// </summary>
    [HttpGet("discover")]
    public async Task<ActionResult<SsoDiscoverResponse>> Discover([FromQuery] string? email, CancellationToken ct)
    {
        var address = (email ?? string.Empty).Trim().ToLowerInvariant();
        var at = address.LastIndexOf('@');
        if (address.Length is < 3 or > 256 || at <= 0 || at == address.Length - 1)
            return BadRequest(new { error = "A valid e-mail address is required." });

        var openIdConnect = _sso.IsConfigured;
        var saml = _saml.IsConfigured;
        if (!openIdConnect && !saml)
            return new SsoDiscoverResponse();

        var candidates = await _db.Organizations.AsNoTracking()
            .Where(o => o.SsoRequired)
            .OrderBy(o => o.Name)
            .Take(100)
            .ToListAsync(ct);

        return new SsoDiscoverResponse
        {
            Organizations = candidates
                .Where(o => SsoService.IsDomainAllowed(o.AllowedEmailDomains, address))
                .Take(10)
                .Select(o => new SsoDiscoverOrganization
                {
                    OrganizationId = o.Id,
                    Name = o.Name,
                    OpenIdConnect = openIdConnect,
                    Saml = saml
                })
                .ToList()
        };
    }

    /// <summary>Whether an organization uses single sign-on (no secrets are returned).</summary>
    [HttpGet("status")]
    public async Task<ActionResult<SsoStatusResponse>> Status([FromQuery] Guid organizationId, CancellationToken ct)
    {
        var organization = await _db.Organizations.AsNoTracking()
            .FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null)
            return NotFound();

        return new SsoStatusResponse
        {
            Enabled = _sso.IsConfigured,
            Required = organization.SsoRequired,
            Authority = _sso.IsConfigured ? _sso.Authority : null,
            AllowedEmailDomains = string.IsNullOrWhiteSpace(organization.AllowedEmailDomains)
                ? new List<string>()
                : organization.AllowedEmailDomains.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList()
        };
    }

    [HttpGet("start")]
    public async Task<ActionResult<SsoStartResponse>> Start(
        [FromQuery] Guid organizationId,
        [FromQuery] string? redirectUri,
        CancellationToken ct)
    {
        var redirect = string.IsNullOrWhiteSpace(redirectUri)
            ? $"{Request.Scheme}://{Request.Host}/api/v1/auth/sso/callback"
            : redirectUri;

        var result = await _sso.StartAsync(organizationId, redirect, ct);
        return result.Response is null
            ? StatusCode(result.StatusCode, new { error = result.Error })
            : Ok(result.Response);
    }

    [HttpGet("callback")]
    public Task<ActionResult<TokenResponse>> CallbackGet([FromQuery] string code, [FromQuery] string state, CancellationToken ct) =>
        Callback(new SsoCallbackRequest { Code = code, State = state }, ct);

    [HttpPost("callback")]
    public async Task<ActionResult<TokenResponse>> Callback([FromBody] SsoCallbackRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Code) || string.IsNullOrWhiteSpace(request.State))
            return BadRequest(new { error = "code and state are required." });

        var result = await _sso.CompleteAsync(request.Code, request.State, HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
        return result.Tokens is null
            ? StatusCode(result.StatusCode, new { error = result.Error })
            : Ok(result.Tokens);
    }
}
