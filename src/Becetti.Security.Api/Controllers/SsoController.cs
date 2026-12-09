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

    public SsoController(AppDbContext db, SsoService sso)
    {
        _db = db;
        _sso = sso;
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
