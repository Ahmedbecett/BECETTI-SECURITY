using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// SAML 2.0 single sign-on (service provider). <c>start</c> redirects the browser to the identity
/// provider, the provider posts its response to <c>acs</c> (the assertion consumer service), and
/// the console exchanges the one-time ticket returned by <c>acs</c> for this API's tokens through
/// <c>redeem</c>. The provider is fixed by the server's Saml:* configuration.
/// </summary>
[ApiController]
[Route("api/v1/auth/saml")]
[EnableRateLimiting("auth")]
public sealed class SamlController : ControllerBase
{
    private readonly SamlService _saml;

    public SamlController(SamlService saml)
    {
        _saml = saml;
    }

    /// <summary>Service provider metadata to register with the identity provider.</summary>
    [HttpGet("metadata")]
    [Produces("application/samlmetadata+xml")]
    public IActionResult Metadata()
    {
        var metadata = _saml.Metadata();
        return metadata is null
            ? StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = "SAML single sign-on is not configured on this server." })
            : Content(metadata, "application/samlmetadata+xml");
    }

    /// <summary>Starts a sign-in and returns the provider URL the browser must be sent to.</summary>
    [HttpGet("start")]
    public async Task<ActionResult<SamlStartResponse>> Start(
        [FromQuery] Guid organizationId,
        [FromQuery] string? returnUrl,
        CancellationToken ct)
    {
        var result = await _saml.StartAsync(organizationId, returnUrl, ct);
        return result.Response is null
            ? StatusCode(result.StatusCode, new { error = result.Error })
            : Ok(result.Response);
    }

    /// <summary>
    /// Assertion consumer service (HTTP-POST binding). Answers with a redirect to the console that
    /// carries a one-time ticket; it never returns the API's tokens to the provider's form post.
    /// </summary>
    [HttpPost("acs")]
    public async Task<IActionResult> Acs(
        [FromForm] string? SAMLResponse,
        [FromForm] string? RelayState,
        CancellationToken ct)
    {
        var result = await _saml.CompleteAsync(SAMLResponse, RelayState, ct);
        if (result.Ticket is null || result.ReturnUrl is null)
            return StatusCode(result.StatusCode, new { error = result.Error });

        var separator = result.ReturnUrl.Contains('?') ? "&" : "?";
        return Redirect(result.ReturnUrl + separator + "saml_ticket=" + Uri.EscapeDataString(result.Ticket));
    }

    /// <summary>Exchanges the one-time ticket for this API's tokens.</summary>
    [HttpPost("redeem")]
    public async Task<ActionResult<TokenResponse>> Redeem([FromBody] SamlRedeemRequest request, CancellationToken ct)
    {
        var result = await _saml.RedeemTicketAsync(request.Ticket, HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
        return result.Tokens is null
            ? StatusCode(result.StatusCode, new { error = result.Error })
            : Ok(result.Tokens);
    }
}
