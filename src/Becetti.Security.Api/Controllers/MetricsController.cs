using System.Security.Cryptography;
using System.Text;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Prometheus scrape endpoint. It is disabled until a scrape key is configured
/// (<c>Metrics:ApiKey</c>, sent as the X-Metrics-Key header or as a bearer token), so a
/// deployment never exposes operational data by accident.
/// </summary>
[ApiController]
[Route("metrics")]
public sealed class MetricsController : ControllerBase
{
    private readonly IConfiguration _configuration;
    private readonly MetricsRegistry _registry;
    private readonly IServiceScopeFactory _scopes;

    public MetricsController(IConfiguration configuration, MetricsRegistry registry, IServiceScopeFactory scopes)
    {
        _configuration = configuration;
        _registry = registry;
        _scopes = scopes;
    }

    [HttpGet]
    [AllowAnonymous]
    public async Task<IActionResult> Get(CancellationToken ct)
    {
        var expected = _configuration["Metrics:ApiKey"];
        if (string.IsNullOrWhiteSpace(expected))
            return NotFound();

        var presented = Request.Headers["X-Metrics-Key"].ToString();
        if (string.IsNullOrEmpty(presented))
        {
            // Prometheus sends its scrape credential as a bearer token (authorization.credentials).
            var authorization = Request.Headers.Authorization.ToString();
            if (authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                presented = authorization["Bearer ".Length..].Trim();
        }
        var expectedBytes = Encoding.UTF8.GetBytes(expected);
        var presentedBytes = Encoding.UTF8.GetBytes(presented);
        if (presentedBytes.Length != expectedBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(presentedBytes, expectedBytes))
        {
            return Unauthorized(new { error = "A valid X-Metrics-Key header is required." });
        }

        var text = await _registry.RenderAsync(_scopes, ct);
        return Content(text, "text/plain; version=0.0.4; charset=utf-8");
    }
}
