using System.ComponentModel.DataAnnotations;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// BECETTI Threat Cloud lookups. An indicator carries anonymous sighting counts only - which
/// tenant or device reported it is never stored and never returned.
/// </summary>
[ApiController]
[Route("api/v1/threat-intel")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class ThreatIntelController : TenantControllerBase
{
    public ThreatIntelController(AppDbContext db, TenantAccessService access) : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<ThreatIndicatorResponse>>> Lookup(
        [FromQuery] string? sha256,
        [FromQuery, Range(1, 500)] int? limit,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var query = Db.ThreatIndicators.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(sha256))
        {
            var value = sha256.Trim().ToLowerInvariant();
            query = query.Where(i => i.Type == "Sha256" && i.Value == value);
        }

        var indicators = await query.OrderByDescending(i => i.LastSeenAt).Take(limit ?? 100).ToListAsync(ct);
        return indicators.Select(ToResponse).ToList();
    }

    public static ThreatIndicatorResponse ToResponse(ThreatIndicator indicator) => new()
    {
        Type = indicator.Type,
        Value = indicator.Value,
        Severity = indicator.Severity,
        MitreTechnique = indicator.MitreTechnique,
        Sightings = indicator.Sightings,
        SourceCount = indicator.SourceCount,
        FirstSeenAt = indicator.FirstSeenAt,
        LastSeenAt = indicator.LastSeenAt
    };
}
