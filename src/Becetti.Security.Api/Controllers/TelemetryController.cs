using System.ComponentModel.DataAnnotations;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>Read-only timeline of the telemetry events a tenant's endpoints actually uploaded.</summary>
[ApiController]
[Route("api/v1/telemetry")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class TelemetryController : TenantControllerBase
{
    public TelemetryController(AppDbContext db, TenantAccessService access) : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<TelemetryEventResponse>>> List(
        [FromQuery] Guid? deviceRecordId,
        [FromQuery] string? severity,
        [FromQuery, Range(1, 500)] int? limit,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var query = Db.TelemetryEvents.AsNoTracking().Where(e => e.OrganizationId == Tenant.OrganizationId);
        if (deviceRecordId is Guid device)
            query = query.Where(e => e.DeviceRecordId == device);
        if (!string.IsNullOrWhiteSpace(severity))
            query = query.Where(e => e.Severity == severity);

        var events = await query.OrderByDescending(e => e.OccurredAt).Take(limit ?? 100).ToListAsync(ct);
        var names = await Db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == Tenant.OrganizationId)
            .ToDictionaryAsync(d => d.Id, d => d.DeviceName, ct);

        return events.Select(e => new TelemetryEventResponse
        {
            Id = e.Id,
            DeviceRecordId = e.DeviceRecordId,
            DeviceName = names.GetValueOrDefault(e.DeviceRecordId, string.Empty),
            EventType = e.EventType,
            Severity = e.Severity,
            Title = e.Title,
            Detail = e.Detail,
            MitreTechnique = e.MitreTechnique,
            Sha256 = e.Sha256,
            OccurredAt = e.OccurredAt,
            ReceivedAt = e.ReceivedAt
        }).ToList();
    }
}
