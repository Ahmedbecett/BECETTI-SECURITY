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
/// The operator's alert queue: list, inspect, acknowledge, resolve, assign and comment.
/// Readable with a user session or an API key with the read scope; changes require Analyst.
/// </summary>
[ApiController]
[Route("api/v1/alerts")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class AlertsController : TenantControllerBase
{
    public AlertsController(AppDbContext db, TenantAccessService access) : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<AlertResponse>>> List(
        [FromQuery] string? status,
        [FromQuery] string? severity,
        [FromQuery] Guid? deviceRecordId,
        [FromQuery, Range(1, 500)] int? limit,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var query = Db.Alerts.AsNoTracking().Where(a => a.OrganizationId == Tenant.OrganizationId);
        if (!string.IsNullOrWhiteSpace(status))
            query = query.Where(a => a.Status == status);
        if (!string.IsNullOrWhiteSpace(severity))
            query = query.Where(a => a.Severity == severity);
        if (deviceRecordId is Guid device)
            query = query.Where(a => a.DeviceRecordId == device);

        var alerts = await query.OrderByDescending(a => a.CreatedAt).Take(limit ?? 100).ToListAsync(ct);
        var names = await DeviceNamesAsync(ct);
        return alerts.Select(a => ToResponse(a, names)).ToList();
    }

    [HttpGet("{alertId:guid}")]
    public async Task<ActionResult<AlertDetailResponse>> Get(Guid alertId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var alert = await Db.Alerts.AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == alertId && a.OrganizationId == Tenant.OrganizationId, ct);
        if (alert is null)
            return NotFound();

        var comments = await Db.AlertComments.AsNoTracking()
            .Where(c => c.AlertId == alert.Id)
            .OrderBy(c => c.CreatedAt)
            .ToListAsync(ct);
        var userIds = comments.Where(c => c.UserId != null).Select(c => c.UserId!.Value).Distinct().ToList();
        var emails = userIds.Count == 0
            ? new Dictionary<Guid, string>()
            : await Db.Users.AsNoTracking().Where(u => userIds.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.Email, ct);

        var names = await DeviceNamesAsync(ct);
        var detail = new AlertDetailResponse();
        Fill(detail, alert, names);
        detail.Comments = comments.Select(c => new AlertCommentResponse
        {
            Id = c.Id,
            UserId = c.UserId,
            AuthorEmail = c.UserId is Guid userId && emails.TryGetValue(userId, out var email) ? email : null,
            Body = c.Body,
            CreatedAt = c.CreatedAt
        }).ToList();
        return detail;
    }

    [HttpPost("{alertId:guid}/ack")]
    public async Task<ActionResult<AlertResponse>> Acknowledge(Guid alertId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Analyst", ct);
        if (denied is not null)
            return denied;

        var alert = await Db.Alerts.FirstOrDefaultAsync(a => a.Id == alertId && a.OrganizationId == Tenant.OrganizationId, ct);
        if (alert is null)
            return NotFound();
        if (alert.Status != "New")
            return Conflict(new { error = $"The alert is already {alert.Status}." });

        alert.Status = "Acknowledged";
        alert.AcknowledgedAt = DateTimeOffset.UtcNow;
        alert.AcknowledgedByUserId = Tenant.UserId;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("alert.acknowledge", alert.Title, ct);

        return Ok(ToResponse(alert, await DeviceNamesAsync(ct)));
    }

    [HttpPost("{alertId:guid}/resolve")]
    public async Task<ActionResult<AlertResponse>> Resolve(Guid alertId, [FromBody] ResolveAlertRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Analyst", ct);
        if (denied is not null)
            return denied;

        var alert = await Db.Alerts.FirstOrDefaultAsync(a => a.Id == alertId && a.OrganizationId == Tenant.OrganizationId, ct);
        if (alert is null)
            return NotFound();
        if (alert.Status is "Resolved" or "Suppressed")
            return Conflict(new { error = $"The alert is already {alert.Status}." });

        var now = DateTimeOffset.UtcNow;
        alert.Status = "Resolved";
        alert.ResolvedAt = now;
        alert.ResolvedByUserId = Tenant.UserId;
        alert.ResolutionNote = string.IsNullOrWhiteSpace(request.Note) ? null : request.Note.Trim();
        alert.AcknowledgedAt ??= now;
        alert.AcknowledgedByUserId ??= Tenant.UserId;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("alert.resolve", $"{alert.Title} ({alert.ResolutionNote ?? "no note"})", ct);

        return Ok(ToResponse(alert, await DeviceNamesAsync(ct)));
    }

    [HttpPost("{alertId:guid}/assign")]
    public async Task<ActionResult<AlertResponse>> Assign(Guid alertId, [FromBody] AssignAlertRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Analyst", ct);
        if (denied is not null)
            return denied;

        var alert = await Db.Alerts.FirstOrDefaultAsync(a => a.Id == alertId && a.OrganizationId == Tenant.OrganizationId, ct);
        if (alert is null)
            return NotFound();

        if (request.AssigneeUserId is Guid assignee)
        {
            var isMember = await Db.OrganizationMemberships.AnyAsync(
                m => m.OrganizationId == Tenant.OrganizationId && m.UserId == assignee, ct);
            if (!isMember)
                return BadRequest(new { error = "The assignee is not a member of this organization." });
        }

        alert.AssigneeUserId = request.AssigneeUserId;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("alert.assign", $"{alert.Title} -> {(request.AssigneeUserId?.ToString() ?? "unassigned")}", ct);

        return Ok(ToResponse(alert, await DeviceNamesAsync(ct)));
    }

    [HttpPost("{alertId:guid}/comments")]
    public async Task<ActionResult<AlertCommentResponse>> Comment(Guid alertId, [FromBody] AddAlertCommentRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Analyst", ct);
        if (denied is not null)
            return denied;

        var exists = await Db.Alerts.AnyAsync(a => a.Id == alertId && a.OrganizationId == Tenant.OrganizationId, ct);
        if (!exists)
            return NotFound();

        var comment = new AlertComment
        {
            OrganizationId = Tenant.OrganizationId,
            AlertId = alertId,
            UserId = Tenant.UserId,
            Body = request.Body.Trim(),
            CreatedAt = DateTimeOffset.UtcNow
        };
        Db.AlertComments.Add(comment);
        await Db.SaveChangesAsync(ct);

        return Ok(new AlertCommentResponse
        {
            Id = comment.Id,
            UserId = comment.UserId,
            AuthorEmail = Tenant.Principal,
            Body = comment.Body,
            CreatedAt = comment.CreatedAt
        });
    }

    private Task<Dictionary<Guid, string>> DeviceNamesAsync(CancellationToken ct) =>
        Db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == Tenant.OrganizationId)
            .ToDictionaryAsync(d => d.Id, d => d.DeviceName, ct);

    private static AlertResponse ToResponse(Alert alert, IReadOnlyDictionary<Guid, string> deviceNames)
    {
        var response = new AlertResponse();
        Fill(response, alert, deviceNames);
        return response;
    }

    private static void Fill(AlertResponse target, Alert alert, IReadOnlyDictionary<Guid, string> deviceNames)
    {
        target.Id = alert.Id;
        target.DeviceRecordId = alert.DeviceRecordId;
        target.DeviceName = deviceNames.GetValueOrDefault(alert.DeviceRecordId, string.Empty);
        target.RuleId = alert.RuleId;
        target.Severity = alert.Severity;
        target.Status = alert.Status;
        target.Title = alert.Title;
        target.Detail = alert.Detail;
        target.MitreTechnique = alert.MitreTechnique;
        target.Sha256 = alert.Sha256;
        target.AssigneeUserId = alert.AssigneeUserId;
        target.CreatedAt = alert.CreatedAt;
        target.AcknowledgedAt = alert.AcknowledgedAt;
        target.AcknowledgedByUserId = alert.AcknowledgedByUserId;
        target.ResolvedAt = alert.ResolvedAt;
        target.ResolvedByUserId = alert.ResolvedByUserId;
        target.ResolutionNote = alert.ResolutionNote;
    }
}
