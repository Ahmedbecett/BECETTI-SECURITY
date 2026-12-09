using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// The fleet view for the console: every device of the tenant with its latest measured posture,
/// open alerts, group membership and the policy version it is supposed to run.
/// </summary>
[ApiController]
[Route("api/v1/fleet")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class FleetController : TenantControllerBase
{
    public FleetController(AppDbContext db, TenantAccessService access) : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<FleetDeviceResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var organizationId = Tenant.OrganizationId;
        var devices = await Db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == organizationId)
            .OrderByDescending(d => d.LastSeenAt)
            .Take(2000)
            .ToListAsync(ct);
        var postures = await Db.DevicePostures.AsNoTracking()
            .Where(p => p.OrganizationId == organizationId)
            .ToDictionaryAsync(p => p.DeviceRecordId, ct);
        var openAlertDevices = await Db.Alerts.AsNoTracking()
            .Where(a => a.OrganizationId == organizationId && (a.Status == "New" || a.Status == "Acknowledged"))
            .Select(a => a.DeviceRecordId)
            .ToListAsync(ct);
        var alertCounts = openAlertDevices.GroupBy(id => id).ToDictionary(g => g.Key, g => g.Count());

        var groupIds = await Db.DeviceGroups.AsNoTracking()
            .Where(g => g.OrganizationId == organizationId)
            .Select(g => g.Id)
            .ToListAsync(ct);
        var memberships = groupIds.Count == 0
            ? new List<DeviceGroupMember>()
            : await Db.DeviceGroupMembers.AsNoTracking().Where(m => groupIds.Contains(m.GroupId)).ToListAsync(ct);
        var groupsByDevice = memberships
            .GroupBy(m => m.DeviceRecordId)
            .ToDictionary(g => g.Key, g => g.Select(x => x.GroupId).ToList());

        var assignments = await Db.DevicePolicyAssignments.AsNoTracking()
            .Where(a => a.OrganizationId == organizationId)
            .ToListAsync(ct);
        var policies = await Db.DevicePolicies.AsNoTracking()
            .Where(p => p.OrganizationId == organizationId)
            .ToDictionaryAsync(p => p.Id, ct);

        var latestRelease = await Db.ReleaseVersions.AsNoTracking()
            .Where(r => r.Channel == "stable")
            .OrderByDescending(r => r.PublishedAt)
            .Select(r => r.Version)
            .FirstOrDefaultAsync(ct);

        var result = devices.Select(device =>
        {
            var groups = groupsByDevice.GetValueOrDefault(device.Id) ?? new List<Guid>();
            var effective = PolicyService.Resolve(organizationId, device.Id, groups, assignments, policies);
            postures.TryGetValue(device.Id, out var posture);

            return new FleetDeviceResponse
            {
                DeviceRecordId = device.Id,
                DeviceId = device.DeviceId,
                DeviceName = device.DeviceName,
                Platform = device.Platform,
                AppVersion = device.AppVersion,
                FirstSeenAt = device.FirstSeenAt,
                LastSeenAt = device.LastSeenAt,
                Enrolled = device.Enrolled,
                Isolated = device.Isolated,
                AppliedPolicyId = device.AppliedPolicyId,
                AppliedPolicyVersion = device.AppliedPolicyVersion,
                EffectivePolicyVersion = effective?.Version ?? 0,
                Posture = posture is null ? null : TelemetryService.ToResponse(posture),
                OpenAlerts = alertCounts.GetValueOrDefault(device.Id, 0),
                Groups = groups,
                Status = AgentStatusReportDto.FromJson(device.StatusJson),
                StatusReportedAt = device.StatusReportedAt,
                UpdateAvailable = latestRelease is not null &&
                                  UpdatesController.CompareVersions(latestRelease, device.AppVersion) > 0
            };
        }).ToList();

        return result;
    }
}
