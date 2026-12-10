using System.Security.Claims;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Organization-scoped device inventory. Every query is constrained to a
/// verified organization membership and role; clients in multiple tenants
/// must select one with X-Organization-Id. Rows reflect real device heartbeats.
/// </summary>
[ApiController]
[Route("api/v1/devices")]
[Authorize]
[EnableRateLimiting("api")]
public sealed class DevicesController : ControllerBase
{
    private readonly AppDbContext _db;

    public DevicesController(AppDbContext db)
    {
        _db = db;
    }

    /// <summary>
    /// Records (or updates) a real check-in for the calling device. Called
    /// by the app itself on startup and periodically while signed in — never
    /// fabricated server-side.
    /// </summary>
    [HttpPost("heartbeat")]
    public async Task<ActionResult<DeviceResponse>> Heartbeat([FromBody] DeviceHeartbeatRequest request, CancellationToken ct)
    {
        if (!ModelState.IsValid)
            return ValidationProblem(ModelState);

        var userId = GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        var access = await ResolveOrganizationAsync(userId.Value, minimumRole: "Analyst", ct);
        if (access.OrganizationId is null)
        {
            if (access.Forbidden) return Forbid();
            return access.Ambiguous ? BadRequest(new { error = access.Error }) : NotFound(new { error = access.Error });
        }

        var now = DateTimeOffset.UtcNow;
        var device = await _db.Devices.FirstOrDefaultAsync(
            d => d.OrganizationId == access.OrganizationId.Value && d.DeviceId == request.DeviceId, ct);

        if (device is null)
        {
            device = new Device
            {
                OrganizationId = access.OrganizationId.Value,
                UserId = userId.Value,
                DeviceId = request.DeviceId,
                DeviceName = request.DeviceName,
                Platform = request.Platform,
                AppVersion = request.AppVersion,
                FirstSeenAt = now,
                LastSeenAt = now
            };
            _db.Devices.Add(device);
            await AuditAsync(userId.Value, access.OrganizationId.Value, "devices.register", $"{request.DeviceName} ({request.Platform})", ct);
        }
        else
        {
            device.DeviceName = request.DeviceName;
            device.Platform = request.Platform;
            device.AppVersion = request.AppVersion;
            device.LastSeenAt = now;
        }

        await _db.SaveChangesAsync(ct);
        return Ok(ToResponse(device));
    }

    /// <summary>Lists every device registered under the calling user's account, most recently seen first.</summary>
    [HttpGet]
    public async Task<ActionResult<List<DeviceResponse>>> List(CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        var access = await ResolveOrganizationAsync(userId.Value, minimumRole: "Viewer", ct);
        if (access.OrganizationId is null)
        {
            if (access.Forbidden) return Forbid();
            return access.Ambiguous ? BadRequest(new { error = access.Error }) : NotFound(new { error = access.Error });
        }

        var devices = await _db.Devices
            .Where(d => d.OrganizationId == access.OrganizationId.Value)
            .OrderByDescending(d => d.LastSeenAt)
            .ToListAsync(ct);

        return devices.Select(ToResponse).ToList();
    }

    /// <summary>Removes a device from the account's dashboard (e.g. a lost or retired machine). It will reappear if that device ever sends another heartbeat.</summary>
    [HttpDelete("{deviceId}")]
    public async Task<IActionResult> Remove(string deviceId, CancellationToken ct)
    {
        var userId = GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        var access = await ResolveOrganizationAsync(userId.Value, minimumRole: "Admin", ct);
        if (access.OrganizationId is null)
        {
            if (access.Forbidden) return Forbid();
            return access.Ambiguous ? BadRequest(new { error = access.Error }) : NotFound(new { error = access.Error });
        }

        var device = await _db.Devices.FirstOrDefaultAsync(
            d => d.OrganizationId == access.OrganizationId.Value && d.DeviceId == deviceId, ct);
        if (device is null)
            return NotFound();

        _db.Devices.Remove(device);
        await _db.SaveChangesAsync(ct);
        await AuditAsync(userId.Value, access.OrganizationId.Value, "devices.remove", $"{device.DeviceName} ({device.Platform})", ct);
        return NoContent();
    }

    private static DeviceResponse ToResponse(Device device) => new()
    {
        DeviceId = device.DeviceId,
        OrganizationId = device.OrganizationId,
        DeviceName = device.DeviceName,
        Platform = device.Platform,
        AppVersion = device.AppVersion,
        FirstSeenAt = device.FirstSeenAt,
        LastSeenAt = device.LastSeenAt
    };

    private Guid? GetCurrentUserId()
    {
        var sub = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");
        return Guid.TryParse(sub, out var id) ? id : null;
    }

    private async Task<(Guid? OrganizationId, string? Error, bool Ambiguous, bool Forbidden)> ResolveOrganizationAsync(
        Guid userId, string minimumRole, CancellationToken ct)
    {
        var rawOrganizationId = Request.Headers["X-Organization-Id"].ToString();
        OrganizationMembership? membership;
        if (!string.IsNullOrWhiteSpace(rawOrganizationId))
        {
            if (!Guid.TryParse(rawOrganizationId, out var organizationId))
                return (null, "X-Organization-Id must be a valid organization ID.", true, false);
            membership = await _db.OrganizationMemberships.AsNoTracking().FirstOrDefaultAsync(
                m => m.OrganizationId == organizationId && m.UserId == userId, ct);
            if (membership is null)
                return (null, "Organization not found.", false, false);
        }
        else
        {
            var memberships = await _db.OrganizationMemberships.AsNoTracking()
                .Where(m => m.UserId == userId)
                .OrderBy(m => m.CreatedAt)
                .Take(2)
                .ToListAsync(ct);
            if (memberships.Count == 0) return (null, "Organization not found.", false, false);
            if (memberships.Count > 1) return (null, "X-Organization-Id is required when the account belongs to multiple organizations.", true, false);
            membership = memberships[0];
        }

        if (RoleRank(membership.Role) < RoleRank(minimumRole))
            return (null, "The organization role does not permit this operation.", false, true);
        return (membership.OrganizationId, null, false, false);
    }

    private static int RoleRank(string role) => role switch
    {
        "Owner" => 4,
        "Admin" => 3,
        "Analyst" => 2,
        "Viewer" => 1,
        _ => 0
    };

    private async Task AuditAsync(Guid userId, Guid organizationId, string action, string? detail, CancellationToken ct)
    {
        _db.AuditLogs.Add(new AuditLog
        {
            UserId = userId,
            OrganizationId = organizationId,
            Action = action,
            Detail = detail,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString()
        });
        await _db.SaveChangesAsync(ct);
    }
}
