using System.Text.Json;
using System.Text.RegularExpressions;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

public sealed class PatchDispatchResult
{
    public int StatusCode { get; init; }
    public string? Error { get; init; }
    public PatchDispatchResponse? Response { get; init; }
}

/// <summary>
/// Staged patch rollout. A ring names pinned package identifiers (never a command line) and an
/// optional maintenance window; dispatch issues one signed <c>InstallPatch</c> command per device
/// and package, and every outcome the endpoint reports is stored as a <see cref="PatchResult"/>.
/// Nothing is retried automatically beyond the attempt limit, and an app-update ring that fails
/// rolls the endpoint back to the version the ring names.
/// </summary>
public sealed class PatchOrchestrationService
{
    public const int MaxAttempts = 3;
    public const int CommandTtlSeconds = 3600;

    /// <summary>Same shape as the endpoint's own winget validation: identifiers only.</summary>
    private static readonly Regex PackageIdPattern = new("^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = false };

    private readonly AppDbContext _db;
    private readonly RemoteCommandService _commands;

    public PatchOrchestrationService(AppDbContext db, RemoteCommandService commands)
    {
        _db = db;
        _commands = commands;
    }

    public static bool IsValidPackageId(string? id) => id is not null && PackageIdPattern.IsMatch(id);

    /// <summary>Validates a ring definition against the tenant's own groups and windows.</summary>
    public async Task<string?> ValidateAsync(Guid organizationId, UpsertPatchRingRequest request, CancellationToken ct)
    {
        var ids = request.PackageIds
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        // App-version rings (Kind = Agent) need an installer that can report its own outcome across
        // the restart it causes; they are not part of this release.
        if (request.Kind != "Winget")
            return "Only Winget rings are available in this release.";

        if (ids.Count is < 1 or > 100)
            return "A Winget ring needs between 1 and 100 package identifiers.";
        if (ids.Any(id => !IsValidPackageId(id)))
            return "Package identifiers may only contain letters, digits, '.', '_', '+' and '-' (max 128).";
        if (!string.IsNullOrWhiteSpace(request.TargetVersion) || !string.IsNullOrWhiteSpace(request.RollbackVersion))
            return "A Winget ring must not set a target or rollback version.";

        if (request.GroupId is Guid groupId &&
            !await _db.DeviceGroups.AnyAsync(g => g.Id == groupId && g.OrganizationId == organizationId, ct))
            return "The device group does not belong to this organization.";

        if (request.MaintenanceWindowId is Guid windowId &&
            !await _db.MaintenanceWindows.AnyAsync(w => w.Id == windowId && w.OrganizationId == organizationId, ct))
            return "The maintenance window does not belong to this organization.";

        return null;
    }

    public static string NormalizePackageIds(UpsertPatchRingRequest request) =>
        JsonSerializer.Serialize(request.PackageIds
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList(), Json);

    public static List<string> ReadPackageIds(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json, Json) ?? new List<string>();
        }
        catch (JsonException)
        {
            return new List<string>();
        }
    }

    /// <summary>
    /// True when the window is open at <paramref name="utcNow"/>. A window whose time zone cannot
    /// be resolved is treated as closed: an unresolvable schedule must never open the gate.
    /// </summary>
    public static bool IsWindowOpen(MaintenanceWindow window, DateTimeOffset utcNow, out string? problem)
    {
        problem = null;
        if (!window.Active)
        {
            problem = "The maintenance window is inactive.";
            return false;
        }

        TimeZoneInfo zone;
        try
        {
            zone = TimeZoneInfo.FindSystemTimeZoneById(window.TimeZoneId);
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException)
        {
            problem = $"The maintenance window time zone '{window.TimeZoneId}' is not known on this server.";
            return false;
        }

        var local = TimeZoneInfo.ConvertTime(utcNow, zone);
        var time = local.TimeOfDay;
        var today = 1 << (int)local.DayOfWeek;

        if (window.EndTime > window.StartTime)
            return (window.DaysMask & today) != 0 && time >= window.StartTime && time < window.EndTime;

        // The window crosses midnight: it runs from StartTime on the selected day until EndTime
        // on the following day.
        if (time >= window.StartTime)
            return (window.DaysMask & today) != 0;
        var yesterday = 1 << (int)local.AddDays(-1).DayOfWeek;
        return time < window.EndTime && (window.DaysMask & yesterday) != 0;
    }

    public async Task<PatchDispatchResult> DispatchAsync(TenantContext tenant, PatchRing ring, bool confirm, CancellationToken ct)
    {
        if (!confirm)
            return new PatchDispatchResult
            {
                StatusCode = StatusCodes.Status400BadRequest,
                Error = "A rollout is a fleet-wide change; set confirm=true to start it."
            };
        if (ring.Status != "Active")
            return new PatchDispatchResult
            {
                StatusCode = StatusCodes.Status409Conflict,
                Error = $"The ring is {ring.Status}; only an Active ring can be dispatched."
            };

        if (ring.MaintenanceWindowId is Guid windowId)
        {
            var window = await _db.MaintenanceWindows.AsNoTracking()
                .FirstOrDefaultAsync(w => w.Id == windowId && w.OrganizationId == ring.OrganizationId, ct);
            if (window is null)
                return new PatchDispatchResult { StatusCode = StatusCodes.Status409Conflict, Error = "The maintenance window no longer exists." };
            if (!IsWindowOpen(window, DateTimeOffset.UtcNow, out var problem))
                return new PatchDispatchResult
                {
                    StatusCode = StatusCodes.Status409Conflict,
                    Error = $"The maintenance window '{window.Name}' is closed: {problem ?? "outside the configured hours."}"
                };
        }

        var devices = await TargetDevicesAsync(ring, ct);
        var response = new PatchDispatchResponse();
        response.Notes.Add($"{devices.Count} device(s) in scope.");

        foreach (var device in devices)
        {
            if (!device.Enrolled)
            {
                response.Notes.Add($"{device.DeviceName}: skipped (not enrolled).");
                continue;
            }

            foreach (var packageId in PackageIdsOf(ring))
            {
                var outcome = await IssueAsync(tenant, ring, device, packageId, ct);
                switch (outcome)
                {
                    case IssueOutcome.Issued:
                        response.CommandsIssued++;
                        break;
                    case IssueOutcome.AlreadyDone:
                        response.AlreadyDone++;
                        break;
                    case IssueOutcome.InFlight:
                        response.InFlight++;
                        break;
                    case IssueOutcome.AttemptLimit:
                        response.AttemptLimitReached++;
                        response.Notes.Add($"{device.DeviceName}/{packageId}: attempt limit ({MaxAttempts}) reached.");
                        break;
                    case IssueOutcome.Failed:
                        response.Notes.Add($"{device.DeviceName}/{packageId}: the command could not be issued.");
                        break;
                }
            }
        }

        if (response.CommandsIssued == 0)
            response.Notes.Add("No new command was issued.");

        return new PatchDispatchResult { StatusCode = StatusCodes.Status200OK, Response = response };
    }

    /// <summary>Issues a fresh attempt for every failed result that is still under the attempt limit.</summary>
    public async Task<PatchDispatchResult> RetryFailedAsync(TenantContext tenant, PatchRing ring, CancellationToken ct)
    {
        if (ring.Status != "Active")
            return new PatchDispatchResult
            {
                StatusCode = StatusCodes.Status409Conflict,
                Error = $"The ring is {ring.Status}; only an Active ring can be retried."
            };

        var failed = await _db.PatchResults
            .Where(r => r.RingId == ring.Id && r.Status == "Failed")
            .ToListAsync(ct);
        var deviceIds = failed.Select(r => r.DeviceRecordId).Distinct().ToList();
        var devices = await _db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == ring.OrganizationId && deviceIds.Contains(d.Id))
            .ToDictionaryAsync(d => d.Id, ct);

        var response = new PatchDispatchResponse();
        foreach (var result in failed)
        {
            if (!devices.TryGetValue(result.DeviceRecordId, out var device))
                continue;
            switch (await IssueAsync(tenant, ring, device, result.PackageId, ct))
            {
                case IssueOutcome.Issued:
                    response.CommandsIssued++;
                    break;
                case IssueOutcome.AttemptLimit:
                    response.AttemptLimitReached++;
                    response.Notes.Add($"{device.DeviceName}/{result.PackageId}: attempt limit ({MaxAttempts}) reached.");
                    break;
                case IssueOutcome.InFlight:
                    response.InFlight++;
                    break;
            }
        }

        if (response.CommandsIssued == 0)
            response.Notes.Add("No failed result was eligible for another attempt.");
        return new PatchDispatchResult { StatusCode = StatusCodes.Status200OK, Response = response };
    }

    /// <summary>Stores what the endpoint reported for an InstallPatch command.</summary>
    public async Task RecordResultAsync(Device device, RemoteCommand command, CommandCompleteRequest request, CancellationToken ct)
    {
        if (command.Type != "InstallPatch" || string.IsNullOrWhiteSpace(command.ParametersJson))
            return;

        string? ringIdRaw = null, packageId = null;
        try
        {
            using var document = JsonDocument.Parse(command.ParametersJson);
            var root = document.RootElement;
            if (root.TryGetProperty("ringId", out var ringElement)) ringIdRaw = ringElement.GetString();
            if (root.TryGetProperty("packageId", out var packageElement)) packageId = packageElement.GetString();
        }
        catch (JsonException)
        {
            return;
        }

        if (!Guid.TryParse(ringIdRaw, out var ringId) || string.IsNullOrWhiteSpace(packageId))
            return;

        var ring = await _db.PatchRings.FirstOrDefaultAsync(r => r.Id == ringId && r.OrganizationId == device.OrganizationId, ct);
        if (ring is null)
            return;

        var result = await _db.PatchResults
            .FirstOrDefaultAsync(r => r.RingId == ring.Id && r.DeviceRecordId == device.Id && r.PackageId == packageId, ct);
        if (result is null)
        {
            result = new PatchResult
            {
                OrganizationId = device.OrganizationId,
                RingId = ring.Id,
                DeviceRecordId = device.Id,
                PackageId = packageId
            };
            _db.PatchResults.Add(result);
        }

        string? version = null;
        if (request.Result is { } payload && payload.ValueKind == JsonValueKind.Object &&
            payload.TryGetProperty("version", out var versionElement) && versionElement.ValueKind == JsonValueKind.String)
            version = versionElement.GetString();

        var detail = request.ErrorMessage?.Trim();
        result.ReportedAt = DateTimeOffset.UtcNow;
        result.Version = string.IsNullOrWhiteSpace(version) ? result.Version : version!.Trim();
        result.Detail = string.IsNullOrEmpty(detail) ? null : detail[..Math.Min(1000, detail.Length)];
        result.Status = request.Success ? "Installed" : "Failed";

        await _db.SaveChangesAsync(ct);
    }

    public static PatchRingResponse ToResponse(PatchRing ring, IReadOnlyDictionary<string, int> statusCounts)
    {
        int Count(string status) => statusCounts.TryGetValue(status, out var value) ? value : 0;
        return new PatchRingResponse
        {
            Id = ring.Id,
            Name = ring.Name,
            Order = ring.Order,
            Kind = ring.Kind,
            PackageIds = ReadPackageIds(ring.PackageIdsJson),
            TargetVersion = ring.TargetVersion,
            RollbackVersion = ring.RollbackVersion,
            GroupId = ring.GroupId,
            MaintenanceWindowId = ring.MaintenanceWindowId,
            Status = ring.Status,
            CreatedByUserId = ring.CreatedByUserId,
            CreatedAt = ring.CreatedAt,
            PendingCount = Count("Pending"),
            InstalledCount = Count("Installed"),
            FailedCount = Count("Failed"),
            SkippedCount = Count("Skipped"),
            RolledBackCount = Count("RolledBack")
        };
    }

    private enum IssueOutcome { Issued, AlreadyDone, InFlight, AttemptLimit, Failed }

    private static IEnumerable<string> PackageIdsOf(PatchRing ring) => ReadPackageIds(ring.PackageIdsJson);

    private async Task<List<Device>> TargetDevicesAsync(PatchRing ring, CancellationToken ct)
    {
        var query = _db.Devices.AsNoTracking().Where(d => d.OrganizationId == ring.OrganizationId);
        if (ring.GroupId is Guid groupId)
        {
            var memberIds = await _db.DeviceGroupMembers.AsNoTracking()
                .Where(m => m.GroupId == groupId)
                .Select(m => m.DeviceRecordId)
                .ToListAsync(ct);
            query = query.Where(d => memberIds.Contains(d.Id));
        }

        return await query.OrderBy(d => d.DeviceName).ToListAsync(ct);
    }

    private async Task<IssueOutcome> IssueAsync(
        TenantContext? tenant, PatchRing ring, Device device, string packageId, CancellationToken ct)
    {
        var existingResult = await _db.PatchResults
            .FirstOrDefaultAsync(r => r.RingId == ring.Id && r.DeviceRecordId == device.Id && r.PackageId == packageId, ct);
        if (existingResult is not null && existingResult.Status is "Installed" or "Skipped" or "RolledBack")
            return IssueOutcome.AlreadyDone;

        var prefix = $"patch:{ring.Id:N}:{device.Id:N}:{TokenService.HashToken(packageId)[..16]}:";
        var attempts = await _db.RemoteCommands.CountAsync(c => c.IdempotencyKey.StartsWith(prefix), ct);
        if (attempts >= MaxAttempts)
            return IssueOutcome.AttemptLimit;

        // The clock is read once, outside the query: DateTimeOffset.UtcNow cannot be translated to SQL.
        var now = DateTimeOffset.UtcNow;
        var inFlight = await _db.RemoteCommands.AnyAsync(
            c => c.IdempotencyKey.StartsWith(prefix) &&
                 (c.Status == "Pending" || c.Status == "Delivered" || c.Status == "Acknowledged") &&
                 c.ExpiresAt > now, ct);
        if (inFlight)
            return IssueOutcome.InFlight;

        var parameters = new { ringId = ring.Id, packageId, kind = "Winget" };

        var created = await _commands.CreateAsync(
            tenant, device, "InstallPatch", JsonSerializer.Serialize(parameters, Json),
            prefix + (attempts + 1), confirmed: true, ttlSeconds: CommandTtlSeconds, ct);
        if (created.Command is null)
            return IssueOutcome.Failed;

        if (existingResult is null)
        {
            _db.PatchResults.Add(new PatchResult
            {
                OrganizationId = ring.OrganizationId,
                RingId = ring.Id,
                DeviceRecordId = device.Id,
                PackageId = packageId,
                Status = "Pending"
            });
        }
        else
        {
            existingResult.Status = "Pending";
            existingResult.ReportedAt = DateTimeOffset.UtcNow;
        }

        await _db.SaveChangesAsync(ct);
        return IssueOutcome.Issued;
    }
}
