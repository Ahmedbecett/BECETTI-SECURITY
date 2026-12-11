using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Becetti.Security.Api.Auth;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Endpoint-agent API. Everything except enrollment and the public verification key requires the
/// device credential issued at enrollment. The device's tenant is taken from the credential -
/// never from the request body - so a device can only ever write to its own organization.
/// </summary>
[ApiController]
[Route("api/v1/agent")]
[EnableRateLimiting("agent")]
public sealed class AgentController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly TelemetryService _telemetry;
    private readonly PolicyService _policies;
    private readonly RemoteCommandService _commands;
    private readonly CommandSigner _signer;
    private readonly PatchOrchestrationService _patches;
    private readonly MetricsRegistry _metrics;
    private readonly MalwareBazaarService _malwareBazaar;
    private readonly VirusTotalService _virusTotal;

    public AgentController(
        AppDbContext db,
        TelemetryService telemetry,
        PolicyService policies,
        RemoteCommandService commands,
        CommandSigner signer,
        PatchOrchestrationService patches,
        MetricsRegistry metrics,
        MalwareBazaarService malwareBazaar,
        VirusTotalService virusTotal)
    {
        _db = db;
        _telemetry = telemetry;
        _policies = policies;
        _commands = commands;
        _signer = signer;
        _patches = patches;
        _metrics = metrics;
        _malwareBazaar = malwareBazaar;
        _virusTotal = virusTotal;
    }

    /// <summary>
    /// Redeems a one-time (or N-time) enrollment token and issues a device credential.
    /// This is the only unauthenticated write in the control plane; it is rate limited per IP.
    /// </summary>
    [HttpPost("enroll")]
    [AllowAnonymous]
    [EnableRateLimiting("enroll")]
    public async Task<ActionResult<AgentEnrollResponse>> Enroll([FromBody] AgentEnrollRequest request, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var hash = TokenService.HashToken(request.EnrollmentToken.Trim());
        var token = await _db.EnrollmentTokens.FirstOrDefaultAsync(t => t.TokenHash == hash, ct);
        if (token is null || token.RevokedAt is not null || token.ExpiresAt <= now || token.Uses >= token.MaxUses)
            return Unauthorized(new { error = "The enrollment token is invalid, expired or exhausted." });

        var organization = await _db.Organizations.AsNoTracking()
            .FirstOrDefaultAsync(o => o.Id == token.OrganizationId, ct);
        if (organization is null)
            return Unauthorized(new { error = "The enrollment token is invalid, expired or exhausted." });

        var deviceId = request.DeviceId.Trim();
        var device = await _db.Devices
            .FirstOrDefaultAsync(d => d.OrganizationId == token.OrganizationId && d.DeviceId == deviceId, ct);
        if (device is null)
        {
            // A new endpoint needs a seat when the organization has a subscription.
            var subscription = await _db.Subscriptions.AsNoTracking()
                .FirstOrDefaultAsync(s => s.OrganizationId == token.OrganizationId, ct);
            if (subscription is not null)
            {
                if (BillingService.IsSuspended(subscription.Status))
                    return StatusCode(StatusCodes.Status402PaymentRequired,
                        new { error = "The organization's subscription is not active, so no endpoint can be enrolled." });

                var used = await _db.Devices.CountAsync(d => d.OrganizationId == token.OrganizationId && d.Enrolled, ct);
                if (used >= subscription.Seats)
                    return StatusCode(StatusCodes.Status402PaymentRequired,
                        new { error = "No seats are available. Add seats to enroll this endpoint." });
            }

            // A device row belongs to a user; an enrolled machine without a signed-in user is
            // attributed to the token's creator, or to the tenant owner if that account is gone.
            var ownerUserId = token.CreatedByUserId ?? organization.CreatedByUserId;
            device = new Device
            {
                OrganizationId = token.OrganizationId,
                UserId = ownerUserId,
                DeviceId = deviceId,
                DeviceName = request.DeviceName.Trim(),
                Platform = request.Platform.Trim(),
                AppVersion = request.AppVersion.Trim(),
                FirstSeenAt = now
            };
            _db.Devices.Add(device);
        }
        else
        {
            device.DeviceName = request.DeviceName.Trim();
            device.Platform = request.Platform.Trim();
            device.AppVersion = request.AppVersion.Trim();
        }

        device.LastSeenAt = now;
        device.Enrolled = true;
        _metrics.CountEnrollment(token.OrganizationId);

        // Re-enrollment replaces the credential: any earlier one is revoked.
        var previous = await _db.DeviceCredentials
            .Where(c => c.DeviceRecordId == device.Id && c.RevokedAt == null)
            .ToListAsync(ct);
        foreach (var credential in previous)
            credential.RevokedAt = now;

        var rawToken = "bcd_" + Base64Url(RandomNumberGenerator.GetBytes(32));
        _db.DeviceCredentials.Add(new DeviceCredential
        {
            OrganizationId = token.OrganizationId,
            DeviceRecordId = device.Id,
            TokenHash = TokenService.HashToken(rawToken),
            TokenPrefix = rawToken[..12],
            IssuedAt = now,
            LastUsedAt = now
        });

        token.Uses++;

        if (token.GroupId is Guid groupId)
        {
            var alreadyMember = await _db.DeviceGroupMembers
                .AnyAsync(m => m.GroupId == groupId && m.DeviceRecordId == device.Id, ct);
            if (!alreadyMember)
                _db.DeviceGroupMembers.Add(new DeviceGroupMember { GroupId = groupId, DeviceRecordId = device.Id });
        }

        _db.AuditLogs.Add(new AuditLog
        {
            OrganizationId = token.OrganizationId,
            Action = "agent.enroll",
            Detail = $"{device.DeviceName} ({device.Platform}) enrolled with token {token.TokenPrefix}",
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString()
        });

        await _db.SaveChangesAsync(ct);

        return Ok(new AgentEnrollResponse
        {
            DeviceRecordId = device.Id,
            OrganizationId = organization.Id,
            OrganizationName = organization.Name,
            DeviceToken = rawToken,
            CommandKeyId = _signer.KeyId ?? string.Empty,
            CommandPublicKey = _signer.PublicKey ?? string.Empty,
            HeartbeatSeconds = 300
        });
    }

    /// <summary>Public key used to verify remote-command signatures (not a secret).</summary>
    [HttpGet("keys")]
    [AllowAnonymous]
    public ActionResult<CommandKeyResponse> Keys()
    {
        if (!_signer.IsConfigured || _signer.KeyId is null || _signer.PublicKey is null)
            return NotFound(new { error = "Command signing is not configured on this server." });

        return new CommandKeyResponse { KeyId = _signer.KeyId, PublicKey = _signer.PublicKey };
    }

    [HttpPost("heartbeat")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<AgentHeartbeatResponse>> Heartbeat([FromBody] AgentHeartbeatRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var now = DateTimeOffset.UtcNow;
        _metrics.CountHeartbeat(device.OrganizationId);
        if (!string.IsNullOrWhiteSpace(request.DeviceName))
            device.DeviceName = request.DeviceName.Trim();
        if (!string.IsNullOrWhiteSpace(request.Platform))
            device.Platform = request.Platform.Trim();
        if (!string.IsNullOrWhiteSpace(request.AppVersion))
            device.AppVersion = request.AppVersion.Trim();
        device.LastSeenAt = now;

        // The status is what the endpoint measured; an endpoint that reports none has none.
        device.StatusJson = request.Status?.ToJson();
        device.StatusReportedAt = request.Status is null ? null : now;

        var policy = await _policies.GetEffectivePolicyAsync(device, ct);
        var pending = await _db.RemoteCommands.CountAsync(
            c => c.DeviceRecordId == device.Id && c.Status == "Pending" && c.ExpiresAt > now, ct);
        var openAlerts = await _db.Alerts.CountAsync(
            a => a.DeviceRecordId == device.Id && (a.Status == "New" || a.Status == "Acknowledged"), ct);

        await _db.SaveChangesAsync(ct);
        return new AgentHeartbeatResponse
        {
            ServerTime = now,
            Isolated = device.Isolated,
            PolicyVersion = policy?.Version ?? 0,
            PendingCommands = pending,
            OpenAlerts = openAlerts
        };
    }

    [HttpPost("telemetry")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<TelemetryBatchResponse>> Telemetry([FromBody] TelemetryBatchRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        try
        {
            return Ok(await _telemetry.IngestAsync(device, request, ct));
        }
        catch (DbUpdateException)
        {
            // Another upload stored an event with the same dedupe key between the check and the insert.
            return Conflict(new { error = "A concurrent upload stored one of these events. Retry the batch." });
        }
    }

    [HttpPost("posture")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<PostureResponse>> Posture([FromBody] PostureReportRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        return Ok(await _telemetry.ReportPostureAsync(device, request, ct));
    }

    [HttpGet("policy")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<AgentPolicyResponse>> Policy(CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var policy = await _policies.GetEffectivePolicyAsync(device, ct);
        if (policy is null)
            return new AgentPolicyResponse { Version = 0 };

        return new AgentPolicyResponse
        {
            PolicyId = policy.Id,
            Name = policy.Name,
            Version = policy.Version,
            Settings = PolicyService.Deserialize(policy.SettingsJson),
            UpdatedAt = policy.UpdatedAt
        };
    }

    /// <summary>Confirms that the endpoint applied exactly this policy version.</summary>
    [HttpPost("policy/ack")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<IActionResult> AcknowledgePolicy([FromBody] PolicyAckRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var policy = await _policies.GetEffectivePolicyAsync(device, ct);
        if (policy is null || policy.Id != request.PolicyId || policy.Version != request.Version)
            return Conflict(new { error = "The acknowledged policy version is no longer the effective one." });

        device.AppliedPolicyId = policy.Id;
        device.AppliedPolicyVersion = policy.Version;
        device.AppliedPolicyAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
        return NoContent();
    }

    [HttpGet("commands")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<List<AgentCommandDto>>> Commands(CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var commands = await _commands.PollAsync(device, ct);
        return commands
            .Where(c => c.Signature is not null && c.KeyId is not null)
            .Select(ToAgentCommand)
            .ToList();
    }

    [HttpPost("commands/{commandId:guid}/ack")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<IActionResult> AcknowledgeCommand(Guid commandId, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var result = await _commands.AcknowledgeAsync(device, commandId, ct);
        return result.Command is null
            ? StatusCode(result.StatusCode, new { error = result.Error })
            : NoContent();
    }

    [HttpPost("commands/{commandId:guid}/complete")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<IActionResult> CompleteCommand(Guid commandId, [FromBody] CommandCompleteRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var result = await _commands.CompleteAsync(device, commandId, request, ct);
        if (result.Command is null)
            return StatusCode(result.StatusCode, new { error = result.Error });

        // A patch command's outcome is also the ring's result row (and may trigger a rollback).
        await _patches.RecordResultAsync(device, result.Command, request, ct);

        _db.AuditLogs.Add(new AuditLog
        {
            OrganizationId = device.OrganizationId,
            Action = result.Command.Status == "Completed" ? "command.completed" : "command.failed",
            Detail = $"{result.Command.Type} on {device.DeviceName}: {result.Command.ErrorMessage ?? "ok"}",
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString()
        });
        await _db.SaveChangesAsync(ct);
        return NoContent();
    }

    /// <summary>Replaces this endpoint's software inventory with what the local package manager reports.</summary>
    [HttpPost("inventory")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<InventoryResponse>> Inventory([FromBody] InventoryUploadRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var packages = request.Packages
            .Where(p => !string.IsNullOrWhiteSpace(p.Id))
            .Select(p => new InventoryPackageInput
            {
                Id = p.Id.Trim(),
                Name = p.Name?.Trim() ?? string.Empty,
                InstalledVersion = p.InstalledVersion?.Trim() ?? string.Empty,
                AvailableVersion = p.AvailableVersion?.Trim() ?? string.Empty
            })
            .ToList();
        var json = System.Text.Json.JsonSerializer.Serialize(packages, new System.Text.Json.JsonSerializerOptions(JsonSerializerDefaults.Web));

        var inventory = await _db.DeviceInventories.FirstOrDefaultAsync(i => i.DeviceRecordId == device.Id, ct);
        if (inventory is null)
        {
            inventory = new DeviceInventory { OrganizationId = device.OrganizationId, DeviceRecordId = device.Id };
            _db.DeviceInventories.Add(inventory);
        }

        inventory.CollectedAt = DateTimeOffset.UtcNow;
        inventory.PackageManagerAvailable = request.PackageManagerAvailable;
        inventory.PackageCount = packages.Count;
        inventory.OutdatedCount = packages.Count(p => !string.IsNullOrWhiteSpace(p.AvailableVersion));
        inventory.PackagesJson = json.Length <= 200000 ? json : json[..200000];

        await _db.SaveChangesAsync(ct);
        return Ok(ToInventoryResponse(inventory, device.DeviceName));
    }

    /// <summary>
    /// Body of an approved script. The signed RunScript command pins the SHA-256 of this exact
    /// body, so fetching it cannot change what runs.
    /// </summary>
    [HttpGet("scripts/{scriptId:guid}")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<AgentScriptDto>> Script(Guid scriptId, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var script = await _db.ManagedScripts.AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == scriptId && s.OrganizationId == device.OrganizationId && s.Status == "Approved", ct);
        if (script is null)
            return NotFound(new { error = "The script is not available for this endpoint." });

        return Ok(new AgentScriptDto
        {
            Id = script.Id,
            Version = script.Version,
            Sha256 = script.Sha256,
            Body = script.Body,
            TimeoutSeconds = script.TimeoutSeconds,
            MaxOutputChars = script.MaxOutputChars,
            AllowedCommands = ScriptCatalogService.ReadAllowedCommands(script.AllowedCommandsJson)
        });
    }

    /// <summary>Looks hashes up in the shared Threat Cloud (anonymous counts only).</summary>
    [HttpPost("threat-intel/lookup")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<List<ThreatIndicatorResponse>>> LookupThreatIntel([FromBody] ThreatIntelLookupRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var hashes = request.Sha256
            .Where(h => !string.IsNullOrWhiteSpace(h))
            .Select(h => h.Trim().ToLowerInvariant())
            .Distinct()
            .Take(500)
            .ToList();
        if (hashes.Count == 0)
            return BadRequest(new { error = "At least one sha256 is required." });

        var indicators = await _db.ThreatIndicators.AsNoTracking()
            .Where(i => i.Type == "Sha256" && hashes.Contains(i.Value))
            .ToListAsync(ct);
        return indicators.Select(ThreatIntelController.ToResponse).ToList();
    }

    /// <summary>
    /// Live hash-reputation proxy status. The API keys stay on this server
    /// (secure intermediary) — the Windows app never holds them.
    /// </summary>
    [HttpGet("threat-intel/status")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<IActionResult> ThreatIntelStatus(CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();
        return Ok(new
        {
            malwareBazaar = new
            {
                state = _malwareBazaar.IsConfigured ? "configured" : "not-configured",
                source = "MalwareBazaar (abuse.ch)",
                fairUse = "Community API (free under abuse.ch fair-use). Commercial use may require the paid enhanced API — not enabled.",
                sampleDownloads = "disabled by design"
            },
            virusTotal = new
            {
                state = _virusTotal.IsConfigured ? "configured" : "not-configured",
                source = "VirusTotal"
            }
        });
    }

    /// <summary>
    /// VirusTotal-style hash reputation through the secure intermediary:
    /// MalwareBazaar (abuse.ch) primary, VirusTotal when the server has a key.
    /// Honest states throughout — "unknown" is never reported as "clean".
    /// </summary>
    [HttpPost("threat-intel/hash")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<IActionResult> ThreatIntelHashLookup([FromBody] ThreatIntelHashRequest request, CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var hash = (request.Hash ?? string.Empty).Trim().ToLowerInvariant();
        var mb = await _malwareBazaar.LookupAsync(hash, ct).ConfigureAwait(false);

        object? vt = null;
        if (_virusTotal.IsConfigured)
        {
            var verdict = await _virusTotal.CheckAsync(hash, ct).ConfigureAwait(false);
            vt = verdict is null
                ? new { state = "error", detail = "VirusTotal lookup failed." }
                : new { state = verdict.Verdict, detail = verdict.Detail, source = verdict.Source };
        }

        return Ok(new
        {
            hash,
            source = "MalwareBazaar (abuse.ch) via BECETTI secure intermediary",
            fetchedAt = DateTimeOffset.UtcNow,
            malwareBazaar = new
            {
                state = mb.State,
                signature = mb.Signature,
                fileName = mb.FileName,
                fileType = mb.FileType,
                firstSeen = mb.FirstSeen,
                lastSeen = mb.LastSeen,
                tags = mb.Tags,
                deliveryMethod = mb.DeliveryMethod,
                clamav = mb.ClamAv,
                detail = mb.Detail
            },
            virusTotal = vt
        });
    }

    /// <summary>Hash for the live reputation proxy.</summary>
    public sealed record ThreatIntelHashRequest(string? Hash);

    /// <summary>
    /// The plugin versions this endpoint's organization has enabled. Each one carries the server's
    /// signature; the endpoint verifies it and the content hash before the YARA compiler sees it.
    /// </summary>
    [HttpGet("plugins")]
    [Authorize(AuthenticationSchemes = DeviceAuthenticationHandler.SchemeName)]
    public async Task<ActionResult<List<AgentPluginDto>>> Plugins(CancellationToken ct)
    {
        var device = await GetCurrentDeviceAsync(ct);
        if (device is null)
            return Unauthorized();

        var plugins = await _db.Plugins.AsNoTracking()
            .Where(p => p.OrganizationId == device.OrganizationId && p.EnabledVersionId != null)
            .OrderBy(p => p.Name)
            .ToListAsync(ct);
        var versionIds = plugins.Select(p => p.EnabledVersionId!.Value).ToList();
        var versions = await _db.PluginVersions.AsNoTracking()
            .Where(v => versionIds.Contains(v.Id))
            .ToDictionaryAsync(v => v.Id, ct);

        var result = new List<AgentPluginDto>(plugins.Count);
        foreach (var plugin in plugins)
        {
            if (versions.TryGetValue(plugin.EnabledVersionId!.Value, out var version))
                result.Add(PluginCatalogService.ToAgentDto(plugin, version));
        }

        return Ok(result);
    }

    private static InventoryResponse ToInventoryResponse(DeviceInventory inventory, string deviceName) => new()
    {
        DeviceRecordId = inventory.DeviceRecordId,
        DeviceName = deviceName,
        CollectedAt = inventory.CollectedAt,
        PackageCount = inventory.PackageCount,
        OutdatedCount = inventory.OutdatedCount,
        PackageManagerAvailable = inventory.PackageManagerAvailable,
        Packages = System.Text.Json.JsonSerializer.Deserialize<List<InventoryPackageInput>>(
            inventory.PackagesJson, new System.Text.Json.JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? new List<InventoryPackageInput>()
    };

    private static AgentCommandDto ToAgentCommand(RemoteCommand command) => new()
    {
        Id = command.Id,
        OrganizationId = command.OrganizationId,
        DeviceRecordId = command.DeviceRecordId,
        Type = command.Type,
        ParametersJson = command.ParametersJson,
        CreatedAt = command.CreatedAt,
        ExpiresAt = command.ExpiresAt,
        KeyId = command.KeyId!,
        Signature = command.Signature!
    };

    private async Task<Device?> GetCurrentDeviceAsync(CancellationToken ct)
    {
        var raw = User.FindFirstValue(DeviceAuthenticationHandler.DeviceRecordIdClaim);
        if (!Guid.TryParse(raw, out var deviceRecordId))
            return null;
        return await _db.Devices.FirstOrDefaultAsync(d => d.Id == deviceRecordId, ct);
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
