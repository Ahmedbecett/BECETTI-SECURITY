using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

public sealed class CommandCreateResult
{
    public RemoteCommand? Command { get; init; }
    public string? Error { get; init; }
    public int StatusCode { get; init; }
}

/// <summary>
/// Issues and tracks signed, expiring, idempotent instructions for endpoints.
/// Every state change is persisted, so the console shows exactly what was asked, what was
/// delivered, what the endpoint acknowledged and what it reported.
/// </summary>
public sealed class RemoteCommandService
{
    public static readonly string[] Types =
    {
        "Isolate", "Release", "Scan", "CollectEvidence", "Quarantine", "RefreshPolicy",
        "InstallPatch", "RunScript"
    };

    // Changes the endpoint's software or runs reviewed code: an explicit confirmation is required.
    private static readonly string[] Destructive = { "Isolate", "Quarantine", "CollectEvidence", "InstallPatch", "RunScript" };
    private static readonly JsonSerializerOptions Compact = new() { WriteIndented = false };

    private readonly AppDbContext _db;
    private readonly CommandSigner _signer;

    public RemoteCommandService(AppDbContext db, CommandSigner signer)
    {
        _db = db;
        _signer = signer;
    }

    public static bool IsKnownType(string? type) =>
        type is not null && Types.Any(t => string.Equals(t, type, StringComparison.OrdinalIgnoreCase));

    public static bool IsDestructive(string type) => Destructive.Contains(type, StringComparer.OrdinalIgnoreCase);

    public static string? NormalizeType(string? type) =>
        Types.FirstOrDefault(t => string.Equals(t, type, StringComparison.OrdinalIgnoreCase));

    /// <summary>Compacts caller-supplied JSON so the bytes that are signed are canonical.</summary>
    public static string? NormalizeParameters(JsonElement? parameters)
    {
        if (parameters is null)
            return null;

        var value = parameters.Value;
        if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return null;
        if (value.ValueKind != JsonValueKind.Object)
            throw new ArgumentException("parameters must be a JSON object.");

        var raw = JsonSerializer.Serialize(value, Compact);
        if (raw.Length > 4000)
            throw new ArgumentException("parameters exceed 4000 characters.");
        return raw;
    }

    public async Task<CommandCreateResult> CreateAsync(
        TenantContext? tenant,
        Device device,
        string type,
        string? parametersJson,
        string idempotencyKey,
        bool confirmed,
        int? ttlSeconds,
        CancellationToken ct)
    {
        var normalized = NormalizeType(type);
        if (normalized is null)
            return new CommandCreateResult { Error = "Unknown command type.", StatusCode = StatusCodes.Status400BadRequest };
        if (IsDestructive(normalized) && !confirmed)
            return new CommandCreateResult
            {
                Error = $"{normalized} is a disruptive action; set confirm=true to issue it.",
                StatusCode = StatusCodes.Status400BadRequest
            };
        if (parametersJson is { Length: > 4000 })
            return new CommandCreateResult { Error = "parameters exceed 4000 characters.", StatusCode = StatusCodes.Status400BadRequest };
        if (!_signer.IsConfigured || _signer.KeyId is null)
            return new CommandCreateResult
            {
                Error = "Command signing is not configured on this server (CommandSigning:Pkcs8PrivateKeyBase64).",
                StatusCode = StatusCodes.Status503ServiceUnavailable
            };

        var existing = await _db.RemoteCommands.AsNoTracking()
            .FirstOrDefaultAsync(c => c.OrganizationId == device.OrganizationId && c.IdempotencyKey == idempotencyKey, ct);
        if (existing is not null)
        {
            if (existing.DeviceRecordId != device.Id || existing.Type != normalized)
                return new CommandCreateResult
                {
                    Error = "The idempotency key was already used for a different command.",
                    StatusCode = StatusCodes.Status409Conflict
                };
            return new CommandCreateResult { Command = existing, StatusCode = StatusCodes.Status200OK };
        }

        // Millisecond precision: the signed payload uses Unix milliseconds, so the stored value
        // must survive a round trip through the API and the endpoint without losing digits.
        var created = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        var ttl = Math.Clamp(ttlSeconds ?? 900, 60, 86400);
        var expires = DateTimeOffset.FromUnixTimeMilliseconds(created.ToUnixTimeMilliseconds() + ttl * 1000L);

        var command = new RemoteCommand
        {
            Id = Guid.NewGuid(),
            OrganizationId = device.OrganizationId,
            DeviceRecordId = device.Id,
            Type = normalized,
            ParametersJson = parametersJson,
            Status = "Pending",
            IdempotencyKey = idempotencyKey,
            CreatedByUserId = tenant?.UserId,
            CreatedAt = created,
            ExpiresAt = expires,
            KeyId = _signer.KeyId
        };
        command.Signature = _signer.Sign(CommandSigner.CanonicalPayload(
            command.Id, command.OrganizationId, command.DeviceRecordId, command.Type,
            command.ParametersJson, command.CreatedAt, command.ExpiresAt, command.KeyId));

        _db.RemoteCommands.Add(command);
        await _db.SaveChangesAsync(ct);
        return new CommandCreateResult { Command = command, StatusCode = StatusCodes.Status201Created };
    }

    /// <summary>Command issued by a server-side automation rule (no human user).</summary>
    public Task<CommandCreateResult> CreateSystemCommandAsync(
        Device device, string type, string? parametersJson, string idempotencyKey, CancellationToken ct)
        => CreateAsync(null, device, type, parametersJson, idempotencyKey, confirmed: true, ttlSeconds: 900, ct);

    /// <summary>
    /// Hands the endpoint the commands it must execute now and marks them delivered. A command that
    /// was delivered but never acknowledged is offered again after five minutes, so a crash between
    /// "received" and "started" cannot silently lose an instruction.
    /// </summary>
    public async Task<List<RemoteCommand>> PollAsync(Device device, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var redeliverBefore = now.AddMinutes(-5);

        var stale = await _db.RemoteCommands
            .Where(c => c.DeviceRecordId == device.Id &&
                        (c.Status == "Pending" || c.Status == "Delivered") &&
                        c.ExpiresAt <= now)
            .ToListAsync(ct);
        foreach (var command in stale)
            command.Status = "Expired";

        var deliverable = await _db.RemoteCommands
            .Where(c => c.DeviceRecordId == device.Id && c.ExpiresAt > now &&
                        (c.Status == "Pending" ||
                         (c.Status == "Delivered" && c.DeliveredAt != null && c.DeliveredAt <= redeliverBefore)))
            .OrderBy(c => c.CreatedAt)
            .Take(20)
            .ToListAsync(ct);
        foreach (var command in deliverable)
        {
            command.Status = "Delivered";
            command.DeliveredAt = now;
        }

        if (stale.Count > 0 || deliverable.Count > 0)
            await _db.SaveChangesAsync(ct);

        return deliverable;
    }

    public async Task<CommandCreateResult> AcknowledgeAsync(Device device, Guid commandId, CancellationToken ct)
    {
        var command = await _db.RemoteCommands.FirstOrDefaultAsync(c => c.Id == commandId && c.DeviceRecordId == device.Id, ct);
        if (command is null)
            return new CommandCreateResult { Error = "Command not found.", StatusCode = StatusCodes.Status404NotFound };

        var now = DateTimeOffset.UtcNow;
        if (command.Status is "Pending" or "Delivered" && command.ExpiresAt <= now)
        {
            command.Status = "Expired";
            await _db.SaveChangesAsync(ct);
            return new CommandCreateResult { Error = "The command has expired.", StatusCode = StatusCodes.Status410Gone };
        }

        if (command.Status is not ("Pending" or "Delivered"))
            return new CommandCreateResult { Error = $"The command is already {command.Status}.", StatusCode = StatusCodes.Status409Conflict };

        command.Status = "Acknowledged";
        command.AcknowledgedAt = now;
        await _db.SaveChangesAsync(ct);
        return new CommandCreateResult { Command = command, StatusCode = StatusCodes.Status200OK };
    }

    public async Task<CommandCreateResult> CompleteAsync(Device device, Guid commandId, CommandCompleteRequest request, CancellationToken ct)
    {
        var command = await _db.RemoteCommands.FirstOrDefaultAsync(c => c.Id == commandId && c.DeviceRecordId == device.Id, ct);
        if (command is null)
            return new CommandCreateResult { Error = "Command not found.", StatusCode = StatusCodes.Status404NotFound };
        if (command.Status is "Completed" or "Failed")
            return new CommandCreateResult { Error = $"The command is already {command.Status}.", StatusCode = StatusCodes.Status409Conflict };
        if (command.Status is "Expired" or "Cancelled")
            return new CommandCreateResult
            {
                Error = $"The command was {command.Status.ToLowerInvariant()} and must not be executed.",
                StatusCode = StatusCodes.Status409Conflict
            };

        var now = DateTimeOffset.UtcNow;
        command.Status = request.Success ? "Completed" : "Failed";
        command.CompletedAt = now;
        command.AcknowledgedAt ??= now;

        string? resultJson = null;
        if (request.Result.HasValue && request.Result.Value.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
            resultJson = JsonSerializer.Serialize(request.Result.Value, Compact);
        if (resultJson is { Length: > 8000 })
            resultJson = resultJson[..8000];
        command.ResultJson = resultJson;
        command.ErrorMessage = string.IsNullOrWhiteSpace(request.ErrorMessage) ? null : request.ErrorMessage.Trim();

        if (request.Success)
        {
            if (command.Type == "Isolate")
                device.Isolated = true;
            else if (command.Type == "Release")
                device.Isolated = false;
        }

        await _db.SaveChangesAsync(ct);
        return new CommandCreateResult { Command = command, StatusCode = StatusCodes.Status200OK };
    }
}
