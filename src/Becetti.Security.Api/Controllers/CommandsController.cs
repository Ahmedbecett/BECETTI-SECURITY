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
/// Remote response: issue signed, expiring, idempotent commands to endpoints and follow their
/// execution. Disruptive commands (Isolate, Quarantine, CollectEvidence) require an explicit
/// confirmation flag, and every issue/cancel is written to the audit trail.
/// </summary>
[ApiController]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class CommandsController : TenantControllerBase
{
    private readonly RemoteCommandService _commands;

    public CommandsController(AppDbContext db, TenantAccessService access, RemoteCommandService commands)
        : base(db, access)
    {
        _commands = commands;
    }

    [HttpPost("api/v1/devices/{deviceRecordId:guid}/commands")]
    public async Task<ActionResult<CommandResponse>> Create(Guid deviceRecordId, [FromBody] CreateCommandRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var device = await Db.Devices.AsNoTracking()
            .FirstOrDefaultAsync(d => d.Id == deviceRecordId && d.OrganizationId == Tenant.OrganizationId, ct);
        if (device is null)
            return NotFound();

        string? parameters;
        try
        {
            parameters = RemoteCommandService.NormalizeParameters(request.Parameters);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { error = ex.Message });
        }

        var result = await _commands.CreateAsync(
            Tenant, device, request.Type, parameters, request.IdempotencyKey.Trim(),
            request.Confirm, request.TtlSeconds, ct);
        if (result.Command is null)
            return StatusCode(result.StatusCode, new { error = result.Error });

        await AuditAsync("command.create", $"{result.Command.Type} -> {device.DeviceName}", ct);
        return StatusCode(result.StatusCode, ToResponse(result.Command, device.DeviceName));
    }

    [HttpGet("api/v1/commands")]
    public async Task<ActionResult<List<CommandResponse>>> List(
        [FromQuery] Guid? deviceRecordId,
        [FromQuery] string? status,
        [FromQuery, Range(1, 500)] int? limit,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var query = Db.RemoteCommands.AsNoTracking().Where(c => c.OrganizationId == Tenant.OrganizationId);
        if (deviceRecordId is Guid device)
            query = query.Where(c => c.DeviceRecordId == device);
        if (!string.IsNullOrWhiteSpace(status))
            query = query.Where(c => c.Status == status);

        var commands = await query.OrderByDescending(c => c.CreatedAt).Take(limit ?? 100).ToListAsync(ct);
        var names = await Db.Devices.AsNoTracking()
            .Where(d => d.OrganizationId == Tenant.OrganizationId)
            .ToDictionaryAsync(d => d.Id, d => d.DeviceName, ct);

        return commands.Select(c => ToResponse(c, names.GetValueOrDefault(c.DeviceRecordId, string.Empty))).ToList();
    }

    [HttpPost("api/v1/commands/{commandId:guid}/cancel")]
    public async Task<ActionResult<CommandResponse>> Cancel(Guid commandId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var command = await Db.RemoteCommands
            .FirstOrDefaultAsync(c => c.Id == commandId && c.OrganizationId == Tenant.OrganizationId, ct);
        if (command is null)
            return NotFound();
        if (command.Status is not ("Pending" or "Delivered"))
            return Conflict(new { error = $"A command that is {command.Status} can no longer be cancelled." });

        command.Status = "Cancelled";
        await Db.SaveChangesAsync(ct);
        await AuditAsync("command.cancel", $"{command.Type} ({command.Id})", ct);

        var deviceName = await Db.Devices.AsNoTracking()
            .Where(d => d.Id == command.DeviceRecordId)
            .Select(d => d.DeviceName)
            .FirstOrDefaultAsync(ct) ?? string.Empty;
        return Ok(ToResponse(command, deviceName));
    }

    private static CommandResponse ToResponse(RemoteCommand command, string deviceName) => new()
    {
        Id = command.Id,
        DeviceRecordId = command.DeviceRecordId,
        DeviceName = deviceName,
        Type = command.Type,
        ParametersJson = command.ParametersJson,
        Status = command.Status,
        CreatedByUserId = command.CreatedByUserId,
        CreatedAt = command.CreatedAt,
        ExpiresAt = command.ExpiresAt,
        DeliveredAt = command.DeliveredAt,
        AcknowledgedAt = command.AcknowledgedAt,
        CompletedAt = command.CompletedAt,
        ResultJson = command.ResultJson,
        ErrorMessage = command.ErrorMessage,
        KeyId = command.KeyId
    };
}
