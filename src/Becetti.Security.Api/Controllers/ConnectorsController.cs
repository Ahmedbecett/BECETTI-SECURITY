using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Managed outbound integrations (SIEM, chat, PSA). Secrets are write-only and stored encrypted;
/// deliveries are queued with retry and a dead-letter state.
/// </summary>
[ApiController]
[Route("api/v1/connectors")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class ConnectorsController : TenantControllerBase
{
    private readonly ConnectorService _connectors;
    private readonly SecretProtector _protector;

    public ConnectorsController(
        AppDbContext db,
        TenantAccessService access,
        ConnectorService connectors,
        SecretProtector protector)
        : base(db, access)
    {
        _connectors = connectors;
        _protector = protector;
    }

    [HttpGet]
    public async Task<ActionResult<List<ConnectorResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var connectors = await Db.OutboundConnectors.AsNoTracking()
            .Where(c => c.OrganizationId == Tenant.OrganizationId)
            .OrderBy(c => c.Name)
            .ToListAsync(ct);
        return connectors.Select(ToResponse).ToList();
    }

    [HttpGet("{connectorId:guid}")]
    public async Task<ActionResult<ConnectorResponse>> Get(Guid connectorId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var connector = await Db.OutboundConnectors.AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == connectorId && c.OrganizationId == Tenant.OrganizationId, ct);
        return connector is null ? NotFound() : ToResponse(connector);
    }

    [HttpPost]
    public async Task<ActionResult<ConnectorResponse>> Create([FromBody] UpsertConnectorRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var type = ConnectorService.NormalizeType(request.Type);
        if (type is null)
            return BadRequest(new { error = "Unknown connector type." });
        var minSeverity = TelemetryService.NormalizeSeverity(request.MinSeverity);
        if (minSeverity is null)
            return BadRequest(new { error = "minSeverity must be one of Info, Low, Medium, High, Critical." });
        if (!TryValidateOptions(request.OptionsJson, out var optionsError))
            return BadRequest(new { error = optionsError });

        var endpoint = ConnectorService.RequiresEndpoint(type) || !string.IsNullOrWhiteSpace(request.Endpoint)
            ? request.Endpoint?.Trim()
            : null;
        var endpointCheck = _connectors.ValidateEndpoint(type, endpoint);
        if (!endpointCheck.Ok)
            return BadRequest(new { error = endpointCheck.Error });

        string? cipher = null;
        if (!string.IsNullOrWhiteSpace(request.AuthSecret))
        {
            if (!_protector.IsConfigured)
                return StatusCode(StatusCodes.Status503ServiceUnavailable,
                    new { error = "MasterKey:Base64 is not configured on this server, so connector secrets cannot be stored." });
            cipher = _protector.Protect(request.AuthSecret.Trim());
        }

        var now = DateTimeOffset.UtcNow;
        var connector = new OutboundConnector
        {
            OrganizationId = Tenant.OrganizationId,
            Name = request.Name.Trim(),
            Type = type,
            Endpoint = endpoint,
            AuthHeaderName = string.IsNullOrWhiteSpace(request.AuthHeaderName) ? null : request.AuthHeaderName.Trim(),
            AuthSecretCipher = cipher,
            Enabled = request.Enabled,
            MinSeverity = minSeverity,
            OptionsJson = string.IsNullOrWhiteSpace(request.OptionsJson) ? null : request.OptionsJson,
            CreatedAt = now,
            UpdatedAt = now
        };
        Db.OutboundConnectors.Add(connector);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("connector.create", $"{connector.Name} ({connector.Type})", ct);
        return Ok(ToResponse(connector));
    }

    [HttpPut("{connectorId:guid}")]
    public async Task<ActionResult<ConnectorResponse>> Update(Guid connectorId, [FromBody] UpsertConnectorRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var connector = await Db.OutboundConnectors.FirstOrDefaultAsync(
            c => c.Id == connectorId && c.OrganizationId == Tenant.OrganizationId, ct);
        if (connector is null)
            return NotFound();

        var type = ConnectorService.NormalizeType(request.Type);
        if (type is null)
            return BadRequest(new { error = "Unknown connector type." });
        var minSeverity = TelemetryService.NormalizeSeverity(request.MinSeverity);
        if (minSeverity is null)
            return BadRequest(new { error = "minSeverity must be one of Info, Low, Medium, High, Critical." });
        if (!TryValidateOptions(request.OptionsJson, out var optionsError))
            return BadRequest(new { error = optionsError });

        var endpoint = request.Endpoint?.Trim();
        var endpointCheck = _connectors.ValidateEndpoint(type, endpoint);
        if (!endpointCheck.Ok)
            return BadRequest(new { error = endpointCheck.Error });

        if (!string.IsNullOrWhiteSpace(request.AuthSecret))
        {
            if (!_protector.IsConfigured)
                return StatusCode(StatusCodes.Status503ServiceUnavailable,
                    new { error = "MasterKey:Base64 is not configured on this server, so connector secrets cannot be stored." });
            connector.AuthSecretCipher = _protector.Protect(request.AuthSecret.Trim());
        }

        connector.Name = request.Name.Trim();
        connector.Type = type;
        connector.Endpoint = endpoint;
        connector.AuthHeaderName = string.IsNullOrWhiteSpace(request.AuthHeaderName) ? null : request.AuthHeaderName.Trim();
        connector.Enabled = request.Enabled;
        connector.MinSeverity = minSeverity;
        connector.OptionsJson = string.IsNullOrWhiteSpace(request.OptionsJson) ? null : request.OptionsJson;
        connector.UpdatedAt = DateTimeOffset.UtcNow;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("connector.update", $"{connector.Name} ({connector.Type})", ct);
        return Ok(ToResponse(connector));
    }

    [HttpDelete("{connectorId:guid}")]
    public async Task<IActionResult> Delete(Guid connectorId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var connector = await Db.OutboundConnectors.FirstOrDefaultAsync(
            c => c.Id == connectorId && c.OrganizationId == Tenant.OrganizationId, ct);
        if (connector is null)
            return NotFound();

        Db.OutboundConnectors.Remove(connector);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("connector.delete", connector.Name, ct);
        return NoContent();
    }

    /// <summary>Queues a real test message through the connector's normal delivery path.</summary>
    [HttpPost("{connectorId:guid}/test")]
    public async Task<IActionResult> Test(Guid connectorId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var connector = await Db.OutboundConnectors.AsNoTracking().FirstOrDefaultAsync(
            c => c.Id == connectorId && c.OrganizationId == Tenant.OrganizationId, ct);
        if (connector is null)
            return NotFound();

        var queued = await _connectors.EnqueueTestAsync(connector, ct);
        await AuditAsync("connector.test", connector.Name, ct);
        return Accepted(new { queued });
    }

    [HttpGet("{connectorId:guid}/deliveries")]
    public async Task<ActionResult<List<ConnectorDeliveryResponse>>> Deliveries(
        Guid connectorId,
        [FromQuery, Range(1, 500)] int? limit,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var exists = await Db.OutboundConnectors.AnyAsync(
            c => c.Id == connectorId && c.OrganizationId == Tenant.OrganizationId, ct);
        if (!exists)
            return NotFound();

        var deliveries = await Db.ConnectorDeliveries.AsNoTracking()
            .Where(d => d.ConnectorId == connectorId && d.OrganizationId == Tenant.OrganizationId)
            .OrderByDescending(d => d.CreatedAt)
            .Take(limit ?? 100)
            .ToListAsync(ct);

        return deliveries.Select(d => new ConnectorDeliveryResponse
        {
            Id = d.Id,
            ConnectorId = d.ConnectorId,
            AlertId = d.AlertId,
            Status = d.Status,
            Attempts = d.Attempts,
            CreatedAt = d.CreatedAt,
            NextAttemptAt = d.NextAttemptAt,
            DeliveredAt = d.DeliveredAt,
            LastError = d.LastError
        }).ToList();
    }

    private static bool TryValidateOptions(string? optionsJson, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(optionsJson))
            return true;

        try
        {
            using var document = JsonDocument.Parse(optionsJson);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                error = "optionsJson must be a JSON object.";
                return false;
            }
        }
        catch (JsonException)
        {
            error = "optionsJson is not valid JSON.";
            return false;
        }

        return true;
    }

    private static ConnectorResponse ToResponse(OutboundConnector connector) => new()
    {
        Id = connector.Id,
        Name = connector.Name,
        Type = connector.Type,
        Endpoint = connector.Endpoint,
        AuthHeaderName = connector.AuthHeaderName,
        HasSecret = !string.IsNullOrWhiteSpace(connector.AuthSecretCipher),
        Enabled = connector.Enabled,
        MinSeverity = connector.MinSeverity,
        OptionsJson = connector.OptionsJson,
        CreatedAt = connector.CreatedAt,
        UpdatedAt = connector.UpdatedAt,
        LastDeliveryAt = connector.LastDeliveryAt,
        LastError = connector.LastError,
        FailureCount = connector.FailureCount
    };
}
