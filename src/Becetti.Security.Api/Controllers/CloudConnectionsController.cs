using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Read-only cloud posture connections. A credential is write-only: it is encrypted with the
/// server master key when it is stored and is never returned. Running a check calls the provider's
/// own APIs with fixed endpoints and least-privilege scopes.
/// </summary>
[ApiController]
[Route("api/v1/cloud-connections")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class CloudConnectionsController : TenantControllerBase
{
    private readonly CloudPostureService _cloud;
    private readonly SecretProtector _protector;

    public CloudConnectionsController(
        AppDbContext db, TenantAccessService access, CloudPostureService cloud, SecretProtector protector)
        : base(db, access)
    {
        _cloud = cloud;
        _protector = protector;
    }

    [HttpGet]
    public async Task<ActionResult<List<CloudConnectionResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var connections = await Db.CloudConnections.AsNoTracking()
            .Where(c => c.OrganizationId == Tenant.OrganizationId)
            .OrderBy(c => c.Provider).ThenBy(c => c.DisplayName)
            .ToListAsync(ct);
        return connections.Select(CloudPostureService.ToResponse).ToList();
    }

    [HttpGet("{connectionId:guid}")]
    public async Task<ActionResult<CloudConnectionResponse>> Get(Guid connectionId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var connection = await FindAsync(connectionId, ct);
        return connection is null ? NotFound() : CloudPostureService.ToResponse(connection);
    }

    [HttpPost]
    public async Task<ActionResult<CloudConnectionResponse>> Create([FromBody] UpsertCloudConnectionRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if (!_protector.IsConfigured)
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = "The server master key is not configured, so a credential cannot be stored safely." });

        var scopeError = CloudPostureService.ValidateScope(request.Provider, request.Scope);
        if (scopeError is not null)
            return BadRequest(new { error = scopeError });
        var credentialError = ValidateCredential(request.Provider, request.Secret);
        if (credentialError is not null)
            return BadRequest(new { error = credentialError });

        var connection = new CloudConnection
        {
            OrganizationId = Tenant.OrganizationId,
            Provider = request.Provider,
            DisplayName = request.DisplayName.Trim(),
            Scope = request.Scope.Trim(),
            SecretCipher = _protector.Protect(request.Secret.Trim()),
            SecretKind = string.IsNullOrWhiteSpace(request.SecretKind) ? null : request.SecretKind.Trim(),
            Enabled = request.Enabled,
            CreatedByUserId = Tenant.UserId
        };
        Db.CloudConnections.Add(connection);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("cloud.connection.create", $"{connection.Provider} {connection.DisplayName} ({connection.Scope})", ct);
        return CloudPostureService.ToResponse(connection);
    }

    [HttpPut("{connectionId:guid}")]
    public async Task<ActionResult<CloudConnectionResponse>> Update(
        Guid connectionId, [FromBody] UpsertCloudConnectionRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var connection = await FindAsync(connectionId, ct);
        if (connection is null)
            return NotFound();
        if (connection.Provider != request.Provider)
            return Conflict(new { error = "The provider of a connection cannot be changed; create a new connection." });

        var scopeError = CloudPostureService.ValidateScope(request.Provider, request.Scope);
        if (scopeError is not null)
            return BadRequest(new { error = scopeError });
        var credentialError = ValidateCredential(request.Provider, request.Secret);
        if (credentialError is not null)
            return BadRequest(new { error = credentialError });

        connection.DisplayName = request.DisplayName.Trim();
        connection.Scope = request.Scope.Trim();
        connection.SecretCipher = _protector.Protect(request.Secret.Trim());
        connection.SecretKind = string.IsNullOrWhiteSpace(request.SecretKind) ? null : request.SecretKind.Trim();
        connection.Enabled = request.Enabled;
        connection.UpdatedAt = DateTimeOffset.UtcNow;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("cloud.connection.update", $"{connection.Provider} {connection.DisplayName}", ct);
        return CloudPostureService.ToResponse(connection);
    }

    [HttpDelete("{connectionId:guid}")]
    public async Task<IActionResult> Delete(Guid connectionId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var connection = await FindAsync(connectionId, ct);
        if (connection is null)
            return NotFound();

        Db.CloudConnections.Remove(connection);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("cloud.connection.delete", $"{connection.Provider} {connection.DisplayName}", ct);
        return NoContent();
    }

    /// <summary>Runs the provider's checks now and returns what was found.</summary>
    [HttpPost("{connectionId:guid}/check")]
    public async Task<ActionResult<CloudConnectionResponse>> Check(Guid connectionId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Analyst", ct);
        if (denied is not null)
            return denied;

        var connection = await FindAsync(connectionId, ct);
        if (connection is null)
            return NotFound();
        if (!connection.Enabled)
            return Conflict(new { error = "The connection is disabled." });

        try
        {
            await _cloud.CheckAsync(connection, ct);
        }
        catch (CloudCheckException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { error = ex.Message });
        }

        await AuditAsync("cloud.connection.check", $"{connection.Provider} {connection.DisplayName}: {connection.LastStatus}", ct);
        return CloudPostureService.ToResponse(connection);
    }

    private static string? ValidateCredential(string provider, string secret)
    {
        var separator = secret.IndexOf(':');
        return provider switch
        {
            "Microsoft365" when separator <= 0 || separator == secret.Length - 1 =>
                "The Microsoft 365 credential must be \"clientId:clientSecret\".",
            "Aws" when separator <= 0 || separator == secret.Length - 1 =>
                "The AWS credential must be \"accessKeyId:secretAccessKey\".",
            "Github" when secret.Contains(':') => "The GitHub credential must be a single token.",
            _ => null
        };
    }

    private Task<CloudConnection?> FindAsync(Guid connectionId, CancellationToken ct) =>
        Db.CloudConnections.FirstOrDefaultAsync(c => c.Id == connectionId && c.OrganizationId == Tenant.OrganizationId, ct);
}
