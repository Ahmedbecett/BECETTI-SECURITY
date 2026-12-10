using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Signed, versioned plugin catalog (detection-content packs). Publishing requires a signed-in
/// administrator and a configured signing key; enabling pins one published version for the
/// tenant's endpoints. An API key can read the catalog but can never publish or enable.
/// </summary>
[ApiController]
[Route("api/v1/plugins")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class PluginsController : TenantControllerBase
{
    private readonly PluginCatalogService _catalog;

    public PluginsController(AppDbContext db, TenantAccessService access, PluginCatalogService catalog)
        : base(db, access)
    {
        _catalog = catalog;
    }

    [HttpGet]
    public async Task<ActionResult<List<PluginResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var plugins = await Db.Plugins.AsNoTracking()
            .Where(p => p.OrganizationId == Tenant.OrganizationId)
            .OrderBy(p => p.Name)
            .ToListAsync(ct);
        var versions = await Db.PluginVersions.AsNoTracking()
            .Where(v => v.Plugin.OrganizationId == Tenant.OrganizationId)
            .ToListAsync(ct);

        return plugins
            .Select(p => PluginCatalogService.ToResponse(p, versions.Where(v => v.PluginId == p.Id)))
            .ToList();
    }

    [HttpGet("{pluginId:guid}")]
    public async Task<ActionResult<PluginResponse>> Get(Guid pluginId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var plugin = await FindAsync(pluginId, ct);
        if (plugin is null)
            return NotFound();

        var versions = await Db.PluginVersions.AsNoTracking().Where(v => v.PluginId == plugin.Id).ToListAsync(ct);
        return PluginCatalogService.ToResponse(plugin, versions);
    }

    [HttpPost]
    public async Task<ActionResult<PluginResponse>> Create([FromBody] CreatePluginRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var name = request.Name.Trim();
        if (await Db.Plugins.AnyAsync(p => p.OrganizationId == Tenant.OrganizationId && p.Name == name, ct))
            return Conflict(new { error = "A plugin with this name already exists." });

        var plugin = new Plugin
        {
            OrganizationId = Tenant.OrganizationId,
            Name = name,
            Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim(),
            Category = "Yara",
            CreatedByUserId = Tenant.UserId
        };
        Db.Plugins.Add(plugin);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("plugin.create", plugin.Name, ct);
        return PluginCatalogService.ToResponse(plugin, Array.Empty<PluginVersion>());
    }

    /// <summary>Publishes a new immutable version. Nothing is stored unless the server can sign it.</summary>
    [HttpPost("{pluginId:guid}/versions")]
    public async Task<ActionResult<PluginResponse>> Publish(Guid pluginId, [FromBody] PublishPluginVersionRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if (Tenant.UserId is not Guid publisher)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "A plugin version must be published by a signed-in administrator." });
        if (!_catalog.SigningConfigured)
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = "The server signing key is not configured, so a plugin version cannot be signed and is not accepted." });

        var plugin = await FindAsync(pluginId, ct);
        if (plugin is null)
            return NotFound();

        var error = PluginCatalogService.ValidateContent(request.Content);
        if (error is not null)
            return BadRequest(new { error });

        var version = await _catalog.PublishAsync(plugin, request.Content, request.Notes, publisher, ct);
        await AuditAsync("plugin.publish", $"{plugin.Name} v{version.Version} ({version.Sha256[..12]})", ct);

        var versions = await Db.PluginVersions.AsNoTracking().Where(v => v.PluginId == plugin.Id).ToListAsync(ct);
        return PluginCatalogService.ToResponse(plugin, versions);
    }

    /// <summary>
    /// Second-person enablement: the administrator who published the pinned version cannot enable
    /// it unless they are the tenant owner, and an API key can never enable a plugin.
    /// </summary>
    [HttpPost("{pluginId:guid}/enable")]
    public async Task<ActionResult<PluginResponse>> Enable(Guid pluginId, [FromBody] EnablePluginRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var plugin = await FindAsync(pluginId, ct);
        if (plugin is null)
            return NotFound();

        var versions = await Db.PluginVersions.AsNoTracking().Where(v => v.PluginId == plugin.Id).ToListAsync(ct);
        var version = versions.FirstOrDefault(v => v.Version == request.Version);
        if (version is null)
            return NotFound(new { error = "That version has not been published." });
        if (Tenant.UserId is not Guid approver)
            return StatusCode(StatusCodes.Status403Forbidden, new { error = "A plugin must be enabled by a signed-in administrator." });
        if (!Tenant.IsOwner && version.PublishedByUserId == approver)
            return StatusCode(StatusCodes.Status403Forbidden,
                new { error = "A plugin version must be enabled by a different administrator than the one who published it (or by the owner)." });

        plugin.EnabledVersionId = version.Id;
        plugin.EnabledByUserId = approver;
        plugin.EnabledAt = DateTimeOffset.UtcNow;
        plugin.UpdatedAt = plugin.EnabledAt.Value;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("plugin.enable", $"{plugin.Name} v{version.Version}", ct);
        return PluginCatalogService.ToResponse(plugin, versions);
    }

    [HttpPost("{pluginId:guid}/disable")]
    public async Task<ActionResult<PluginResponse>> Disable(Guid pluginId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var plugin = await FindAsync(pluginId, ct);
        if (plugin is null)
            return NotFound();

        plugin.EnabledVersionId = null;
        plugin.EnabledByUserId = null;
        plugin.EnabledAt = null;
        plugin.UpdatedAt = DateTimeOffset.UtcNow;
        await Db.SaveChangesAsync(ct);
        await AuditAsync("plugin.disable", plugin.Name, ct);

        var versions = await Db.PluginVersions.AsNoTracking().Where(v => v.PluginId == plugin.Id).ToListAsync(ct);
        return PluginCatalogService.ToResponse(plugin, versions);
    }

    /// <summary>Emergency switch: no plugin of this tenant is delivered to endpoints until it is enabled again.</summary>
    [HttpPost("emergency-disable")]
    public async Task<IActionResult> EmergencyDisable(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var now = DateTimeOffset.UtcNow;
        var enabled = await Db.Plugins
            .Where(p => p.OrganizationId == Tenant.OrganizationId && p.EnabledVersionId != null)
            .ToListAsync(ct);
        foreach (var plugin in enabled)
        {
            plugin.EnabledVersionId = null;
            plugin.EnabledByUserId = null;
            plugin.EnabledAt = null;
            plugin.UpdatedAt = now;
        }

        await Db.SaveChangesAsync(ct);
        await AuditAsync("plugin.emergency_disable", $"{enabled.Count} plugin(s) disabled", ct);
        return Ok(new { pluginsDisabled = enabled.Count });
    }

    [HttpDelete("{pluginId:guid}")]
    public async Task<IActionResult> Delete(Guid pluginId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        var plugin = await FindAsync(pluginId, ct);
        if (plugin is null)
            return NotFound();
        if (plugin.EnabledVersionId is not null)
            return Conflict(new { error = "Disable the plugin before deleting it." });

        Db.Plugins.Remove(plugin);
        await Db.SaveChangesAsync(ct);
        await AuditAsync("plugin.delete", plugin.Name, ct);
        return NoContent();
    }

    private Task<Plugin?> FindAsync(Guid pluginId, CancellationToken ct) =>
        Db.Plugins.FirstOrDefaultAsync(p => p.Id == pluginId && p.OrganizationId == Tenant.OrganizationId, ct);
}
