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
/// Software inventory reported by the endpoints: what the local package manager tracks and which
/// packages have an update available. Read-only for the console; the endpoints upload it.
/// </summary>
[ApiController]
[Route("api/v1/inventory")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class InventoryController : TenantControllerBase
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public InventoryController(AppDbContext db, TenantAccessService access)
        : base(db, access)
    {
    }

    [HttpGet]
    public async Task<ActionResult<List<InventoryResponse>>> List(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var rows = await (
            from inventory in Db.DeviceInventories.AsNoTracking()
            join device in Db.Devices.AsNoTracking() on inventory.DeviceRecordId equals device.Id
            where inventory.OrganizationId == Tenant.OrganizationId
            orderby device.DeviceName
            select new { inventory, device.DeviceName }).ToListAsync(ct);

        return rows.Select(r => ToResponse(r.inventory, r.DeviceName)).ToList();
    }

    [HttpGet("{deviceRecordId:guid}")]
    public async Task<ActionResult<InventoryResponse>> Get(Guid deviceRecordId, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        var row = await (
            from inventory in Db.DeviceInventories.AsNoTracking()
            join device in Db.Devices.AsNoTracking() on inventory.DeviceRecordId equals device.Id
            where inventory.OrganizationId == Tenant.OrganizationId && inventory.DeviceRecordId == deviceRecordId
            select new { inventory, device.DeviceName }).FirstOrDefaultAsync(ct);

        return row is null ? NotFound() : ToResponse(row.inventory, row.DeviceName);
    }

    private static InventoryResponse ToResponse(DeviceInventory inventory, string deviceName) => new()
    {
        DeviceRecordId = inventory.DeviceRecordId,
        DeviceName = deviceName,
        CollectedAt = inventory.CollectedAt,
        PackageCount = inventory.PackageCount,
        OutdatedCount = inventory.OutdatedCount,
        PackageManagerAvailable = inventory.PackageManagerAvailable,
        Packages = SafeDeserialize(inventory.PackagesJson)
    };

    /// <summary>Stored JSON is never trusted: a malformed row is reported as an empty inventory.</summary>
    private static List<InventoryPackageInput> SafeDeserialize(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return new List<InventoryPackageInput>();
        try
        {
            return JsonSerializer.Deserialize<List<InventoryPackageInput>>(json, Json) ?? new List<InventoryPackageInput>();
        }
        catch (JsonException)
        {
            return new List<InventoryPackageInput>();
        }
    }
}
