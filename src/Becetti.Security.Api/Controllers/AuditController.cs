using System.Globalization;
using System.Text;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// The tenant's audit trail: who did what, when and from where. Reading and exporting it requires
/// the Admin role. Only events recorded for the caller's organization are ever returned.
/// </summary>
[ApiController]
[Route("api/v1/audit")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class AuditController : TenantControllerBase
{
    private const int MaxPageSize = 500;
    private const int MaxExportRows = 20000;

    public AuditController(AppDbContext db, TenantAccessService access)
        : base(db, access)
    {
    }

    /// <summary>
    /// Newest first. The cursor is opaque: it pins the exact position of the last row so that
    /// rows written while a page is being read never shift the next page.
    /// </summary>
    [HttpGet]
    public async Task<ActionResult<AuditLogPageResponse>> List(
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] string? action,
        [FromQuery] Guid? userId,
        [FromQuery] string? cursor,
        [FromQuery] int? limit,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if (from is not null && to is not null && from > to)
            return BadRequest(new { error = "'from' must not be later than 'to'." });

        var pageSize = Math.Clamp(limit ?? 100, 1, MaxPageSize);
        var query = Filtered(from, to, action, userId);
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            if (!TryParseCursor(cursor, out var cursorTime, out var cursorId))
                return BadRequest(new { error = "The cursor is not valid." });
            query = query.Where(a => a.Timestamp < cursorTime || (a.Timestamp == cursorTime && a.Id < cursorId));
        }

        var rows = await query
            .OrderByDescending(a => a.Timestamp)
            .ThenByDescending(a => a.Id)
            .Take(pageSize + 1)
            .ToListAsync(ct);

        var hasMore = rows.Count > pageSize;
        if (hasMore)
            rows.RemoveAt(rows.Count - 1);

        var items = await ToResponsesAsync(rows, ct);
        return Ok(new AuditLogPageResponse
        {
            Items = items,
            Count = items.Count,
            NextCursor = hasMore ? FormatCursor(rows[^1].Timestamp, rows[^1].Id) : null
        });
    }

    /// <summary>
    /// Exports the filtered audit trail as CSV (default) or PDF. At most 20,000 rows are exported;
    /// when more match, the response says so in the X-Audit-Truncated header and in the file.
    /// </summary>
    [HttpGet("export")]
    public async Task<IActionResult> Export(
        [FromQuery] string? format,
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] string? action,
        [FromQuery] Guid? userId,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if (from is not null && to is not null && from > to)
            return BadRequest(new { error = "'from' must not be later than 'to'." });

        var requested = string.IsNullOrWhiteSpace(format) ? "csv" : format.Trim().ToLowerInvariant();
        if (requested is not ("csv" or "pdf"))
            return BadRequest(new { error = "Format must be csv or pdf." });

        var rows = await Filtered(from, to, action, userId)
            .OrderByDescending(a => a.Timestamp)
            .ThenByDescending(a => a.Id)
            .Take(MaxExportRows + 1)
            .ToListAsync(ct);

        var truncated = rows.Count > MaxExportRows;
        if (truncated)
            rows.RemoveAt(rows.Count - 1);

        var items = await ToResponsesAsync(rows, ct);
        await AuditAsync("audit.export", $"{requested.ToUpperInvariant()} {items.Count} rows", ct);
        if (truncated)
            Response.Headers["X-Audit-Truncated"] = "true";

        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
        if (requested == "pdf")
        {
            var organization = await Db.Organizations.AsNoTracking()
                .Where(o => o.Id == Tenant.OrganizationId)
                .Select(o => o.Name)
                .FirstOrDefaultAsync(ct) ?? Tenant.OrganizationId.ToString();
            return File(ToPdf(organization, items, from, to, truncated), "application/pdf", $"becetti-audit-{stamp}.pdf");
        }

        // The byte order mark makes spreadsheet software read the file as UTF-8 (Arabic and other
        // non-ASCII details stay intact).
        return File(Encoding.UTF8.GetBytes("\uFEFF" + ToCsv(items, truncated)), "text/csv", $"becetti-audit-{stamp}.csv");
    }

    // ------------------------------- helpers -------------------------------

    private IQueryable<AuditLog> Filtered(DateTimeOffset? from, DateTimeOffset? to, string? action, Guid? userId)
    {
        var query = Db.AuditLogs.AsNoTracking().Where(a => a.OrganizationId == Tenant.OrganizationId);
        if (from is DateTimeOffset start)
            query = query.Where(a => a.Timestamp >= start);
        if (to is DateTimeOffset end)
            query = query.Where(a => a.Timestamp < end);
        if (!string.IsNullOrWhiteSpace(action))
            query = query.Where(a => a.Action == action.Trim());
        if (userId is Guid actor)
            query = query.Where(a => a.UserId == actor);
        return query;
    }

    private async Task<List<AuditLogResponse>> ToResponsesAsync(List<AuditLog> rows, CancellationToken ct)
    {
        var userIds = rows.Where(r => r.UserId != null).Select(r => r.UserId!.Value).Distinct().ToList();
        var emails = userIds.Count == 0
            ? new Dictionary<Guid, string>()
            : await Db.Users.AsNoTracking()
                .Where(u => userIds.Contains(u.Id))
                .ToDictionaryAsync(u => u.Id, u => u.Email, ct);

        return rows.Select(row => new AuditLogResponse
        {
            Id = row.Id,
            Timestamp = row.Timestamp,
            Action = row.Action,
            Detail = row.Detail,
            UserId = row.UserId,
            UserEmail = row.UserId is Guid id && emails.TryGetValue(id, out var email) ? email : null,
            IpAddress = row.IpAddress
        }).ToList();
    }

    internal static string FormatCursor(DateTimeOffset timestamp, Guid id) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes($"{timestamp.UtcTicks}|{id:D}"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static bool TryParseCursor(string? cursor, out DateTimeOffset timestamp, out Guid id)
    {
        timestamp = default;
        id = default;
        if (string.IsNullOrWhiteSpace(cursor) || cursor.Length > 128)
            return false;

        try
        {
            var padded = cursor.Replace('-', '+').Replace('_', '/');
            padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", _ => string.Empty };
            var parts = Encoding.UTF8.GetString(Convert.FromBase64String(padded)).Split('|');
            if (parts.Length != 2 ||
                !long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var ticks) ||
                !Guid.TryParse(parts[1], out id))
            {
                id = default;
                return false;
            }

            timestamp = new DateTimeOffset(ticks, TimeSpan.Zero);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>
    /// One record per line, every field quoted. A value that a spreadsheet would evaluate as a
    /// formula (=, +, -, @) is prefixed with an apostrophe so opening the file cannot run anything.
    /// </summary>
    internal static string ToCsv(IReadOnlyList<AuditLogResponse> items, bool truncated)
    {
        var builder = new StringBuilder();
        builder.Append("timestamp,action,user,ip_address,detail\r\n");
        foreach (var item in items)
        {
            builder.Append(Csv(item.Timestamp.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", CultureInfo.InvariantCulture))).Append(',')
                .Append(Csv(item.Action)).Append(',')
                .Append(Csv(item.UserEmail)).Append(',')
                .Append(Csv(item.IpAddress)).Append(',')
                .Append(Csv(item.Detail)).Append("\r\n");
        }

        if (truncated)
            builder.Append(Csv($"# truncated at {MaxExportRows} rows; narrow the period and export again.")).Append("\r\n");
        return builder.ToString();
    }

    private static string Csv(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        var text = value.Replace('\r', ' ').Replace('\n', ' ');
        var first = text.TrimStart();
        if (first.Length > 0 && first[0] is '=' or '+' or '-' or '@')
            text = "'" + text;
        return "\"" + text.Replace("\"", "\"\"") + "\"";
    }

    private static byte[] ToPdf(
        string organization,
        IReadOnlyList<AuditLogResponse> items,
        DateTimeOffset? from,
        DateTimeOffset? to,
        bool truncated)
    {
        var lines = new List<string>
        {
            "BECETTI SECURITY - Audit log",
            $"Organization: {organization}",
            $"Period: {(from is null ? "(start)" : from.Value.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture))} .. " +
            $"{(to is null ? "(now)" : to.Value.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture))}",
            $"Exported: {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss} UTC by {Tenant.Principal}",
            $"Rows: {items.Count}{(truncated ? $" (truncated at {MaxExportRows})" : string.Empty)}",
            "Text outside the Latin-1 character set is replaced; export CSV for the full text.",
            string.Empty,
            "Timestamp (UTC)        Action                          User                            Detail"
        };

        foreach (var item in items)
        {
            var user = item.UserEmail ?? (item.UserId is null ? "(endpoint/system)" : item.UserId.Value.ToString("D"));
            var detail = item.Detail ?? string.Empty;
            lines.Add($"{item.Timestamp.ToUniversalTime():yyyy-MM-dd HH:mm:ss}  {item.Action,-30}  {user,-30}  {detail}");
        }

        return SimplePdfWriter.Write("BECETTI SECURITY audit log", lines);
    }
}
