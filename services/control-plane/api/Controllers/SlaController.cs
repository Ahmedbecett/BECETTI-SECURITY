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
/// Service-level reporting: what the tenant's plan promises and what its own data shows for a
/// period. Reading needs the Viewer role; exporting the report needs the Admin role. The report
/// is computed on demand from the tenant's rows - only the caller's organization is ever read.
/// </summary>
[ApiController]
[Route("api/v1/sla")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class SlaController : TenantControllerBase
{
    private readonly SlaService _sla;

    public SlaController(AppDbContext db, TenantAccessService access, SlaService sla)
        : base(db, access)
    {
        _sla = sla;
    }

    /// <summary>
    /// The report for a period. "days" (default 30) counts back from "to" (default now); "from"
    /// and "to" may be given instead. The period cannot be longer than 366 days.
    /// </summary>
    [HttpGet]
    public async Task<ActionResult<SlaReportResponse>> Report(
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] int? days,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        if (!TryResolvePeriod(from, to, days, out var start, out var end, out var error))
            return BadRequest(new { error });

        return Ok(await _sla.GetReportAsync(Tenant.OrganizationId, start, end, ct));
    }

    /// <summary>Exports the same report as CSV (default) or PDF.</summary>
    [HttpGet("export")]
    public async Task<IActionResult> Export(
        [FromQuery] string? format,
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] int? days,
        CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Admin", ct);
        if (denied is not null)
            return denied;

        if (!TryResolvePeriod(from, to, days, out var start, out var end, out var error))
            return BadRequest(new { error });

        var requested = string.IsNullOrWhiteSpace(format) ? "csv" : format.Trim().ToLowerInvariant();
        if (requested is not ("csv" or "pdf"))
            return BadRequest(new { error = "Format must be csv or pdf." });

        var report = await _sla.GetReportAsync(Tenant.OrganizationId, start, end, ct);
        await AuditAsync("sla.export", $"{requested.ToUpperInvariant()} {report.From:yyyy-MM-dd}..{report.To:yyyy-MM-dd}", ct);

        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
        if (requested == "pdf")
        {
            var organization = await Db.Organizations.AsNoTracking()
                .Where(o => o.Id == Tenant.OrganizationId)
                .Select(o => o.Name)
                .FirstOrDefaultAsync(ct) ?? Tenant.OrganizationId.ToString();
            return File(ToPdf(organization, report), "application/pdf", $"becetti-sla-{stamp}.pdf");
        }

        // The byte order mark makes spreadsheet software read the file as UTF-8.
        return File(Encoding.UTF8.GetBytes("\uFEFF" + ToCsv(report)), "text/csv", $"becetti-sla-{stamp}.csv");
    }

    // ------------------------------- helpers -------------------------------

    private static bool TryResolvePeriod(
        DateTimeOffset? from,
        DateTimeOffset? to,
        int? days,
        out DateTimeOffset start,
        out DateTimeOffset end,
        out string? error)
    {
        start = default;
        end = default;
        error = null;

        if (days is not null && days is < 1 or > SlaService.MaxPeriodDays)
        {
            error = $"'days' must be between 1 and {SlaService.MaxPeriodDays}.";
            return false;
        }

        var now = DateTimeOffset.UtcNow;
        end = to is DateTimeOffset requestedEnd && requestedEnd < now ? requestedEnd : now;
        start = from ?? end.AddDays(-(days ?? SlaService.DefaultPeriodDays));
        if (start >= end)
        {
            error = "'from' must be earlier than 'to'.";
            return false;
        }

        if ((end - start).TotalDays > SlaService.MaxPeriodDays)
        {
            error = $"The period cannot be longer than {SlaService.MaxPeriodDays} days.";
            return false;
        }

        return true;
    }

    internal static string ToCsv(SlaReportResponse report)
    {
        var builder = new StringBuilder();
        builder.Append("section,key,title,target,unit,measured,met,sample_size,detail\r\n");
        foreach (var result in report.Results)
        {
            builder.Append("objective,")
                .Append(Csv(result.Key)).Append(',')
                .Append(Csv(result.Title)).Append(',')
                .Append(Number(result.Target)).Append(',')
                .Append(Csv(result.Unit)).Append(',')
                .Append(result.Measured is double measured ? Number(measured) : string.Empty).Append(',')
                .Append(result.Met is bool met ? (met ? "yes" : "no") : string.Empty).Append(',')
                .Append(result.SampleSize.ToString(CultureInfo.InvariantCulture)).Append(',')
                .Append(Csv(result.Detail)).Append("\r\n");
        }

        builder.Append("breach,kind,subject,severity,since,age_minutes,allowed_minutes,open,detail\r\n");
        foreach (var breach in report.Breaches)
        {
            builder.Append("breach,")
                .Append(Csv(breach.Kind)).Append(',')
                .Append(Csv(breach.Subject)).Append(',')
                .Append(Csv(breach.Severity)).Append(',')
                .Append(Csv(breach.Since.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", CultureInfo.InvariantCulture))).Append(',')
                .Append(Number(breach.AgeMinutes)).Append(',')
                .Append(Number(breach.AllowedMinutes)).Append(',')
                .Append(breach.Open ? "yes" : "no").Append(',')
                .Append(Csv(breach.Detail)).Append("\r\n");
        }

        if (report.BreachCount > report.Breaches.Count)
            builder.Append(Csv($"# {report.BreachCount - report.Breaches.Count} further breaches are not listed; read the JSON report.")).Append("\r\n");
        return builder.ToString();
    }

    /// <summary>Every field quoted; a value a spreadsheet would evaluate as a formula is neutralised.</summary>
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

    private static string Number(double value) => value.ToString("0.###", CultureInfo.InvariantCulture);

    private byte[] ToPdf(string organization, SlaReportResponse report)
    {
        string Stamp(DateTimeOffset value) => value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

        var lines = new List<string>
        {
            "BECETTI SECURITY - Service level report",
            $"Organization: {organization}",
            $"Plan: {report.Plan}",
            $"Period: {Stamp(report.From)} .. {Stamp(report.To)} UTC",
            $"Exported: {Stamp(DateTimeOffset.UtcNow)} UTC by {Tenant.Principal}",
            $"Overall: {(report.Compliant ? "every measured objective met" : "one or more objectives missed")}",
            $"Breaches: {report.BreachCount}",
            "Text outside the Latin-1 character set is replaced; export CSV for the full text.",
            string.Empty,
            "Objective                                    Target    Measured  Met    Based on",
            "--------------------------------------------------------------------------------"
        };

        foreach (var result in report.Results)
        {
            var measured = result.Measured is double value ? Number(value) + " %" : "n/a";
            var met = result.Met is bool ok ? (ok ? "yes" : "NO") : "n/a";
            lines.Add($"{Trim(result.Title, 42),-42}  {Number(result.Target) + " %",-8}  {measured,-8}  {met,-5}  {result.SampleSize}");
            lines.Add($"    {result.Detail}");
        }

        lines.Add(string.Empty);
        lines.Add($"Breaches ({report.BreachCount}; open ones first, oldest first)");
        lines.Add("Kind               Subject                              Since (UTC)         Age (min)  Allowed  Open");
        lines.Add("--------------------------------------------------------------------------------");
        foreach (var breach in report.Breaches)
        {
            lines.Add($"{breach.Kind,-18}  {Trim(breach.Subject, 34),-34}  {Stamp(breach.Since),-18}  " +
                      $"{Number(breach.AgeMinutes),-9}  {Number(breach.AllowedMinutes),-7}  {(breach.Open ? "yes" : "no")}");
        }

        if (report.BreachCount > report.Breaches.Count)
            lines.Add($"{report.BreachCount - report.Breaches.Count} further breaches are not listed; read the JSON report.");
        if (report.Breaches.Count == 0)
            lines.Add("None.");

        return SimplePdfWriter.Write("BECETTI SECURITY service level report", lines);
    }

    private static string Trim(string value, int max) =>
        value.Length <= max ? value : value[..(max - 3)] + "...";
}
