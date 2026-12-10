using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>One evidence file inside an incident pack, chained to the previous entry.</summary>
public sealed class EvidenceItem
{
    public string Name { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public DateTimeOffset CollectedUtc { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>SHA-256 over (previous chain hash || name || file hash) — tamper-evident chain.</summary>
    public string ChainHash { get; set; } = string.Empty;
}

/// <summary>Manifest of an incident response pack with a root digest over the whole chain.</summary>
public sealed class IncidentManifest
{
    public string CaseId { get; set; } = string.Empty;
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string MachineName { get; set; } = string.Empty;
    public string AppVersion { get; set; } = string.Empty;
    public List<EvidenceItem> Items { get; set; } = new();
    public string RootDigest { get; set; } = string.Empty;
}

/// <summary>Result of collecting an incident pack.</summary>
public sealed class IncidentPackResult
{
    public string PackDirectory { get; set; } = string.Empty;
    public IncidentManifest Manifest { get; set; } = new();
    public string ReportPath { get; set; } = string.Empty;
}

/// <summary>Result of verifying a pack's chain.</summary>
public sealed class IncidentVerifyResult
{
    public bool Intact { get; set; }
    public List<string> Problems { get; set; } = new();
    public string RootDigest { get; set; } = string.Empty;
}

/// <summary>
/// Automated digital-forensics &amp; incident-response pack builder: gathers
/// system/process/network/security-log/quarantine evidence into a folder,
/// seals it with a SHA-256 hash chain (any later tampering breaks the chain),
/// and emits a self-contained HTML report suitable for insurers or counsel.
/// </summary>
public interface IIncidentResponseService
{
    Task<OperationResult<IncidentPackResult>> CollectAsync(string caseId, string? targetFolder = null, CancellationToken ct = default);
    Task<OperationResult<IncidentVerifyResult>> VerifyPackAsync(string packDirectory, CancellationToken ct = default);
}

public sealed class IncidentResponseService : IIncidentResponseService
{
    private const int MaxFolderFiles = 500;
    private const long MaxHashFileBytes = 10L * 1024 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly IEventLogService _eventLog;
    private readonly IQuarantineService _quarantine;
    private readonly string _rootDir;

    public IncidentResponseService(
        IEventLogService eventLog,
        IQuarantineService quarantine,
        string? dataDirectory = null)
    {
        _eventLog = eventLog;
        _quarantine = quarantine;
        var baseDir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BECETTI-SECURITY");
        _rootDir = Path.Combine(baseDir, "incident-response");
    }

    public async Task<OperationResult<IncidentPackResult>> CollectAsync(string caseId, string? targetFolder = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(caseId))
            return OperationResult<IncidentPackResult>.Fail("Case ID is required.", "NO_CASE_ID");

        var safeCase = SanitizeCaseId(caseId);
        try
        {
            var packDir = Path.Combine(_rootDir, $"{safeCase}-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}");
            Directory.CreateDirectory(packDir);

            // --- evidence collection (each file is written, then hashed) ---
            await WriteJsonAsync(Path.Combine(packDir, "system-info.json"), CollectSystemInfo(), ct).ConfigureAwait(false);
            await WriteJsonAsync(Path.Combine(packDir, "processes.json"), CollectProcesses(), ct).ConfigureAwait(false);
            await WriteJsonAsync(Path.Combine(packDir, "network.json"), CollectNetwork(), ct).ConfigureAwait(false);

            try
            {
                var events = await _eventLog.ReadRecentAsync(500, ct).ConfigureAwait(false);
                await WriteJsonAsync(Path.Combine(packDir, "security-events.json"), events, ct).ConfigureAwait(false);
            }
            catch
            {
                await WriteJsonAsync(Path.Combine(packDir, "security-events.json"), new[] { "unavailable" }, ct).ConfigureAwait(false);
            }

            try
            {
                var entries = await _quarantine.GetEntriesAsync(ct).ConfigureAwait(false);
                await WriteJsonAsync(Path.Combine(packDir, "quarantine.json"), entries.Value ?? Array.Empty<QuarantineEntry>(), ct).ConfigureAwait(false);
            }
            catch
            {
                await WriteJsonAsync(Path.Combine(packDir, "quarantine.json"), new[] { "unavailable" }, ct).ConfigureAwait(false);
            }

            if (!string.IsNullOrWhiteSpace(targetFolder) && Directory.Exists(targetFolder))
            {
                var timeline = CollectFolderTimeline(targetFolder);
                await WriteJsonAsync(Path.Combine(packDir, "target-folder.json"), timeline, ct).ConfigureAwait(false);
            }

            // --- tamper-evident chain over every evidence file ---
            var evidenceFiles = Directory.GetFiles(packDir)
                .Select(Path.GetFileName)
                .Where(n => n is not null && !n.Equals("manifest.json", StringComparison.OrdinalIgnoreCase) && !n.Equals("report.html", StringComparison.OrdinalIgnoreCase))
                .Select(n => n!)
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToList();

            var manifest = new IncidentManifest
            {
                CaseId = safeCase,
                MachineName = Environment.MachineName,
                AppVersion = typeof(IncidentResponseService).Assembly.GetName().Version?.ToString() ?? "unknown"
            };

            foreach (var name in evidenceFiles)
            {
                ct.ThrowIfCancellationRequested();
                var path = Path.Combine(packDir, name);
                var bytes = await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
                manifest.Items.Add(new EvidenceItem
                {
                    Name = name,
                    Sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
                    SizeBytes = bytes.LongLength
                });
            }

            ApplyChain(manifest);
            await WriteJsonAsync(Path.Combine(packDir, "manifest.json"), manifest, ct).ConfigureAwait(false);

            var reportPath = Path.Combine(packDir, "report.html");
            await File.WriteAllTextAsync(reportPath, BuildReportHtml(manifest), ct).ConfigureAwait(false);

            return OperationResult<IncidentPackResult>.Ok(new IncidentPackResult
            {
                PackDirectory = packDir,
                Manifest = manifest,
                ReportPath = reportPath
            }, $"Incident pack '{safeCase}' collected ({manifest.Items.Count} evidence files).");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return OperationResult<IncidentPackResult>.Fail($"Collection failed: {ex.Message}", "COLLECT_FAILED");
        }
    }

    public async Task<OperationResult<IncidentVerifyResult>> VerifyPackAsync(string packDirectory, CancellationToken ct = default)
    {
        var manifestPath = Path.Combine(packDirectory, "manifest.json");
        if (!File.Exists(manifestPath))
            return OperationResult<IncidentVerifyResult>.Fail("manifest.json not found.", "NO_MANIFEST");

        try
        {
            var manifest = JsonSerializer.Deserialize<IncidentManifest>(
                await File.ReadAllTextAsync(manifestPath, ct).ConfigureAwait(false), JsonOptions);
            if (manifest is null)
                return OperationResult<IncidentVerifyResult>.Fail("Manifest could not be parsed.", "BAD_MANIFEST");

            var problems = new List<string>();

            // 1) every evidence file still matches its recorded hash
            foreach (var item in manifest.Items)
            {
                ct.ThrowIfCancellationRequested();
                var path = Path.Combine(packDirectory, item.Name);
                if (!File.Exists(path))
                {
                    problems.Add($"Missing: {item.Name}");
                    continue;
                }
                var bytes = await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
                var current = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                if (!string.Equals(current, item.Sha256, StringComparison.OrdinalIgnoreCase))
                    problems.Add($"Hash mismatch: {item.Name}");
            }

            // 2) the chain itself still resolves to the recorded root
            var recomputed = new IncidentManifest { Items = manifest.Items };
            ApplyChain(recomputed);
            if (!string.Equals(recomputed.RootDigest, manifest.RootDigest, StringComparison.OrdinalIgnoreCase))
                problems.Add("Chain root digest mismatch (manifest was edited).");

            var intact = problems.Count == 0;
            return OperationResult<IncidentVerifyResult>.Ok(new IncidentVerifyResult
            {
                Intact = intact,
                Problems = problems,
                RootDigest = manifest.RootDigest
            }, intact ? "Pack verified — chain intact." : $"{problems.Count} problem(s) found.");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return OperationResult<IncidentVerifyResult>.Fail($"Verification failed: {ex.Message}", "VERIFY_FAILED");
        }
    }

    // ------------------------------------------------------------------
    // Pure chain logic (unit-tested)
    // ------------------------------------------------------------------

    /// <summary>
    /// Applies the SHA-256 hash chain in place: each item's ChainHash =
    /// SHA256(previous || name || sha256), and RootDigest is the last link.
    /// </summary>
    public static void ApplyChain(IncidentManifest manifest)
    {
        var previous = string.Empty;
        foreach (var item in manifest.Items)
        {
            item.ChainHash = Convert.ToHexString(SHA256.HashData(
                Encoding.UTF8.GetBytes(previous + "|" + item.Name + "|" + item.Sha256))).ToLowerInvariant();
            previous = item.ChainHash;
        }
        manifest.RootDigest = previous;
    }

    // ------------------------------------------------------------------
    // Collection helpers
    // ------------------------------------------------------------------

    private static object CollectSystemInfo()
    {
        var os = Environment.OSVersion;
        return new
        {
            machineName = Environment.MachineName,
            userName = Environment.UserName,
            processorCount = Environment.ProcessorCount,
            osVersion = os.VersionString,
            is64BitOs = Environment.Is64BitOperatingSystem,
            collectedUtc = DateTimeOffset.UtcNow
        };
    }

    private static object CollectProcesses()
    {
        var list = new List<object>();
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                string? path = null;
                try { path = proc.MainModule?.FileName; } catch { /* access denied */ }
                list.Add(new
                {
                    name = proc.ProcessName,
                    id = proc.Id,
                    path,
                    startedUtc = SafeStartTime(proc)
                });
            }
        }
        return list;
    }

    private static DateTimeOffset? SafeStartTime(Process proc)
    {
        try { return proc.StartTime.ToUniversalTime(); }
        catch { return null; }
    }

    private static object CollectNetwork()
    {
        var list = new List<object>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            var addresses = nic.GetIPProperties().UnicastAddresses
                .Select(a => a.Address.ToString())
                .ToList();
            list.Add(new
            {
                name = nic.Name,
                type = nic.NetworkInterfaceType.ToString(),
                status = nic.OperationalStatus.ToString(),
                mac = BitConverter.ToString(nic.GetPhysicalAddress().GetAddressBytes()),
                addresses
            });
        }
        return list;
    }

    private static object CollectFolderTimeline(string folder)
    {
        var files = new List<object>();
        try
        {
            foreach (var path in Directory.EnumerateFiles(folder, "*", SearchOption.TopDirectoryOnly))
            {
                if (files.Count >= MaxFolderFiles)
                    break;
                var info = new FileInfo(path);
                string? sha = null;
                if (info.Length <= MaxHashFileBytes)
                {
                    try { sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant(); }
                    catch { /* unreadable file — recorded without hash */ }
                }
                files.Add(new
                {
                    name = info.Name,
                    sizeBytes = info.Length,
                    modifiedUtc = info.LastWriteTimeUtc,
                    sha256 = sha
                });
            }
        }
        catch
        {
            // Folder may be inaccessible — the pack still ships without it.
        }

        return new { folder, files };
    }

    private static string BuildReportHtml(IncidentManifest manifest)
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>BECETTI SECURITY — Incident Report ");
        sb.Append(HtmlEscape(manifest.CaseId));
        sb.Append("</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#111}h1{color:#0b3d91}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px;font-size:13px;text-align:left}th{background:#f0f4fa}.digest{font-family:Consolas,monospace;background:#f6f8fa;padding:8px;word-break:break-all}</style></head><body>");
        sb.Append("<h1>BECETTI SECURITY — Digital Forensics Incident Report</h1>");
        sb.Append("<p><b>Case:</b> ").Append(HtmlEscape(manifest.CaseId)).Append("<br>");
        sb.Append("<b>Machine:</b> ").Append(HtmlEscape(manifest.MachineName)).Append("<br>");
        sb.Append("<b>App version:</b> ").Append(HtmlEscape(manifest.AppVersion)).Append("<br>");
        sb.Append("<b>Collected (UTC):</b> ").Append(manifest.CreatedUtc.ToString("u")).Append("</p>");
        sb.Append("<p>Each evidence file is sealed in a SHA-256 hash chain. Any modification after collection breaks the chain and is detected by <code>VerifyPack</code>.</p>");
        sb.Append("<table><tr><th>#</th><th>Evidence file</th><th>SHA-256</th><th>Chain hash</th></tr>");
        var i = 1;
        foreach (var item in manifest.Items)
        {
            sb.Append("<tr><td>").Append(i++).Append("</td><td>").Append(HtmlEscape(item.Name)).Append("</td><td class=\"digest\">")
              .Append(item.Sha256).Append("</td><td class=\"digest\">").Append(item.ChainHash).Append("</td></tr>");
        }
        sb.Append("</table>");
        sb.Append("<p><b>Root digest:</b> <span class=\"digest\">").Append(manifest.RootDigest).Append("</span></p>");
        sb.Append("<p style=\"color:#666;font-size:12px\">Generated by BECETTI SECURITY. Chain verification instructions are included with the pack (manifest.json + VerifyPack).</p>");
        sb.Append("</body></html>");
        return sb.ToString();
    }

    private static string HtmlEscape(string value) =>
        value.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");

    private static string SanitizeCaseId(string caseId)
    {
        var sb = new StringBuilder();
        foreach (var c in caseId.Trim())
        {
            sb.Append(char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '-');
        }
        var result = sb.ToString().Trim('-');
        return result.Length == 0 ? "case" : (result.Length > 64 ? result[..64] : result);
    }

    private static async Task WriteJsonAsync(string path, object payload, CancellationToken ct)
    {
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(payload, JsonOptions), ct).ConfigureAwait(false);
    }
}
