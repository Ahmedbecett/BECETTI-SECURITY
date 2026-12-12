using System.Diagnostics;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface IIncidentCorrelationService
{
    Task<OperationResult<IReadOnlyList<AttackStory>>> BuildStoriesAsync(CancellationToken ct = default);
    Task<OperationResult<ContainmentReport>> ContainStoryAsync(string storyId, ContainmentRequest request, CancellationToken ct = default);
    IReadOnlyList<AttackStory> GetLastStories();
}

public sealed class IncidentCorrelationService : IIncidentCorrelationService
{
    private readonly IEventLogService _events;
    private readonly IProcessThreatWatchService _watch;
    private readonly IAntiInfostealerService _infostealer;
    private readonly INetworkMonitorService _network;
    private readonly IQuarantineService _quarantine;
    private readonly ISettingsService _settings;
    private readonly object _lock = new();
    private IReadOnlyList<AttackStory> _lastStories = Array.Empty<AttackStory>();

    public IncidentCorrelationService(
        IEventLogService events,
        IProcessThreatWatchService watch,
        IAntiInfostealerService infostealer,
        INetworkMonitorService network,
        IQuarantineService quarantine,
        ISettingsService settings)
    {
        _events = events;
        _watch = watch;
        _infostealer = infostealer;
        _network = network;
        _quarantine = quarantine;
        _settings = settings;
    }

    public IReadOnlyList<AttackStory> GetLastStories()
    {
        lock (_lock) return _lastStories;
    }

    public async Task<OperationResult<IReadOnlyList<AttackStory>>> BuildStoriesAsync(CancellationToken ct = default)
    {
        try
        {
            var evidence = new List<IncidentEvidence>();

            // 1) Event log (real)
            try
            {
                var events = await _events.ReadRecentAsync(300, ct).ConfigureAwait(false);
                foreach (var e in events)
                {
                    var kind = ClassifyKind(e.Type, e.Summary);
                    if (kind is null) continue;
                    evidence.Add(new IncidentEvidence
                    {
                        Timestamp = e.Timestamp,
                        Source = "EventLog",
                        Kind = kind,
                        Title = e.Type,
                        Detail = string.IsNullOrWhiteSpace(e.Detail) ? e.Summary : $"{e.Summary} | {e.Detail}",
                        Severity = ClassifySeverity(e.Type, e.Summary),
                        FilePath = ExtractPath(e.Detail) ?? ExtractPath(e.Summary)
                    });
                }
            }
            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("IncidentCorrelationService", ex); }

            // 2) Process watch alerts (real)
            try
            {
                var alerts = _watch.GetRecentAlerts(200);
                foreach (var a in alerts)
                {
                    evidence.Add(new IncidentEvidence
                    {
                        Timestamp = a.DetectedAt,
                        Source = "ProcessWatch",
                        Kind = "Process",
                        Title = $"Suspicious process: {a.ProcessName}",
                        Detail = $"{a.CommandLine} ({a.Reason})",
                        Severity = NormalizeSeverity(a.Severity),
                        ProcessName = a.ProcessName,
                        ProcessId = unchecked((int)a.ProcessId),
                        FilePath = null,
                        MitreTechniqueId = a.Technique
                    });
                }
            }
            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("IncidentCorrelationService", ex); }

            // 3) Anti-infostealer alerts (real)
            try
            {
                var snap = _infostealer.GetSnapshot();
                foreach (var a in snap.RecentAlerts.Take(100))
                {
                    evidence.Add(new IncidentEvidence
                    {
                        Timestamp = a.DetectedAt,
                        Source = "AntiInfostealer",
                        Kind = "Infostealer",
                        Title = $"Sensitive data access: {a.ProcessName}",
                        Detail = $"{a.ActionTaken} - {a.Reason}",
                        Severity = NormalizeSeverity(a.Severity),
                        ProcessName = a.ProcessName,
                        ProcessId = a.ProcessId == 0 ? null : a.ProcessId,
                        FilePath = a.TargetPath
                    });
                }
            }
            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("IncidentCorrelationService", ex); }

            // 4) Correlate network connections for suspicious processes (real)
            try
            {
                var suspiciousPids = evidence.Where(e => e.ProcessId.HasValue).Select(e => e.ProcessId!.Value).Distinct().ToHashSet();
                var suspiciousNames = evidence.Where(e => !string.IsNullOrWhiteSpace(e.ProcessName)).Select(e => e.ProcessName!).Distinct(StringComparer.OrdinalIgnoreCase).ToHashSet(StringComparer.OrdinalIgnoreCase);
                if (suspiciousPids.Count > 0 || suspiciousNames.Count > 0)
                {
                    var conns = await _network.GetActiveConnectionsAsync(ct).ConfigureAwait(false);
                    if (conns.Success && conns.Value is not null)
                    {
                        foreach (var c in conns.Value)
                        {
                            bool match = suspiciousPids.Contains(c.OwningProcessId)
                                         || (!string.IsNullOrWhiteSpace(c.ProcessName) && suspiciousNames.Contains(c.ProcessName));
                            if (!match) continue;
                            if (string.IsNullOrWhiteSpace(c.RemoteAddress) || c.RemoteAddress == "0.0.0.0" || c.RemoteAddress == "::" || c.RemoteAddress == "127.0.0.1" || c.RemoteAddress == "::1")
                                continue;
                            evidence.Add(new IncidentEvidence
                            {
                                Timestamp = DateTimeOffset.UtcNow,
                                Source = "NetworkMonitor",
                                Kind = "Network",
                                Title = $"Suspicious process network connection: {c.ProcessDisplay}",
                                Detail = $"{c.LocalEndpointDisplay} -> {c.RemoteEndpointDisplay} ({c.State})",
                                Severity = "High",
                                ProcessName = c.ProcessName,
                                ProcessId = c.OwningProcessId,
                                RemoteIp = c.RemoteAddress
                            });
                        }
                    }
                }
            }
            catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("IncidentCorrelationService", ex); }

            var stories = Correlate(evidence);
            lock (_lock) _lastStories = stories;
            return OperationResult<IReadOnlyList<AttackStory>>.Ok(stories, $"Built {stories.Count} incident story(ies) from {evidence.Count} evidence item(s).");
        }
        catch (Exception ex)
        {
            return OperationResult<IReadOnlyList<AttackStory>>.Fail($"Correlation failed: {ex.Message}");
        }
    }

    public async Task<OperationResult<ContainmentReport>> ContainStoryAsync(string storyId, ContainmentRequest request, CancellationToken ct = default)
    {
        AttackStory? story;
        lock (_lock) story = _lastStories.FirstOrDefault(s => string.Equals(s.Id, storyId, StringComparison.OrdinalIgnoreCase));
        if (story is null)
            return OperationResult<ContainmentReport>.Fail("Story not found. Refresh correlation first.");

        var results = new List<ContainmentActionResult>();

        if (request.KillProcess)
        {
            var pids = story.Evidence.Where(e => e.ProcessId.HasValue && e.ProcessId.Value > 0).Select(e => e.ProcessId!.Value).Distinct().ToList();
            if (pids.Count == 0) results.Add(new ContainmentActionResult { Action = "Kill process", Success = false, Message = "No process ID in this story." });
            foreach (var pid in pids)
            {
                try
                {
                    var proc = Process.GetProcessById(pid);
                    var name = proc.ProcessName;
                    proc.Kill(entireProcessTree: true);
                    results.Add(new ContainmentActionResult { Action = "Kill process", Success = true, Message = $"Terminated {name} (PID {pid})." });
                    await _events.RecordAsync("incident.contain.kill", $"Terminated {name} (PID {pid}) for story {story.Id}.", true, story.Title, ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    results.Add(new ContainmentActionResult { Action = "Kill process", Success = false, Message = $"PID {pid}: {ex.Message}" });
                }
            }
        }

        if (request.QuarantineFile)
        {
            var files = story.Evidence
                .Select(e => e.FilePath)
                .Where(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p!))
                .Select(p => p!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (files.Count == 0) results.Add(new ContainmentActionResult { Action = "Quarantine file", Success = false, Message = "No existing file path in this story." });
            foreach (var file in files)
            {
                var q = await _quarantine.QuarantineFileAsync(file, "IncidentCorrelation", $"Contained from story: {story.Title}", "IncidentCorrelation", ct).ConfigureAwait(false);
                results.Add(new ContainmentActionResult { Action = "Quarantine file", Success = q.Success, Message = q.Message });
            }
        }

        if (request.BlockIp)
        {
            var ips = story.Evidence.Select(e => e.RemoteIp).Where(ip => !string.IsNullOrWhiteSpace(ip)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (ips.Count == 0) results.Add(new ContainmentActionResult { Action = "Block IP", Success = false, Message = "No remote IP in this story." });
            foreach (var ip in ips)
            {
                var res = await BlockIpWithFirewallAsync(ip!, ct).ConfigureAwait(false);
                results.Add(new ContainmentActionResult { Action = "Block IP", Success = res.Success, Message = res.Message });
            }
        }

        string? exportPath = null;
        if (request.ExportEvidence)
        {
            try
            {
                var dir = Path.Combine(_settings.DataDirectory, "incidents");
                Directory.CreateDirectory(dir);
                exportPath = Path.Combine(dir, $"incident-{story.Id}-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.json");
                var payload = new
                {
                    story.Id,
                    story.Title,
                    story.Severity,
                    story.Score,
                    story.StartedAt,
                    story.EndedAt,
                    story.Summary,
                    story.RecommendedActions,
                    Evidence = story.Evidence,
                    Containment = results
                };
                var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
                await File.WriteAllTextAsync(exportPath, json, ct).ConfigureAwait(false);
                results.Add(new ContainmentActionResult { Action = "Export evidence", Success = true, Message = $"Evidence exported: {exportPath}" });
            }
            catch (Exception ex)
            {
                results.Add(new ContainmentActionResult { Action = "Export evidence", Success = false, Message = ex.Message });
            }
        }

        var report = new ContainmentReport { StoryId = story.Id, Results = results, EvidenceExportPath = exportPath };
        await _events.RecordAsync("incident.contain", $"Containment executed for story '{story.Title}' ({results.Count(r => r.Success)}/{results.Count} actions succeeded).", results.Any(r => r.Success), exportPath, ct).ConfigureAwait(false);
        return OperationResult<ContainmentReport>.Ok(report, $"Containment finished: {results.Count(r => r.Success)}/{results.Count} action(s) succeeded.");
    }

    private static async Task<OperationResult> BlockIpWithFirewallAsync(string ip, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return OperationResult.Fail("Firewall IP block requires Windows.");
        if (!System.Net.IPAddress.TryParse(ip, out _))
            return OperationResult.Fail("Invalid IP address.");

        var ruleName = $"BECETTI-CONTAIN-BLOCK-{ip.Replace(':', '_').Replace('.', '_')}";
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh",
                Arguments = $"advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block remoteip={ip} enable=yes",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc is null) return OperationResult.Fail("Could not start netsh.");
            var stdout = await proc.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
            var stderr = await proc.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            if (proc.ExitCode != 0)
            {
                var err = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
                return OperationResult.Fail($"Firewall rule failed: {err.Trim()}");
            }
            return OperationResult.Ok($"Blocked outbound IP {ip} ({ruleName}).");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"IP block failed: {ex.Message}");
        }
    }

    private static List<AttackStory> Correlate(List<IncidentEvidence> evidence)
    {
        var ordered = evidence.OrderByDescending(e => e.Timestamp).ToList();
        var stories = new List<AttackStory>();
        var used = new HashSet<int>();

        for (int i = 0; i < ordered.Count; i++)
        {
            if (used.Contains(i)) continue;
            var seed = ordered[i];
            var group = new List<(int idx, IncidentEvidence ev)> { (i, seed) };
            used.Add(i);

            for (int j = i + 1; j < ordered.Count; j++)
            {
                if (used.Contains(j)) continue;
                var candidate = ordered[j];
                if (!IsRelated(seed, candidate, group.Select(g => g.ev).ToList())) continue;
                group.Add((j, candidate));
                used.Add(j);
            }

            var items = group.Select(g => g.ev).OrderBy(e => e.Timestamp).ToList();
            if (items.Count < 2 && !IsHighSeverity(items[0].Severity)) continue;

            var score = items.Sum(e => SeverityWeight(e.Severity)) + (items.Select(e => e.Kind).Distinct().Count() * 10);
            var severity = score >= 80 ? "Critical" : score >= 50 ? "High" : score >= 25 ? "Medium" : "Low";
            var kinds = items.Select(e => e.Kind).Distinct().ToList();
            var title = BuildTitle(items, kinds);
            var actions = BuildRecommendedActions(items);

            stories.Add(new AttackStory
            {
                Title = title,
                Severity = severity,
                Score = score,
                StartedAt = items.First().Timestamp,
                EndedAt = items.Last().Timestamp,
                Summary = $"{items.Count} correlated evidence item(s) across {string.Join(", ", kinds)}. Window: {items.First().Timestamp.ToLocalTime():HH:mm:ss} - {items.Last().Timestamp.ToLocalTime():HH:mm:ss}.",
                Evidence = items,
                RecommendedActions = actions,
                Status = "Open"
            });
        }

        return stories.OrderByDescending(s => SeverityWeight(s.Severity)).ThenByDescending(s => s.Score).Take(30).ToList();
    }

    private static bool IsRelated(IncidentEvidence seed, IncidentEvidence candidate, List<IncidentEvidence> group)
    {
        var window = TimeSpan.FromMinutes(15);
        var min = group.Min(e => e.Timestamp) - window;
        var max = group.Max(e => e.Timestamp) + window;
        if (candidate.Timestamp < min || candidate.Timestamp > max) return false;

        if (SharesAnchor(seed, candidate)) return true;
        if (group.Any(g => SharesAnchor(g, candidate))) return true;

        // same kind burst within 5 minutes
        if (string.Equals(seed.Kind, candidate.Kind, StringComparison.OrdinalIgnoreCase)
            && Math.Abs((seed.Timestamp - candidate.Timestamp).TotalMinutes) <= 5)
            return true;

        return false;
    }

    private static bool SharesAnchor(IncidentEvidence a, IncidentEvidence b)
    {
        if (a.ProcessId.HasValue && b.ProcessId.HasValue && a.ProcessId.Value > 0 && a.ProcessId.Value == b.ProcessId.Value) return true;
        if (!string.IsNullOrWhiteSpace(a.ProcessName) && !string.IsNullOrWhiteSpace(b.ProcessName)
            && string.Equals(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase)) return true;
        if (!string.IsNullOrWhiteSpace(a.FilePath) && !string.IsNullOrWhiteSpace(b.FilePath)
            && string.Equals(a.FilePath, b.FilePath, StringComparison.OrdinalIgnoreCase)) return true;
        if (!string.IsNullOrWhiteSpace(a.RemoteIp) && !string.IsNullOrWhiteSpace(b.RemoteIp)
            && string.Equals(a.RemoteIp, b.RemoteIp, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static int SeverityWeight(string? severity) => (severity ?? string.Empty).ToLowerInvariant() switch
    {
        "critical" => 40,
        "high" => 25,
        "medium" => 10,
        "low" => 5,
        _ => 5
    };

    private static bool IsHighSeverity(string? severity) => SeverityWeight(severity) >= 25;

    private static string BuildTitle(List<IncidentEvidence> items, List<string> kinds)
    {
        var name = items.Select(e => e.ProcessName).FirstOrDefault(n => !string.IsNullOrWhiteSpace(n))
                   ?? items.Select(e => Path.GetFileName(e.FilePath ?? string.Empty)).FirstOrDefault(n => !string.IsNullOrWhiteSpace(n))
                   ?? "Unknown entity";
        return $"Incident: {name} ({string.Join("+", kinds.Take(4))})";
    }

    private static List<string> BuildRecommendedActions(List<IncidentEvidence> items)
    {
        var actions = new List<string>();
        if (items.Any(e => e.ProcessId.HasValue)) actions.Add("Kill suspicious process");
        if (items.Any(e => !string.IsNullOrWhiteSpace(e.FilePath))) actions.Add("Quarantine related file");
        if (items.Any(e => !string.IsNullOrWhiteSpace(e.RemoteIp))) actions.Add("Block remote IP");
        actions.Add("Export evidence bundle");
        return actions;
    }

    private static string? ClassifyKind(string? type, string? summary)
    {
        var t = (type ?? string.Empty).ToLowerInvariant();
        var s = (summary ?? string.Empty).ToLowerInvariant();
        if (t.Contains("yara") || s.Contains("yara")) return "YARA";
        if (t.Contains("amsi") || s.Contains("amsi")) return "AMSI";
        if (t.Contains("infostealer")) return "Infostealer";
        if (t.Contains("quarantine")) return "File";
        if (t.Contains("process") || t.Contains("watcher")) return "Process";
        if (t.Contains("persistence") || t.Contains("startup")) return "Persistence";
        if (t.Contains("network") || t.Contains("firewall") || t.Contains("block")) return "Network";
        if (t.Contains("threat") || t.Contains("detect") || t.Contains("malware")) return "Detection";
        return null; // ignore noise
    }

    private static string ClassifySeverity(string? type, string? summary)
    {
        var t = (type ?? string.Empty).ToLowerInvariant();
        var s = (summary ?? string.Empty).ToLowerInvariant();
        if (t.Contains("critical") || s.Contains("critical") || t.Contains("block") || t.Contains("malware") || t.Contains("ransom")) return "Critical";
        if (t.Contains("threat") || t.Contains("detect") || t.Contains("infostealer") || t.Contains("amsi") || t.Contains("yara.match")) return "High";
        if (t.Contains("warn") || t.Contains("suspicious")) return "Medium";
        return "Low";
    }

    private static string NormalizeSeverity(string? severity)
    {
        var s = (severity ?? string.Empty).Trim().ToLowerInvariant();
        return s switch
        {
            "critical" => "Critical",
            "high" => "High",
            "medium" => "Medium",
            "low" => "Low",
            _ => "Medium"
        };
    }

    private static string? ExtractPath(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        // very small heuristic: find "C:\..." or similar
        var idx = text.IndexOf(":\\", StringComparison.Ordinal);
        if (idx <= 0) return null;
        var start = idx - 1;
        if (start < 0 || !char.IsLetter(text[start])) return null;
        var end = text.IndexOfAny(new[] { '\r', '\n', '|', '"', '\'' }, start);
        var candidate = (end >= 0 ? text[start..end] : text[start..]).Trim();
        return candidate.Length >= 6 ? candidate : null;
    }
}
