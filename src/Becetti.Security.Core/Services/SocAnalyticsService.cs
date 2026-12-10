using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

public interface ISocAnalyticsService
{
    void RecordAmsiScan(AmsiScanResult result, double latencyMs);
    void RecordSiemExport(SyslogExportResult result, double elapsedSeconds);
    void RecordSandboxCheck(bool available, string status);
    void RecordUnbackedScan(UnbackedMemoryScanReport report);
    void RecordYaraScan(YaraScanReport report);
    Task<SocAnalyticsSnapshot> GetSnapshotAsync(CancellationToken ct = default);
}

/// <summary>
/// Aggregates real SOC telemetry from live services (no simulated metrics).
/// </summary>
public sealed class SocAnalyticsService : ISocAnalyticsService
{
    private readonly object _lock = new();
    private readonly IProcessThreatWatchService _watch;
    private readonly IThreatFeedService _feeds;
    private readonly INetworkMonitorService _network;
    private readonly IWindowsHardeningService _hardening;
    private readonly IPersistenceHunterService _persistence;

    private int _amsiScans;
    private int _amsiBlocked;
    private int _amsiSuspicious;
    private double _amsiLatencyTotalMs;
    private int _amsiObfuscated;

    private int _siemEventsExportedTotal;
    private double _siemLastExportEps;
    private string _siemLastDestination = string.Empty;
    private string _siemLastStatus = "No export yet.";

    private bool _sandboxAvailable;
    private string _sandboxStatus = "Not checked.";

    private UnbackedMemoryScanReport? _lastUnbacked;
    private YaraScanReport? _lastYara;

    public SocAnalyticsService(
        IProcessThreatWatchService watch,
        IThreatFeedService feeds,
        INetworkMonitorService network,
        IWindowsHardeningService hardening,
        IPersistenceHunterService persistence)
    {
        _watch = watch;
        _feeds = feeds;
        _network = network;
        _hardening = hardening;
        _persistence = persistence;
    }

    public void RecordAmsiScan(AmsiScanResult result, double latencyMs)
    {
        lock (_lock)
        {
            _amsiScans++;
            if (result.ShouldBlock) _amsiBlocked++;
            if (result.RiskScore >= 40) _amsiSuspicious++;
            _amsiLatencyTotalMs += Math.Max(0, latencyMs);
            // heuristic indicator: encoded/obfuscated keywords are in findings
            if (result.Findings.Any(f => f.Contains("encoded", StringComparison.OrdinalIgnoreCase) || f.Contains("obfuscat", StringComparison.OrdinalIgnoreCase) || f.Contains("Base64", StringComparison.OrdinalIgnoreCase)))
                _amsiObfuscated++;
        }
    }

    public void RecordSiemExport(SyslogExportResult result, double elapsedSeconds)
    {
        lock (_lock)
        {
            _siemEventsExportedTotal += result.EventsExported;
            _siemLastDestination = result.Destination;
            _siemLastStatus = result.Message;
            _siemLastExportEps = elapsedSeconds > 0 ? result.EventsExported / elapsedSeconds : result.EventsExported;
        }
    }

    public void RecordSandboxCheck(bool available, string status)
    {
        lock (_lock)
        {
            _sandboxAvailable = available;
            _sandboxStatus = status;
        }
    }

    public void RecordUnbackedScan(UnbackedMemoryScanReport report)
    {
        lock (_lock) _lastUnbacked = report;
    }

    public void RecordYaraScan(YaraScanReport report)
    {
        lock (_lock) _lastYara = report;
    }

    public async Task<SocAnalyticsSnapshot> GetSnapshotAsync(CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow;
        var alerts = _watch.GetRecentAlerts(500);
        var last60 = alerts.Where(a => (now - a.DetectedAt).TotalSeconds <= 60).ToList();
        var buckets = new int[12];
        foreach (var a in last60)
        {
            var age = (now - a.DetectedAt).TotalSeconds;
            var bucket = 11 - (int)Math.Min(11, Math.Floor(age / 5.0));
            if (bucket >= 0 && bucket < buckets.Length) buckets[bucket]++;
        }

        int activeConnections = 0;
        int establishedConnections = 0;
        int listeningPorts = 0;
        var topRemote = new List<NameValueMetric>();
        try
        {
            var conns = await _network.GetActiveConnectionsAsync(ct).ConfigureAwait(false);
            if (conns.Success && conns.Value is not null)
            {
                activeConnections = conns.Value.Count;
                establishedConnections = conns.Value.Count(c => string.Equals(c.State, "Established", StringComparison.OrdinalIgnoreCase));
                listeningPorts = conns.Value.Count(c => string.Equals(c.State, "Listen", StringComparison.OrdinalIgnoreCase));
                topRemote = conns.Value
                    .Where(c => !string.IsNullOrWhiteSpace(c.RemoteAddress) && c.RemoteAddress != "0.0.0.0" && c.RemoteAddress != "::" && c.RemoteAddress != "127.0.0.1" && c.RemoteAddress != "::1")
                    .GroupBy(c => c.RemoteAddress!)
                    .Select(g => new NameValueMetric { Name = g.Key, Value = g.Count() })
                    .OrderByDescending(x => x.Value)
                    .Take(5)
                    .ToList();
            }
        }
        catch { }

        int feedTotal = 0;
        string feedStatus = "Not loaded.";
        try
        {
            var feeds = _feeds.GetStatus();
            feedTotal = feeds.BotnetC2IpCount + feeds.MaliciousDomainCount + feeds.MalwareSha256Count;
            feedStatus = feeds.Summary;
        }
        catch (Exception ex) { feedStatus = ex.Message; }

        int hardeningScore = 0;
        try
        {
            var audit = await _hardening.AuditAsync(ct).ConfigureAwait(false);
            if (audit.Success && audit.Value is not null) hardeningScore = audit.Value.ScorePercent;
        }
        catch { }

        int persistenceFindings = 0;
        var mitreCounts = new List<NameValueMetric>();
        try
        {
            var per = await _persistence.AuditAsync(ct).ConfigureAwait(false);
            if (per.Success && per.Value is not null)
            {
                persistenceFindings = per.Value.Entries.Count;
                mitreCounts = per.Value.Entries
                    .Select(f => f.MitreTechniqueId)
                    .Where(id => !string.IsNullOrWhiteSpace(id))
                    .GroupBy(id => id)
                    .Select(g => new NameValueMetric { Name = g.Key, Value = g.Count() })
                    .OrderByDescending(x => x.Value)
                    .Take(12)
                    .ToList();
            }
        }
        catch { }

        lock (_lock)
        {
            var unbacked = _lastUnbacked;
            var yara = _lastYara;
            var yaraCats = new List<NameValueMetric>();
            if (yara is not null && yara.Matches.Count > 0)
            {
                yaraCats = yara.Matches
                    .GroupBy(m => string.IsNullOrWhiteSpace(m.Category) ? "Unknown" : m.Category)
                    .Select(g => new NameValueMetric { Name = g.Key, Value = g.Count() })
                    .OrderByDescending(x => x.Value)
                    .Take(8)
                    .ToList();
            }

            var memoryRisk = 0;
            if (unbacked is not null)
            {
                memoryRisk = Math.Min(100, unbacked.SuspiciousFindings * 15);
            }

            return new SocAnalyticsSnapshot
            {
                CapturedAt = now,
                ProcessWatcherActive = _watch.IsWatching,
                ProcessAlertsTotal = alerts.Count,
                ProcessAlertsLast60Seconds = last60.Count,
                ProcessAlertsPer5SecBuckets = buckets,
                UnbackedFindingsLastScan = unbacked?.SuspiciousFindings ?? 0,
                UnbackedProcessesScanned = unbacked?.ProcessesScanned ?? 0,
                UnbackedThreadsScanned = unbacked?.ThreadsScanned ?? 0,
                MemoryRiskPercent = memoryRisk,
                SandboxAvailable = _sandboxAvailable,
                SandboxStatus = _sandboxStatus,
                AmsiScansTotal = _amsiScans,
                AmsiBlockedTotal = _amsiBlocked,
                AmsiSuspiciousTotal = _amsiSuspicious,
                AmsiAvgLatencyMs = _amsiScans > 0 ? _amsiLatencyTotalMs / _amsiScans : 0,
                AmsiObfuscatedCount = _amsiObfuscated,
                AmsiObfuscationRatioPercent = _amsiScans > 0 ? (_amsiObfuscated * 100.0 / _amsiScans) : 0,
                YaraEngineVersion = yara?.EngineVersion ?? string.Empty,
                YaraRulesLoaded = yara?.TotalRulesLoaded ?? 0,
                YaraLastFilesScanned = yara?.FilesScanned ?? 0,
                YaraLastMatches = yara?.Matches.Count ?? 0,
                YaraLastScanSeconds = yara?.Duration.TotalSeconds ?? 0,
                YaraFilesPerSecond = (yara is not null && yara.Duration.TotalSeconds > 0) ? yara.FilesScanned / yara.Duration.TotalSeconds : 0,
                YaraMatchCategories = yaraCats,
                ActiveConnections = activeConnections,
                EstablishedConnections = establishedConnections,
                ListeningPorts = listeningPorts,
                ThreatFeedTotalIndicators = feedTotal,
                ThreatFeedStatus = feedStatus,
                TopRemoteEndpoints = topRemote,
                HardeningScorePercent = hardeningScore,
                PersistenceFindings = persistenceFindings,
                MitreTechniqueCounts = mitreCounts,
                SiemEventsExportedTotal = _siemEventsExportedTotal,
                SiemLastExportEps = _siemLastExportEps,
                SiemLastDestination = _siemLastDestination,
                SiemLastStatus = _siemLastStatus
            };
        }
    }
}
