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
    private readonly IEventLogService _events;
    private readonly IYaraEngineService _yara;
    private readonly ISettingsService _settings;
    private readonly IAntiInfostealerService _antiInfostealer;
    private readonly IIncidentCorrelationService _incidents;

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
        IPersistenceHunterService persistence,
        IEventLogService events,
        IYaraEngineService yara,
        ISettingsService settings,
        IAntiInfostealerService antiInfostealer,
        IIncidentCorrelationService incidents)
    {
        _watch = watch;
        _feeds = feeds;
        _network = network;
        _hardening = hardening;
        _persistence = persistence;
        _events = events;
        _yara = yara;
        _settings = settings;
        _antiInfostealer = antiInfostealer;
        _incidents = incidents;
    }

    public void RecordAmsiScan(AmsiScanResult result, double latencyMs)
    {
        lock (_lock)
        {
            _amsiScans++;
            if (result.ShouldBlock) _amsiBlocked++;
            if (result.RiskScore >= 40) _amsiSuspicious++;
            _amsiLatencyTotalMs += Math.Max(0, latencyMs);
            if (result.Findings.Any(f => f.Contains("encoded", StringComparison.OrdinalIgnoreCase)
                                      || f.Contains("obfuscat", StringComparison.OrdinalIgnoreCase)
                                      || f.Contains("Base64", StringComparison.OrdinalIgnoreCase)))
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

        // Process watch
        var alerts = _watch.GetRecentAlerts(500);
        var last60 = alerts.Where(a => (now - a.DetectedAt).TotalSeconds <= 60).ToList();
        var buckets = new int[12];
        foreach (var a in last60)
        {
            var age = (now - a.DetectedAt).TotalSeconds;
            var bucket = 11 - (int)Math.Min(11, Math.Floor(age / 5.0));
            if (bucket >= 0 && bucket < buckets.Length) buckets[bucket]++;
        }

        // Network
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
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SocAnalyticsService", ex); }

        // Threat feed
        int feedTotal = 0, c2 = 0, domains = 0, hashes = 0;
        string feedStatus = "Not loaded.";
        try
        {
            var feeds = _feeds.GetStatus();
            c2 = feeds.BotnetC2IpCount;
            domains = feeds.MaliciousDomainCount;
            hashes = feeds.MalwareSha256Count;
            feedTotal = feeds.TotalIndicators;
            feedStatus = feeds.Summary;
        }
        catch (Exception ex) { feedStatus = ex.Message; }
        var feedBreakdown = new List<NameValueMetric>
        {
            new() { Name = "C2 IPs (Feodo)", Value = c2 },
            new() { Name = "Malware domains (URLhaus)", Value = domains },
            new() { Name = "SHA-256 hashes (MalwareBazaar)", Value = hashes }
        };

        // Hardening
        int hardeningScore = 0, hardPass = 0, hardWarn = 0, hardFail = 0, hardTotal = 0;
        var hardeningByCategory = new List<NameValueMetric>();
        try
        {
            var audit = await _hardening.AuditAsync(ct).ConfigureAwait(false);
            if (audit.Success && audit.Value is not null)
            {
                hardeningScore = audit.Value.ScorePercent;
                hardPass = audit.Value.PassedCount;
                hardWarn = audit.Value.WarningCount;
                hardFail = audit.Value.FailedCount;
                hardTotal = audit.Value.TotalEvaluated;
                hardeningByCategory = audit.Value.Checks
                    .GroupBy(c => string.IsNullOrWhiteSpace(c.Category) ? "General" : c.Category)
                    .Select(g => new NameValueMetric { Name = g.Key, Value = g.Count(x => !string.Equals(x.Status, "Passed", StringComparison.OrdinalIgnoreCase)) })
                    .OrderByDescending(x => x.Value)
                    .Take(8)
                    .ToList();
            }
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SocAnalyticsService", ex); }

        // Persistence + MITRE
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
                    .ToList();
            }
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SocAnalyticsService", ex); }

        // Full MITRE 24-technique coverage matrix (mapped by product + detection counts from persistence)
        var detectedById = mitreCounts.ToDictionary(x => x.Name, x => x.Value, StringComparer.OrdinalIgnoreCase);
        var mitreCoverage = MitreAttackMapper.GetAllMappedTechniques()
            .Select(t => new MitreCoverageRow
            {
                TechniqueId = t.TechniqueId,
                TechniqueName = t.TechniqueName,
                Tactic = t.Tactic,
                DetectionCount = detectedById.TryGetValue(t.TechniqueId, out var n) ? n : 0
            })
            .ToList();

        // Event log trends (real events only)
        var events = new List<SecurityEvent>();
        try
        {
            var recent = await _events.ReadRecentAsync(500, ct).ConfigureAwait(false);
            if (recent is not null) events = recent.ToList();
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SocAnalyticsService", ex); }

        var last24 = events.Where(e => (now - e.Timestamp).TotalHours <= 24).ToList();
        int detections24 = last24.Count(e => IsDetectionEvent(e.Type));
        int remediations24 = last24.Count(e => IsRemediationEvent(e.Type));
        double meanRemediationMinutes = ComputeMeanRemediationMinutes(last24);

        // 12 buckets x 2h = last 24h
        var activityBuckets = new List<NameValueMetric>();
        for (int i = 11; i >= 0; i--)
        {
            var start = now.AddHours(-(i + 1) * 2);
            var end = now.AddHours(-i * 2);
            var count = events.Count(e => e.Timestamp >= start && e.Timestamp < end);
            activityBuckets.Add(new NameValueMetric { Name = $"-{i * 2}h", Value = count });
        }

        // YARA engine info (real)
        string yaraVersion = string.Empty;
        int yaraRules = 0;
        try
        {
            var engine = await _yara.GetEngineInfoAsync(ct).ConfigureAwait(false);
            if (engine.Success && engine.Value is not null)
            {
                yaraVersion = engine.Value.Version ?? string.Empty;
                yaraRules = engine.Value.ActiveRuleCount > 0 ? engine.Value.ActiveRuleCount : engine.Value.TotalRuleFiles;
            }
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SocAnalyticsService", ex); }

        // Anti-infostealer
        bool antiInfostealerActive = false;
        int antiInfostealerAlerts = 0;
        int antiInfostealerTargets = 0;
        try
        {
            var snap = _antiInfostealer.GetSnapshot();
            antiInfostealerActive = snap.GuardEnabled;
            antiInfostealerAlerts = snap.BlockedOrAlertedCount;
            antiInfostealerTargets = snap.ExistingTargetCount;
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SocAnalyticsService", ex); }

        // Incident correlation
        int incidentStories = 0;
        int incidentCriticalHigh = 0;
        try
        {
            var stories = _incidents.GetLastStories();
            incidentStories = stories.Count;
            incidentCriticalHigh = stories.Count(s => string.Equals(s.Severity, "Critical", StringComparison.OrdinalIgnoreCase) || string.Equals(s.Severity, "High", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SocAnalyticsService", ex); }

        // AI / languages
        var settings = _settings.Current;
        bool aiConfigured = !string.IsNullOrWhiteSpace(settings.AiApiBaseUrl);
        string aiProvider = aiConfigured ? "BECETTI AI (backend)" : "None";
        int supportedLanguages = 6; // ar/en/fr/es/de/tr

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

            var memoryRisk = unbacked is null ? 0 : Math.Min(100, unbacked.SuspiciousFindings * 15);

            return new SocAnalyticsSnapshot
            {
                CapturedAt = now,

                SecurityScore = hardeningScore, // real hardening-based score proxy shown in SOC module
                SecurityGrade = ScoreToGrade(hardeningScore),
                ProtectionLevel = hardeningScore >= 80 ? "High" : hardeningScore >= 50 ? "Medium" : "At Risk",
                DefenderRealtimeEnabled = false, // not queried here (Dashboard shows live Defender)
                FirewallEnabled = false,
                EventsTotal = events.Count,
                EventsLast24Hours = last24.Count,
                DetectionsLast24Hours = detections24,
                RemediationsLast24Hours = remediations24,
                MeanRemediationMinutes = meanRemediationMinutes,
                ThreatActivityBuckets = activityBuckets,

                YaraEngineVersion = !string.IsNullOrWhiteSpace(yara?.EngineVersion) ? yara.EngineVersion : yaraVersion,
                YaraRulesLoaded = yara?.TotalRulesLoaded ?? yaraRules,
                YaraLastFilesScanned = yara?.FilesScanned ?? 0,
                YaraLastMatches = yara?.Matches.Count ?? 0,
                YaraLastScanSeconds = yara?.Duration.TotalSeconds ?? 0,
                YaraFilesPerSecond = (yara is not null && yara.Duration.TotalSeconds > 0) ? yara.FilesScanned / yara.Duration.TotalSeconds : 0,
                YaraMatchCategories = yaraCats,

                ActiveConnections = activeConnections,
                EstablishedConnections = establishedConnections,
                ListeningPorts = listeningPorts,
                ThreatFeedTotalIndicators = feedTotal,
                ThreatFeedC2Ips = c2,
                ThreatFeedMalwareDomains = domains,
                ThreatFeedMalwareHashes = hashes,
                ThreatFeedStatus = feedStatus,
                TopRemoteEndpoints = topRemote,
                ThreatFeedBreakdown = feedBreakdown,

                ProcessWatcherActive = _watch.IsWatching,
                ProcessAlertsTotal = alerts.Count,
                ProcessAlertsLast60Seconds = last60.Count,
                ProcessAlertsPer5SecBuckets = buckets,
                UnbackedFindingsLastScan = unbacked?.SuspiciousFindings ?? 0,
                UnbackedProcessesScanned = unbacked?.ProcessesScanned ?? 0,
                UnbackedThreadsScanned = unbacked?.ThreadsScanned ?? 0,
                MemoryRiskPercent = memoryRisk,
                PersistenceFindings = persistenceFindings,
                MitreTechniqueCounts = mitreCounts.Take(12).ToList(),
                MitreCoverage = mitreCoverage,

                HardeningScorePercent = hardeningScore,
                HardeningPassed = hardPass,
                HardeningWarnings = hardWarn,
                HardeningFailed = hardFail,
                HardeningTotal = hardTotal,
                HardeningByCategory = hardeningByCategory,

                AiConfigured = aiConfigured,
                AiProvider = aiProvider,
                SupportedLanguages = supportedLanguages,
                SiemEventsExportedTotal = _siemEventsExportedTotal,
                SiemLastExportEps = _siemLastExportEps,
                SiemLastDestination = _siemLastDestination,
                SiemLastStatus = _siemLastStatus,
                SandboxAvailable = _sandboxAvailable,
                SandboxStatus = _sandboxStatus,

                AmsiScansTotal = _amsiScans,
                AmsiBlockedTotal = _amsiBlocked,
                AmsiSuspiciousTotal = _amsiSuspicious,
                AmsiAvgLatencyMs = _amsiScans > 0 ? _amsiLatencyTotalMs / _amsiScans : 0,
                AmsiObfuscationRatioPercent = _amsiScans > 0 ? (_amsiObfuscated * 100.0 / _amsiScans) : 0,

                AntiInfostealerGuardActive = antiInfostealerActive,
                AntiInfostealerAlerts = antiInfostealerAlerts,
                AntiInfostealerTargets = antiInfostealerTargets,

                IncidentStoriesCount = incidentStories,
                IncidentStoriesCriticalHigh = incidentCriticalHigh
            };
        }
    }

    private static bool IsDetectionEvent(string? type)
    {
        if (string.IsNullOrWhiteSpace(type)) return false;
        var t = type.ToLowerInvariant();
        return t.Contains("detect") || t.Contains("threat") || t.Contains("malware") || t.Contains("yara.match") || t.Contains("quarantine.add") || t.Contains("blocked");
    }

    private static bool IsRemediationEvent(string? type)
    {
        if (string.IsNullOrWhiteSpace(type)) return false;
        var t = type.ToLowerInvariant();
        return t.Contains("remediat") || t.Contains("quarantine") || t.Contains("remove") || t.Contains("clean") || t.Contains("fix") || t.Contains("restore.point");
    }

    private static double ComputeMeanRemediationMinutes(List<SecurityEvent> events)
    {
        // Proxy: average gap between a detection and the next remediation event in the same 24h window.
        var detections = events.Where(e => IsDetectionEvent(e.Type)).OrderBy(e => e.Timestamp).ToList();
        var remediations = events.Where(e => IsRemediationEvent(e.Type)).OrderBy(e => e.Timestamp).ToList();
        if (detections.Count == 0 || remediations.Count == 0) return 0;
        var deltas = new List<double>();
        foreach (var d in detections)
        {
            var r = remediations.FirstOrDefault(x => x.Timestamp >= d.Timestamp);
            if (r is not null)
            {
                var mins = (r.Timestamp - d.Timestamp).TotalMinutes;
                if (mins >= 0 && mins <= 24 * 60) deltas.Add(mins);
            }
        }
        return deltas.Count == 0 ? 0 : deltas.Average();
    }

    private static string ScoreToGrade(int score) => score switch
    {
        >= 90 => "A",
        >= 80 => "B",
        >= 70 => "C",
        >= 60 => "D",
        _ => "E"
    };
}
