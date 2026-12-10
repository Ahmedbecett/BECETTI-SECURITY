namespace Becetti.Security.Core.Models;

public sealed class SocAnalyticsSnapshot
{
    public DateTimeOffset CapturedAt { get; init; } = DateTimeOffset.UtcNow;

    // 1) Process / Memory
    public bool ProcessWatcherActive { get; init; }
    public int ProcessAlertsTotal { get; init; }
    public int ProcessAlertsLast60Seconds { get; init; }
    public IReadOnlyList<int> ProcessAlertsPer5SecBuckets { get; init; } = Array.Empty<int>(); // 12 buckets = 60s
    public int UnbackedFindingsLastScan { get; init; }
    public int UnbackedProcessesScanned { get; init; }
    public int UnbackedThreadsScanned { get; init; }
    public int MemoryRiskPercent { get; init; }

    // 2) Sandbox
    public bool SandboxAvailable { get; init; }
    public string SandboxStatus { get; init; } = string.Empty;

    // 3) AMSI / Script (session counters)
    public int AmsiScansTotal { get; init; }
    public int AmsiBlockedTotal { get; init; }
    public int AmsiSuspiciousTotal { get; init; }
    public double AmsiAvgLatencyMs { get; init; }
    public int AmsiObfuscatedCount { get; init; }
    public double AmsiObfuscationRatioPercent { get; init; }

    // 4) YARA
    public string YaraEngineVersion { get; init; } = string.Empty;
    public int YaraRulesLoaded { get; init; }
    public int YaraLastFilesScanned { get; init; }
    public int YaraLastMatches { get; init; }
    public double YaraLastScanSeconds { get; init; }
    public double YaraFilesPerSecond { get; init; }
    public IReadOnlyList<NameValueMetric> YaraMatchCategories { get; init; } = Array.Empty<NameValueMetric>();

    // 5) Network / Threat Feed
    public int ActiveConnections { get; init; }
    public int EstablishedConnections { get; init; }
    public int ListeningPorts { get; init; }
    public int ThreatFeedTotalIndicators { get; init; }
    public string ThreatFeedStatus { get; init; } = string.Empty;
    public IReadOnlyList<NameValueMetric> TopRemoteEndpoints { get; init; } = Array.Empty<NameValueMetric>();

    // 6) EDR / Hardening / MITRE
    public int HardeningScorePercent { get; init; }
    public int PersistenceFindings { get; init; }
    public IReadOnlyList<NameValueMetric> MitreTechniqueCounts { get; init; } = Array.Empty<NameValueMetric>();

    // 7) SIEM Export
    public int SiemEventsExportedTotal { get; init; }
    public double SiemLastExportEps { get; init; }
    public string SiemLastDestination { get; init; } = string.Empty;
    public string SiemLastStatus { get; init; } = string.Empty;
}

public sealed class NameValueMetric
{
    public string Name { get; init; } = string.Empty;
    public int Value { get; init; }
    public double ValueDouble => Value;
    public string ValueText => Value.ToString();
}
