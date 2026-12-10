namespace Becetti.Security.Core.Models;

public sealed class SocAnalyticsSnapshot
{
    public DateTimeOffset CapturedAt { get; init; } = DateTimeOffset.UtcNow;

    // ===== Module 1: Core protection / YARA / response KPIs =====
    public int SecurityScore { get; init; }
    public string SecurityGrade { get; init; } = "N/A";
    public string ProtectionLevel { get; init; } = "Unknown";
    public bool DefenderRealtimeEnabled { get; init; }
    public bool FirewallEnabled { get; init; }
    public int EventsTotal { get; init; }
    public int EventsLast24Hours { get; init; }
    public int DetectionsLast24Hours { get; init; }
    public int RemediationsLast24Hours { get; init; }
    public double MeanRemediationMinutes { get; init; } // proxy MTTD/MTTR indicator
    public IReadOnlyList<NameValueMetric> ThreatActivityBuckets { get; init; } = Array.Empty<NameValueMetric>(); // last 12 x 2h

    // ===== Module 1/4: YARA =====
    public string YaraEngineVersion { get; init; } = string.Empty;
    public int YaraRulesLoaded { get; init; }
    public int YaraLastFilesScanned { get; init; }
    public int YaraLastMatches { get; init; }
    public double YaraLastScanSeconds { get; init; }
    public double YaraFilesPerSecond { get; init; }
    public IReadOnlyList<NameValueMetric> YaraMatchCategories { get; init; } = Array.Empty<NameValueMetric>();

    // ===== Module 2: Threat intel / network radar =====
    public int ActiveConnections { get; init; }
    public int EstablishedConnections { get; init; }
    public int ListeningPorts { get; init; }
    public int ThreatFeedTotalIndicators { get; init; }
    public int ThreatFeedC2Ips { get; init; }
    public int ThreatFeedMalwareDomains { get; init; }
    public int ThreatFeedMalwareHashes { get; init; }
    public string ThreatFeedStatus { get; init; } = string.Empty;
    public IReadOnlyList<NameValueMetric> TopRemoteEndpoints { get; init; } = Array.Empty<NameValueMetric>();
    public IReadOnlyList<NameValueMetric> ThreatFeedBreakdown { get; init; } = Array.Empty<NameValueMetric>();

    // ===== Module 3: EDR / SecOps / MITRE =====
    public bool ProcessWatcherActive { get; init; }
    public int ProcessAlertsTotal { get; init; }
    public int ProcessAlertsLast60Seconds { get; init; }
    public IReadOnlyList<int> ProcessAlertsPer5SecBuckets { get; init; } = Array.Empty<int>(); // 12 buckets = 60s
    public int UnbackedFindingsLastScan { get; init; }
    public int UnbackedProcessesScanned { get; init; }
    public int UnbackedThreadsScanned { get; init; }
    public int MemoryRiskPercent { get; init; }
    public int PersistenceFindings { get; init; }
    public IReadOnlyList<NameValueMetric> MitreTechniqueCounts { get; init; } = Array.Empty<NameValueMetric>();
    public IReadOnlyList<MitreCoverageRow> MitreCoverage { get; init; } = Array.Empty<MitreCoverageRow>();

    // ===== Module 4: Hardening / privacy =====
    public int HardeningScorePercent { get; init; }
    public int HardeningPassed { get; init; }
    public int HardeningWarnings { get; init; }
    public int HardeningFailed { get; init; }
    public int HardeningTotal { get; init; }
    public IReadOnlyList<NameValueMetric> HardeningByCategory { get; init; } = Array.Empty<NameValueMetric>();

    // ===== Module 5: AI / SIEM / multilingual =====
    public bool AiConfigured { get; init; }
    public string AiProvider { get; init; } = string.Empty;
    public int SupportedLanguages { get; init; }
    public int SiemEventsExportedTotal { get; init; }
    public double SiemLastExportEps { get; init; }
    public string SiemLastDestination { get; init; } = string.Empty;
    public string SiemLastStatus { get; init; } = string.Empty;
    public bool SandboxAvailable { get; init; }
    public string SandboxStatus { get; init; } = string.Empty;

    // ===== AMSI (module 1/3) =====
    public int AmsiScansTotal { get; init; }
    public int AmsiBlockedTotal { get; init; }
    public int AmsiSuspiciousTotal { get; init; }
    public double AmsiAvgLatencyMs { get; init; }
    public double AmsiObfuscationRatioPercent { get; init; }

    // ===== Anti-Infostealer =====
    public bool AntiInfostealerGuardActive { get; init; }
    public int AntiInfostealerAlerts { get; init; }
    public int AntiInfostealerTargets { get; init; }

    // ===== Incident Correlation =====
    public int IncidentStoriesCount { get; init; }
    public int IncidentStoriesCriticalHigh { get; init; }
}

public sealed class NameValueMetric
{
    public string Name { get; init; } = string.Empty;
    public int Value { get; init; }
    public double ValueDouble => Value;
    public string ValueText => Value.ToString();
}

public sealed class MitreCoverageRow
{
    public string TechniqueId { get; init; } = string.Empty;
    public string TechniqueName { get; init; } = string.Empty;
    public string Tactic { get; init; } = string.Empty;
    public int DetectionCount { get; init; }
    public bool IsDetected => DetectionCount > 0;
    public string StatusText => IsDetected ? $"Detected ({DetectionCount})" : "Mapped";
}
