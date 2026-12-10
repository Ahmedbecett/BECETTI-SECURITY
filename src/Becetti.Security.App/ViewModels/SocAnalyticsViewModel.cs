using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

public sealed class SocAnalyticsViewModel : ViewModelBase
{
    private readonly ISocAnalyticsService _analytics;

    private string _lastUpdated = "Not refreshed yet.";

    // Module 1
    private string _securityScore = "0";
    private string _securityGrade = "N/A";
    private string _protectionLevel = "Unknown";
    private string _eventsTotal = "0";
    private string _eventsLast24 = "0";
    private string _detectionsLast24 = "0";
    private string _remediationsLast24 = "0";
    private string _meanRemediationMinutes = "N/A";

    // YARA
    private string _yaraEngineVersion = string.Empty;
    private string _yaraRulesLoaded = "0";
    private string _yaraLastFiles = "0";
    private string _yaraLastMatches = "0";
    private string _yaraLastSeconds = "0";
    private string _yaraFilesPerSec = "0";

    // Module 2
    private string _activeConnections = "0";
    private string _establishedConnections = "0";
    private string _listeningPorts = "0";
    private string _threatFeedIndicators = "0";
    private string _threatFeedC2 = "0";
    private string _threatFeedDomains = "0";
    private string _threatFeedHashes = "0";
    private string _threatFeedStatus = string.Empty;

    // Module 3
    private string _processWatcherActive = "No";
    private string _processAlertsTotal = "0";
    private string _processAlertsLast60 = "0";
    private double _memoryRiskPercent;
    private string _unbackedFindings = "0";
    private string _unbackedProcesses = "0";
    private string _unbackedThreads = "0";
    private string _persistenceFindings = "0";
    private string _mitreMappedCount = "0";
    private string _mitreDetectedCount = "0";

    // Module 4
    private string _hardeningScore = "0";
    private string _hardeningPassed = "0";
    private string _hardeningWarnings = "0";
    private string _hardeningFailed = "0";
    private string _hardeningTotal = "0";

    // Module 5
    private string _aiConfigured = "No";
    private string _aiProvider = "None";
    private string _supportedLanguages = "6";
    private string _siemExportedTotal = "0";
    private string _siemLastEps = "0";
    private string _siemLastDestination = string.Empty;
    private string _siemLastStatus = string.Empty;
    private string _sandboxAvailable = "Unknown";
    private string _sandboxStatus = string.Empty;

    // AMSI
    private string _amsiScansTotal = "0";
    private string _amsiBlockedTotal = "0";
    private string _amsiSuspiciousTotal = "0";
    private string _amsiAvgLatencyMs = "0";
    private string _amsiObfuscationRatio = "0";

    // Anti-Infostealer
    private string _antiInfostealerGuard = "Off";
    private string _antiInfostealerAlerts = "0";
    private string _antiInfostealerTargets = "0";

    // Incident correlation
    private string _incidentStories = "0";
    private string _incidentCriticalHigh = "0";

    public SocAnalyticsViewModel(ISocAnalyticsService analytics)
    {
        _analytics = analytics;
        RefreshCommand = new RelayCommand(RefreshAsync);
    }

    public RelayCommand RefreshCommand { get; }

    public ObservableCollection<SocBucketBar> ThreatActivityBars { get; } = new();
    public ObservableCollection<SocBucketBar> ProcessBuckets { get; } = new();
    public ObservableCollection<NameValueMetric> YaraCategories { get; } = new();
    public ObservableCollection<NameValueMetric> TopRemoteEndpoints { get; } = new();
    public ObservableCollection<NameValueMetric> ThreatFeedBreakdown { get; } = new();
    public ObservableCollection<NameValueMetric> HardeningByCategory { get; } = new();
    public ObservableCollection<MitreCoverageRow> MitreCoverage { get; } = new();

    public string LastUpdated { get => _lastUpdated; private set => SetProperty(ref _lastUpdated, value); }

    public string SecurityScore { get => _securityScore; private set => SetProperty(ref _securityScore, value); }
    public string SecurityGrade { get => _securityGrade; private set => SetProperty(ref _securityGrade, value); }
    public string ProtectionLevel { get => _protectionLevel; private set => SetProperty(ref _protectionLevel, value); }
    public string EventsTotal { get => _eventsTotal; private set => SetProperty(ref _eventsTotal, value); }
    public string EventsLast24 { get => _eventsLast24; private set => SetProperty(ref _eventsLast24, value); }
    public string DetectionsLast24 { get => _detectionsLast24; private set => SetProperty(ref _detectionsLast24, value); }
    public string RemediationsLast24 { get => _remediationsLast24; private set => SetProperty(ref _remediationsLast24, value); }
    public string MeanRemediationMinutes { get => _meanRemediationMinutes; private set => SetProperty(ref _meanRemediationMinutes, value); }

    public string YaraEngineVersion { get => _yaraEngineVersion; private set => SetProperty(ref _yaraEngineVersion, value); }
    public string YaraRulesLoaded { get => _yaraRulesLoaded; private set => SetProperty(ref _yaraRulesLoaded, value); }
    public string YaraLastFiles { get => _yaraLastFiles; private set => SetProperty(ref _yaraLastFiles, value); }
    public string YaraLastMatches { get => _yaraLastMatches; private set => SetProperty(ref _yaraLastMatches, value); }
    public string YaraLastSeconds { get => _yaraLastSeconds; private set => SetProperty(ref _yaraLastSeconds, value); }
    public string YaraFilesPerSec { get => _yaraFilesPerSec; private set => SetProperty(ref _yaraFilesPerSec, value); }

    public string ActiveConnections { get => _activeConnections; private set => SetProperty(ref _activeConnections, value); }
    public string EstablishedConnections { get => _establishedConnections; private set => SetProperty(ref _establishedConnections, value); }
    public string ListeningPorts { get => _listeningPorts; private set => SetProperty(ref _listeningPorts, value); }
    public string ThreatFeedIndicators { get => _threatFeedIndicators; private set => SetProperty(ref _threatFeedIndicators, value); }
    public string ThreatFeedC2 { get => _threatFeedC2; private set => SetProperty(ref _threatFeedC2, value); }
    public string ThreatFeedDomains { get => _threatFeedDomains; private set => SetProperty(ref _threatFeedDomains, value); }
    public string ThreatFeedHashes { get => _threatFeedHashes; private set => SetProperty(ref _threatFeedHashes, value); }
    public string ThreatFeedStatus { get => _threatFeedStatus; private set => SetProperty(ref _threatFeedStatus, value); }

    public string ProcessWatcherActive { get => _processWatcherActive; private set => SetProperty(ref _processWatcherActive, value); }
    public string ProcessAlertsTotal { get => _processAlertsTotal; private set => SetProperty(ref _processAlertsTotal, value); }
    public string ProcessAlertsLast60 { get => _processAlertsLast60; private set => SetProperty(ref _processAlertsLast60, value); }
    public double MemoryRiskPercent { get => _memoryRiskPercent; private set => SetProperty(ref _memoryRiskPercent, value); }
    public string UnbackedFindings { get => _unbackedFindings; private set => SetProperty(ref _unbackedFindings, value); }
    public string UnbackedProcesses { get => _unbackedProcesses; private set => SetProperty(ref _unbackedProcesses, value); }
    public string UnbackedThreads { get => _unbackedThreads; private set => SetProperty(ref _unbackedThreads, value); }
    public string PersistenceFindings { get => _persistenceFindings; private set => SetProperty(ref _persistenceFindings, value); }
    public string MitreMappedCount { get => _mitreMappedCount; private set => SetProperty(ref _mitreMappedCount, value); }
    public string MitreDetectedCount { get => _mitreDetectedCount; private set => SetProperty(ref _mitreDetectedCount, value); }

    public string HardeningScore { get => _hardeningScore; private set => SetProperty(ref _hardeningScore, value); }
    public string HardeningPassed { get => _hardeningPassed; private set => SetProperty(ref _hardeningPassed, value); }
    public string HardeningWarnings { get => _hardeningWarnings; private set => SetProperty(ref _hardeningWarnings, value); }
    public string HardeningFailed { get => _hardeningFailed; private set => SetProperty(ref _hardeningFailed, value); }
    public string HardeningTotal { get => _hardeningTotal; private set => SetProperty(ref _hardeningTotal, value); }

    public string AiConfigured { get => _aiConfigured; private set => SetProperty(ref _aiConfigured, value); }
    public string AiProvider { get => _aiProvider; private set => SetProperty(ref _aiProvider, value); }
    public string SupportedLanguages { get => _supportedLanguages; private set => SetProperty(ref _supportedLanguages, value); }
    public string SiemExportedTotal { get => _siemExportedTotal; private set => SetProperty(ref _siemExportedTotal, value); }
    public string SiemLastEps { get => _siemLastEps; private set => SetProperty(ref _siemLastEps, value); }
    public string SiemLastDestination { get => _siemLastDestination; private set => SetProperty(ref _siemLastDestination, value); }
    public string SiemLastStatus { get => _siemLastStatus; private set => SetProperty(ref _siemLastStatus, value); }
    public string SandboxAvailable { get => _sandboxAvailable; private set => SetProperty(ref _sandboxAvailable, value); }
    public string SandboxStatus { get => _sandboxStatus; private set => SetProperty(ref _sandboxStatus, value); }

    public string AmsiScansTotal { get => _amsiScansTotal; private set => SetProperty(ref _amsiScansTotal, value); }
    public string AmsiBlockedTotal { get => _amsiBlockedTotal; private set => SetProperty(ref _amsiBlockedTotal, value); }
    public string AmsiSuspiciousTotal { get => _amsiSuspiciousTotal; private set => SetProperty(ref _amsiSuspiciousTotal, value); }
    public string AmsiAvgLatencyMs { get => _amsiAvgLatencyMs; private set => SetProperty(ref _amsiAvgLatencyMs, value); }
    public string AmsiObfuscationRatio { get => _amsiObfuscationRatio; private set => SetProperty(ref _amsiObfuscationRatio, value); }

    public string AntiInfostealerGuard { get => _antiInfostealerGuard; private set => SetProperty(ref _antiInfostealerGuard, value); }
    public string AntiInfostealerAlerts { get => _antiInfostealerAlerts; private set => SetProperty(ref _antiInfostealerAlerts, value); }
    public string AntiInfostealerTargets { get => _antiInfostealerTargets; private set => SetProperty(ref _antiInfostealerTargets, value); }

    public string IncidentStories { get => _incidentStories; private set => SetProperty(ref _incidentStories, value); }
    public string IncidentCriticalHigh { get => _incidentCriticalHigh; private set => SetProperty(ref _incidentCriticalHigh, value); }

    public async Task RefreshAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        ClearMessages();
        try
        {
            var s = await _analytics.GetSnapshotAsync();
            LastUpdated = $"Last updated: {s.CapturedAt.ToLocalTime():HH:mm:ss}";

            SecurityScore = s.SecurityScore.ToString();
            SecurityGrade = s.SecurityGrade;
            ProtectionLevel = s.ProtectionLevel;
            EventsTotal = s.EventsTotal.ToString();
            EventsLast24 = s.EventsLast24Hours.ToString();
            DetectionsLast24 = s.DetectionsLast24Hours.ToString();
            RemediationsLast24 = s.RemediationsLast24Hours.ToString();
            MeanRemediationMinutes = s.MeanRemediationMinutes > 0 ? s.MeanRemediationMinutes.ToString("F1") : "N/A";

            YaraEngineVersion = string.IsNullOrWhiteSpace(s.YaraEngineVersion) ? "Not scanned yet" : s.YaraEngineVersion;
            YaraRulesLoaded = s.YaraRulesLoaded.ToString();
            YaraLastFiles = s.YaraLastFilesScanned.ToString();
            YaraLastMatches = s.YaraLastMatches.ToString();
            YaraLastSeconds = s.YaraLastScanSeconds.ToString("F2");
            YaraFilesPerSec = s.YaraFilesPerSecond.ToString("F1");

            ActiveConnections = s.ActiveConnections.ToString();
            EstablishedConnections = s.EstablishedConnections.ToString();
            ListeningPorts = s.ListeningPorts.ToString();
            ThreatFeedIndicators = s.ThreatFeedTotalIndicators.ToString();
            ThreatFeedC2 = s.ThreatFeedC2Ips.ToString();
            ThreatFeedDomains = s.ThreatFeedMalwareDomains.ToString();
            ThreatFeedHashes = s.ThreatFeedMalwareHashes.ToString();
            ThreatFeedStatus = s.ThreatFeedStatus;

            ProcessWatcherActive = s.ProcessWatcherActive ? "Active" : "Stopped";
            ProcessAlertsTotal = s.ProcessAlertsTotal.ToString();
            ProcessAlertsLast60 = s.ProcessAlertsLast60Seconds.ToString();
            MemoryRiskPercent = s.MemoryRiskPercent;
            UnbackedFindings = s.UnbackedFindingsLastScan.ToString();
            UnbackedProcesses = s.UnbackedProcessesScanned.ToString();
            UnbackedThreads = s.UnbackedThreadsScanned.ToString();
            PersistenceFindings = s.PersistenceFindings.ToString();
            MitreMappedCount = s.MitreCoverage.Count.ToString();
            MitreDetectedCount = s.MitreCoverage.Count(x => x.IsDetected).ToString();

            HardeningScore = s.HardeningScorePercent.ToString();
            HardeningPassed = s.HardeningPassed.ToString();
            HardeningWarnings = s.HardeningWarnings.ToString();
            HardeningFailed = s.HardeningFailed.ToString();
            HardeningTotal = s.HardeningTotal.ToString();

            AiConfigured = s.AiConfigured ? "Configured" : "Not configured";
            AiProvider = string.IsNullOrWhiteSpace(s.AiProvider) ? "None" : s.AiProvider;
            SupportedLanguages = s.SupportedLanguages.ToString();
            SiemExportedTotal = s.SiemEventsExportedTotal.ToString();
            SiemLastEps = s.SiemLastExportEps.ToString("F1");
            SiemLastDestination = string.IsNullOrWhiteSpace(s.SiemLastDestination) ? "(none)" : s.SiemLastDestination;
            SiemLastStatus = s.SiemLastStatus;
            SandboxAvailable = s.SandboxAvailable ? "Available" : "Unavailable";
            SandboxStatus = string.IsNullOrWhiteSpace(s.SandboxStatus) ? "Not checked yet." : s.SandboxStatus;

            AmsiScansTotal = s.AmsiScansTotal.ToString();
            AmsiBlockedTotal = s.AmsiBlockedTotal.ToString();
            AmsiSuspiciousTotal = s.AmsiSuspiciousTotal.ToString();
            AmsiAvgLatencyMs = s.AmsiAvgLatencyMs.ToString("F1");
            AmsiObfuscationRatio = s.AmsiObfuscationRatioPercent.ToString("F1");

            AntiInfostealerGuard = s.AntiInfostealerGuardActive ? "Active" : "Off";
            AntiInfostealerAlerts = s.AntiInfostealerAlerts.ToString();
            AntiInfostealerTargets = s.AntiInfostealerTargets.ToString();

            IncidentStories = s.IncidentStoriesCount.ToString();
            IncidentCriticalHigh = s.IncidentStoriesCriticalHigh.ToString();

            ThreatActivityBars.Clear();
            var maxA = Math.Max(1, s.ThreatActivityBuckets.DefaultIfEmpty(new NameValueMetric()).Max(x => x.Value));
            foreach (var b in s.ThreatActivityBuckets)
                ThreatActivityBars.Add(new SocBucketBar { Label = b.Name, Value = b.Value, BarHeight = Math.Max(2, (b.Value * 70.0 / maxA)) });

            ProcessBuckets.Clear();
            var maxP = Math.Max(1, s.ProcessAlertsPer5SecBuckets.DefaultIfEmpty(0).Max());
            int idx = 0;
            foreach (var b in s.ProcessAlertsPer5SecBuckets)
            {
                ProcessBuckets.Add(new SocBucketBar { Label = $"{(idx - 11) * 5}s", Value = b, BarHeight = Math.Max(2, (b * 60.0 / maxP)) });
                idx++;
            }

            YaraCategories.Clear();
            foreach (var c in s.YaraMatchCategories) YaraCategories.Add(c);
            TopRemoteEndpoints.Clear();
            foreach (var e in s.TopRemoteEndpoints) TopRemoteEndpoints.Add(e);
            ThreatFeedBreakdown.Clear();
            foreach (var f in s.ThreatFeedBreakdown) ThreatFeedBreakdown.Add(f);
            HardeningByCategory.Clear();
            foreach (var h in s.HardeningByCategory) HardeningByCategory.Add(h);
            MitreCoverage.Clear();
            foreach (var m in s.MitreCoverage) MitreCoverage.Add(m);

            StatusMessage = "SOC analytics refreshed.";
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
        }
        finally { IsBusy = false; }
    }
}

public sealed class SocBucketBar
{
    public string Label { get; init; } = string.Empty;
    public int Value { get; init; }
    public string ValueText => Value.ToString();
    public double BarHeight { get; init; }
}
