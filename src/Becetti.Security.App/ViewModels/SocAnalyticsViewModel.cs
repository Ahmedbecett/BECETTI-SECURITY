using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

public sealed class SocAnalyticsViewModel : ViewModelBase
{
    private readonly ISocAnalyticsService _analytics;

    private string _lastUpdated = "Not refreshed yet.";
    private string _processWatcherActive = "No";
    private string _processAlertsTotal = "0";
    private string _processAlertsLast60 = "0";
    private string _memoryRiskPercentText = "0%";
    private double _memoryRiskPercent;
    private string _unbackedFindings = "0";
    private string _unbackedProcesses = "0";
    private string _unbackedThreads = "0";

    private string _sandboxAvailable = "Unknown";
    private string _sandboxStatus = string.Empty;

    private string _amsiScansTotal = "0";
    private string _amsiBlockedTotal = "0";
    private string _amsiSuspiciousTotal = "0";
    private string _amsiAvgLatencyMs = "0";
    private string _amsiObfuscationRatio = "0";

    private string _yaraEngineVersion = string.Empty;
    private string _yaraRulesLoaded = "0";
    private string _yaraLastFiles = "0";
    private string _yaraLastMatches = "0";
    private string _yaraLastSeconds = "0";
    private string _yaraFilesPerSec = "0";

    private string _activeConnections = "0";
    private string _establishedConnections = "0";
    private string _listeningPorts = "0";
    private string _threatFeedIndicators = "0";
    private string _threatFeedStatus = string.Empty;

    private string _hardeningScore = "0";
    private string _persistenceFindings = "0";

    private string _siemExportedTotal = "0";
    private string _siemLastEps = "0";
    private string _siemLastDestination = string.Empty;
    private string _siemLastStatus = string.Empty;

    public SocAnalyticsViewModel(ISocAnalyticsService analytics)
    {
        _analytics = analytics;
        RefreshCommand = new RelayCommand(RefreshAsync);
    }

    public RelayCommand RefreshCommand { get; }

    public ObservableCollection<SocBucketBar> ProcessBuckets { get; } = new();
    public ObservableCollection<NameValueMetric> YaraCategories { get; } = new();
    public ObservableCollection<NameValueMetric> MitreCounts { get; } = new();
    public ObservableCollection<NameValueMetric> TopRemoteEndpoints { get; } = new();

    public string LastUpdated { get => _lastUpdated; private set => SetProperty(ref _lastUpdated, value); }
    public string ProcessWatcherActive { get => _processWatcherActive; private set => SetProperty(ref _processWatcherActive, value); }
    public string ProcessAlertsTotal { get => _processAlertsTotal; private set => SetProperty(ref _processAlertsTotal, value); }
    public string ProcessAlertsLast60 { get => _processAlertsLast60; private set => SetProperty(ref _processAlertsLast60, value); }
    public double MemoryRiskPercent { get => _memoryRiskPercent; private set => SetProperty(ref _memoryRiskPercent, value); }
    public string MemoryRiskPercentText { get => _memoryRiskPercentText; private set => SetProperty(ref _memoryRiskPercentText, value); }
    public string UnbackedFindings { get => _unbackedFindings; private set => SetProperty(ref _unbackedFindings, value); }
    public string UnbackedProcesses { get => _unbackedProcesses; private set => SetProperty(ref _unbackedProcesses, value); }
    public string UnbackedThreads { get => _unbackedThreads; private set => SetProperty(ref _unbackedThreads, value); }

    public string SandboxAvailable { get => _sandboxAvailable; private set => SetProperty(ref _sandboxAvailable, value); }
    public string SandboxStatus { get => _sandboxStatus; private set => SetProperty(ref _sandboxStatus, value); }

    public string AmsiScansTotal { get => _amsiScansTotal; private set => SetProperty(ref _amsiScansTotal, value); }
    public string AmsiBlockedTotal { get => _amsiBlockedTotal; private set => SetProperty(ref _amsiBlockedTotal, value); }
    public string AmsiSuspiciousTotal { get => _amsiSuspiciousTotal; private set => SetProperty(ref _amsiSuspiciousTotal, value); }
    public string AmsiAvgLatencyMs { get => _amsiAvgLatencyMs; private set => SetProperty(ref _amsiAvgLatencyMs, value); }
    public string AmsiObfuscationRatio { get => _amsiObfuscationRatio; private set => SetProperty(ref _amsiObfuscationRatio, value); }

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
    public string ThreatFeedStatus { get => _threatFeedStatus; private set => SetProperty(ref _threatFeedStatus, value); }

    public string HardeningScore { get => _hardeningScore; private set => SetProperty(ref _hardeningScore, value); }
    public string PersistenceFindings { get => _persistenceFindings; private set => SetProperty(ref _persistenceFindings, value); }

    public string SiemExportedTotal { get => _siemExportedTotal; private set => SetProperty(ref _siemExportedTotal, value); }
    public string SiemLastEps { get => _siemLastEps; private set => SetProperty(ref _siemLastEps, value); }
    public string SiemLastDestination { get => _siemLastDestination; private set => SetProperty(ref _siemLastDestination, value); }
    public string SiemLastStatus { get => _siemLastStatus; private set => SetProperty(ref _siemLastStatus, value); }

    public async Task RefreshAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        ClearMessages();
        try
        {
            var s = await _analytics.GetSnapshotAsync();
            LastUpdated = $"Last updated: {s.CapturedAt.ToLocalTime():HH:mm:ss}";

            ProcessWatcherActive = s.ProcessWatcherActive ? "Active" : "Stopped";
            ProcessAlertsTotal = s.ProcessAlertsTotal.ToString();
            ProcessAlertsLast60 = s.ProcessAlertsLast60Seconds.ToString();
            MemoryRiskPercent = s.MemoryRiskPercent;
            MemoryRiskPercentText = $"{s.MemoryRiskPercent}%";
            UnbackedFindings = s.UnbackedFindingsLastScan.ToString();
            UnbackedProcesses = s.UnbackedProcessesScanned.ToString();
            UnbackedThreads = s.UnbackedThreadsScanned.ToString();

            SandboxAvailable = s.SandboxAvailable ? "Available" : "Unavailable";
            SandboxStatus = string.IsNullOrWhiteSpace(s.SandboxStatus) ? "Not checked yet." : s.SandboxStatus;

            AmsiScansTotal = s.AmsiScansTotal.ToString();
            AmsiBlockedTotal = s.AmsiBlockedTotal.ToString();
            AmsiSuspiciousTotal = s.AmsiSuspiciousTotal.ToString();
            AmsiAvgLatencyMs = s.AmsiAvgLatencyMs.ToString("F1");
            AmsiObfuscationRatio = s.AmsiObfuscationRatioPercent.ToString("F1");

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
            ThreatFeedStatus = s.ThreatFeedStatus;

            HardeningScore = s.HardeningScorePercent.ToString();
            PersistenceFindings = s.PersistenceFindings.ToString();

            SiemExportedTotal = s.SiemEventsExportedTotal.ToString();
            SiemLastEps = s.SiemLastExportEps.ToString("F1");
            SiemLastDestination = string.IsNullOrWhiteSpace(s.SiemLastDestination) ? "(none)" : s.SiemLastDestination;
            SiemLastStatus = s.SiemLastStatus;

            ProcessBuckets.Clear();
            var max = Math.Max(1, s.ProcessAlertsPer5SecBuckets.DefaultIfEmpty(0).Max());
            int idx = 0;
            foreach (var b in s.ProcessAlertsPer5SecBuckets)
            {
                ProcessBuckets.Add(new SocBucketBar { Label = $"{(idx - 11) * 5}s", Value = b, BarHeight = Math.Max(2, (b * 60.0 / max)) });
                idx++;
            }

            YaraCategories.Clear();
            foreach (var c in s.YaraMatchCategories) YaraCategories.Add(c);

            MitreCounts.Clear();
            foreach (var m in s.MitreTechniqueCounts) MitreCounts.Add(m);

            TopRemoteEndpoints.Clear();
            foreach (var e in s.TopRemoteEndpoints) TopRemoteEndpoints.Add(e);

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
