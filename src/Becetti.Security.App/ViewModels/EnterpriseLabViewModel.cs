using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Enterprise Threat Lab: Windows Sandbox detonator, AMSI script scanner,
/// unbacked-memory/thread hunter, Syslog/CEF SIEM export, and live process threat watcher.
/// </summary>
public sealed class EnterpriseLabViewModel : ViewModelBase
{
    private readonly IWindowsSandboxService _sandbox;
    private readonly IAmsiScanService _amsi;
    private readonly IUnbackedMemoryHunterService _memoryHunter;
    private readonly ISyslogExportService _syslog;
    private readonly IProcessThreatWatchService _processWatch;
    private readonly ISocAnalyticsService _analytics;

    private string _sandboxPath = string.Empty;
    private bool _sandboxNetworking;
    private bool _sandboxReadOnly = true;
    private string _sandboxStatus = "Windows Sandbox ready check not run yet.";

    private string _amsiPath = string.Empty;
    private string _amsiText = string.Empty;
    private string _amsiVerdict = "No scan yet.";
    private string _amsiDetails = string.Empty;

    private string _memoryStatus = "No scan yet.";
    private string _syslogHost = "127.0.0.1";
    private string _syslogPort = "514";
    private string _syslogTransport = "UDP";
    private string _syslogFormat = "CEF";
    private string _syslogStatus = "No export yet.";

    private string _watchStatus = "Watcher stopped.";
    private bool _isWatching;

    public EnterpriseLabViewModel(
        IWindowsSandboxService sandbox,
        IAmsiScanService amsi,
        IUnbackedMemoryHunterService memoryHunter,
        ISyslogExportService syslog,
        IProcessThreatWatchService processWatch,
        ISocAnalyticsService analytics)
    {
        _sandbox = sandbox;
        _amsi = amsi;
        _memoryHunter = memoryHunter;
        _syslog = syslog;
        _processWatch = processWatch;
        _analytics = analytics;

        CheckSandboxCommand = new RelayCommand(CheckSandboxAsync);
        LaunchSandboxCommand = new RelayCommand(LaunchSandboxAsync, () => !IsBusy);
        BrowseSandboxSampleCommand = new RelayCommand(BrowseSandboxSampleAsync);

        BrowseAmsiFileCommand = new RelayCommand(BrowseAmsiFileAsync);
        ScanAmsiFileCommand = new RelayCommand(ScanAmsiFileAsync, () => !IsBusy);
        ScanAmsiTextCommand = new RelayCommand(ScanAmsiTextAsync, () => !IsBusy);

        ScanMemoryCommand = new RelayCommand(ScanMemoryAsync, () => !IsBusy);

        ExportSyslogCommand = new RelayCommand(ExportSyslogAsync, () => !IsBusy);
        SendSyslogTestCommand = new RelayCommand(SendSyslogTestAsync, () => !IsBusy);

        StartWatchCommand = new RelayCommand(StartWatchAsync, () => !IsBusy);
        StopWatchCommand = new RelayCommand(StopWatchAsync, () => !IsBusy);
        RefreshWatchCommand = new RelayCommand(RefreshWatchAsync);

        _processWatch.AlertRaised += (_, alert) =>
        {
            try
            {
                // marshal through dispatcher in view? easiest to add on UI thread via enqueue in view; we store and refresh on command.
                // For now keep a simple buffer; the view refresh button will show it.
            }
            catch (Exception ex) { Becetti.Security.App.Helpers.AppLog.Warning("EnterpriseLabViewModel", ex); }
        };
    }

    public RelayCommand CheckSandboxCommand { get; }
    public RelayCommand LaunchSandboxCommand { get; }
    public RelayCommand BrowseSandboxSampleCommand { get; }
    public RelayCommand BrowseAmsiFileCommand { get; }
    public RelayCommand ScanAmsiFileCommand { get; }
    public RelayCommand ScanAmsiTextCommand { get; }
    public RelayCommand ScanMemoryCommand { get; }
    public RelayCommand ExportSyslogCommand { get; }
    public RelayCommand SendSyslogTestCommand { get; }
    public RelayCommand StartWatchCommand { get; }
    public RelayCommand StopWatchCommand { get; }
    public RelayCommand RefreshWatchCommand { get; }

    public ObservableCollection<UnbackedMemoryFindingRow> MemoryFindings { get; } = new();
    public ObservableCollection<ProcessThreatAlert> WatchAlerts { get; } = new();

    public string SandboxPath { get => _sandboxPath; set => SetProperty(ref _sandboxPath, value); }
    public bool SandboxNetworking { get => _sandboxNetworking; set => SetProperty(ref _sandboxNetworking, value); }
    public bool SandboxReadOnly { get => _sandboxReadOnly; set => SetProperty(ref _sandboxReadOnly, value); }
    public string SandboxStatus { get => _sandboxStatus; set => SetProperty(ref _sandboxStatus, value); }

    public string AmsiPath { get => _amsiPath; set => SetProperty(ref _amsiPath, value); }
    public string AmsiText { get => _amsiText; set => SetProperty(ref _amsiText, value); }
    public string AmsiVerdict { get => _amsiVerdict; set => SetProperty(ref _amsiVerdict, value); }
    public string AmsiDetails { get => _amsiDetails; set => SetProperty(ref _amsiDetails, value); }

    public string MemoryStatus { get => _memoryStatus; set => SetProperty(ref _memoryStatus, value); }

    public string SyslogHost { get => _syslogHost; set => SetProperty(ref _syslogHost, value); }
    public string SyslogPort { get => _syslogPort; set => SetProperty(ref _syslogPort, value); }
    public string SyslogTransport { get => _syslogTransport; set => SetProperty(ref _syslogTransport, value); }
    public string SyslogFormat { get => _syslogFormat; set => SetProperty(ref _syslogFormat, value); }
    public string SyslogStatus { get => _syslogStatus; set => SetProperty(ref _syslogStatus, value); }

    public string WatchStatus { get => _watchStatus; set => SetProperty(ref _watchStatus, value); }
    public bool IsWatching { get => _isWatching; set => SetProperty(ref _isWatching, value); }

    public IReadOnlyList<string> TransportOptions { get; } = new[] { "UDP", "TCP" };
    public IReadOnlyList<string> FormatOptions { get; } = new[] { "CEF", "JSON" };

    public async Task LoadAsync()
    {
        // Show current watcher state
        RefreshWatchState();
        await Task.CompletedTask;
    }

    private Task BrowseSandboxSampleAsync()
    {
        // UI picker is done in code-behind; this command is a no-op placeholder for binding if needed.
        StatusMessage = "Use the Browse button to choose a file/folder.";
        return Task.CompletedTask;
    }

    private Task BrowseAmsiFileAsync()
    {
        StatusMessage = "Use the Browse button to choose a script/file.";
        return Task.CompletedTask;
    }

    public async Task CheckSandboxAsync()
    {
        IsBusy = true;
        ClearMessages();
        try
        {
            var res = await _sandbox.IsSandboxAvailableAsync();
            SandboxStatus = res.Message;
            _analytics.RecordSandboxCheck(res.Success && res.Value, res.Message);
            if (res.Success && res.Value) StatusMessage = res.Message;
            else ErrorMessage = res.Message;
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    public async Task LaunchSandboxAsync()
    {
        if (string.IsNullOrWhiteSpace(SandboxPath)) { ErrorMessage = "Select a file or folder first."; return; }
        IsBusy = true;
        ClearMessages();
        try
        {
            var res = await _sandbox.LaunchSampleAsync(new SandboxLaunchRequest
            {
                SamplePath = SandboxPath.Trim(),
                NetworkingEnabled = SandboxNetworking,
                MappedFolderReadOnly = SandboxReadOnly
            });
            if (res.Success && res.Value is not null)
            {
                SandboxStatus = $"{res.Message}\nWSB: {res.Value.WsbPath}";
                StatusMessage = res.Message;
            }
            else
            {
                ErrorMessage = res.Message;
                SandboxStatus = res.Message;
            }
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    public async Task ScanAmsiFileAsync()
    {
        if (string.IsNullOrWhiteSpace(AmsiPath)) { ErrorMessage = "Select a script/file to scan."; return; }
        IsBusy = true;
        ClearMessages();
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var res = await _amsi.ScanFileAsync(AmsiPath.Trim());
            sw.Stop();
            if (res.Success && res.Value is not null) _analytics.RecordAmsiScan(res.Value, sw.Elapsed.TotalMilliseconds);
            ApplyAmsiResult(res);
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    public async Task ScanAmsiTextAsync()
    {
        if (string.IsNullOrWhiteSpace(AmsiText)) { ErrorMessage = "Paste script content to scan."; return; }
        IsBusy = true;
        ClearMessages();
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var res = await _amsi.ScanTextAsync(AmsiText, "pasted-script");
            sw.Stop();
            if (res.Success && res.Value is not null) _analytics.RecordAmsiScan(res.Value, sw.Elapsed.TotalMilliseconds);
            ApplyAmsiResult(res);
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    private void ApplyAmsiResult(OperationResult<AmsiScanResult> res)
    {
        if (!res.Success || res.Value is null)
        {
            ErrorMessage = res.Message;
            AmsiVerdict = "Scan failed";
            AmsiDetails = res.Message;
            return;
        }

        var v = res.Value;
        AmsiVerdict = $"{v.Verdict} (score {v.RiskScore}/100, AMSI={v.AmsiResultName}, YARA={v.MatchedYaraRules.Count})";
        var lines = new List<string>
        {
            $"Target: {v.Target}",
            $"Should block: {v.ShouldBlock}",
            $"AMSI available: {v.AmsiAvailable}",
            $"AMSI result: {v.AmsiResultName} (raw {v.AmsiResultRaw})",
            $"YARA matches: {(v.MatchedYaraRules.Count == 0 ? "none" : string.Join(", ", v.MatchedYaraRules))}",
            "",
            "Findings:"
        };
        if (v.Findings.Count == 0) lines.Add("- None");
        else lines.AddRange(v.Findings.Select(f => "- " + f));
        AmsiDetails = string.Join(Environment.NewLine, lines);
        StatusMessage = res.Message;
    }

    public async Task ScanMemoryAsync()
    {
        IsBusy = true;
        ClearMessages();
        try
        {
            var res = await _memoryHunter.ScanAsync();
            MemoryFindings.Clear();
            if (!res.Success || res.Value is null)
            {
                ErrorMessage = res.Message;
                MemoryStatus = res.Message;
                return;
            }

            _analytics.RecordUnbackedScan(res.Value);

            foreach (var f in res.Value.Findings.Take(200))
            {
                MemoryFindings.Add(new UnbackedMemoryFindingRow
                {
                    Risk = f.Risk,
                    Process = $"{f.ProcessName} (PID {f.ProcessId})",
                    ThreadId = f.ThreadId.ToString(),
                    StartAddress = f.StartAddress,
                    Protection = f.Protection,
                    Reason = f.Reason
                });
            }

            MemoryStatus = res.Value.Summary;
            StatusMessage = res.Message;
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    public async Task ExportSyslogAsync()
    {
        IsBusy = true;
        ClearMessages();
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var res = await _syslog.ExportRecentEventsAsync(BuildSyslogConfig(), 200);
            sw.Stop();
            if (res.Success && res.Value is not null) _analytics.RecordSiemExport(res.Value, sw.Elapsed.TotalSeconds);
            SyslogStatus = res.Message;
            if (res.Success) StatusMessage = res.Message; else ErrorMessage = res.Message;
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    public async Task SendSyslogTestAsync()
    {
        IsBusy = true;
        ClearMessages();
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var res = await _syslog.SendTestMessageAsync(BuildSyslogConfig());
            sw.Stop();
            if (res.Success && res.Value is not null) _analytics.RecordSiemExport(res.Value, sw.Elapsed.TotalSeconds);
            SyslogStatus = res.Message;
            if (res.Success) StatusMessage = res.Message; else ErrorMessage = res.Message;
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    private SyslogExportConfig BuildSyslogConfig()
    {
        int.TryParse(SyslogPort, out var port);
        if (port <= 0) port = 514;
        return new SyslogExportConfig
        {
            Enabled = true,
            Host = (SyslogHost ?? string.Empty).Trim(),
            Port = port,
            Transport = string.Equals(SyslogTransport, "TCP", StringComparison.OrdinalIgnoreCase) ? Becetti.Security.Core.Models.SyslogTransport.Tcp : Becetti.Security.Core.Models.SyslogTransport.Udp,
            Format = string.Equals(SyslogFormat, "JSON", StringComparison.OrdinalIgnoreCase) ? SyslogExportFormat.Json : SyslogExportFormat.Cef,
            AppName = "BECETTI-SECURITY"
        };
    }

    public async Task StartWatchAsync()
    {
        IsBusy = true;
        ClearMessages();
        try
        {
            var res = await _processWatch.StartAsync();
            WatchStatus = res.Message;
            if (res.Success) StatusMessage = res.Message; else ErrorMessage = res.Message;
            RefreshWatchState();
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
    }

    public Task StopWatchAsync()
    {
        IsBusy = true;
        ClearMessages();
        try
        {
            var res = _processWatch.Stop();
            WatchStatus = res.Message;
            if (res.Success) StatusMessage = res.Message; else ErrorMessage = res.Message;
            RefreshWatchState();
        }
        finally { IsBusy = false; RaiseAllCanExecute(); }
        return Task.CompletedTask;
    }

    public Task RefreshWatchAsync()
    {
        RefreshWatchState();
        return Task.CompletedTask;
    }

    private void RefreshWatchState()
    {
        IsWatching = _processWatch.IsWatching;
        WatchAlerts.Clear();
        foreach (var a in _processWatch.GetRecentAlerts(200))
            WatchAlerts.Add(a);
        WatchStatus = IsWatching
            ? $"Watching live process creation. Alerts: {_processWatch.AlertsCount}."
            : $"Watcher stopped. Alerts captured: {_processWatch.AlertsCount}.";
    }

    private void RaiseAllCanExecute()
    {
        LaunchSandboxCommand.RaiseCanExecuteChanged();
        ScanAmsiFileCommand.RaiseCanExecuteChanged();
        ScanAmsiTextCommand.RaiseCanExecuteChanged();
        ScanMemoryCommand.RaiseCanExecuteChanged();
        ExportSyslogCommand.RaiseCanExecuteChanged();
        SendSyslogTestCommand.RaiseCanExecuteChanged();
        StartWatchCommand.RaiseCanExecuteChanged();
        StopWatchCommand.RaiseCanExecuteChanged();
    }
}

public sealed class UnbackedMemoryFindingRow
{
    public string Risk { get; init; } = string.Empty;
    public string Process { get; init; } = string.Empty;
    public string ThreadId { get; init; } = string.Empty;
    public string StartAddress { get; init; } = string.Empty;
    public string Protection { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
}
