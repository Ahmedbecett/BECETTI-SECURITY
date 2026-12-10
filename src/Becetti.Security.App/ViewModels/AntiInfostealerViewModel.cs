using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

public sealed class AntiInfostealerViewModel : ViewModelBase
{
    private readonly IAntiInfostealerService _service;
    private readonly ISettingsService _settings;

    private string _status = "Anti-Infostealer Shield not scanned yet.";
    private string _guardStatus = "Guard stopped.";
    private bool _guardEnabled;
    private bool _autoBlockEnabled;
    private string _newWhitelistEntry = string.Empty;
    private string _watchedTargets = "0";
    private string _existingTargets = "0";
    private string _alertsCount = "0";
    private string _whitelistCount = "0";

    public AntiInfostealerViewModel(IAntiInfostealerService service, ISettingsService settings)
    {
        _service = service;
        _settings = settings;

        ScanNowCommand = new RelayCommand(ScanNowAsync, () => !IsBusy);
        StartGuardCommand = new RelayCommand(StartGuardAsync, () => !IsBusy);
        StopGuardCommand = new RelayCommand(StopGuardAsync, () => !IsBusy);
        AddWhitelistCommand = new RelayCommand(AddWhitelistAsync, () => !IsBusy);
        RefreshCommand = new RelayCommand(RefreshAsync, () => !IsBusy);
    }

    public RelayCommand ScanNowCommand { get; }
    public RelayCommand StartGuardCommand { get; }
    public RelayCommand StopGuardCommand { get; }
    public RelayCommand AddWhitelistCommand { get; }
    public RelayCommand RefreshCommand { get; }

    public ObservableCollection<SensitiveDataTarget> Targets { get; } = new();
    public ObservableCollection<InfostealerWhitelistEntry> Whitelist { get; } = new();
    public ObservableCollection<InfostealerAlert> Alerts { get; } = new();

    public string Status { get => _status; private set => SetProperty(ref _status, value); }
    public string GuardStatus { get => _guardStatus; private set => SetProperty(ref _guardStatus, value); }
    public bool GuardEnabled { get => _guardEnabled; private set => SetProperty(ref _guardEnabled, value); }
    public bool AutoBlockEnabled
    {
        get => _autoBlockEnabled;
        set
        {
            if (SetProperty(ref _autoBlockEnabled, value))
            {
                _settings.Current.AntiInfostealerAutoBlockEnabled = value;
                _ = _settings.SaveAsync();
            }
        }
    }
    public string NewWhitelistEntry { get => _newWhitelistEntry; set => SetProperty(ref _newWhitelistEntry, value); }
    public string WatchedTargets { get => _watchedTargets; private set => SetProperty(ref _watchedTargets, value); }
    public string ExistingTargets { get => _existingTargets; private set => SetProperty(ref _existingTargets, value); }
    public string AlertsCount { get => _alertsCount; private set => SetProperty(ref _alertsCount, value); }
    public string WhitelistCount { get => _whitelistCount; private set => SetProperty(ref _whitelistCount, value); }

    public async Task RefreshAsync()
    {
        try
        {
            ApplySnapshot(_service.GetSnapshot());
            await Task.CompletedTask;
        }
        catch (Exception ex) { ErrorMessage = ex.Message; }
    }

    public async Task ScanNowAsync()
    {
        IsBusy = true;
        ClearMessages();
        try
        {
            var res = await _service.ScanNowAsync();
            if (res.Success && res.Value is not null)
            {
                ApplySnapshot(res.Value);
                StatusMessage = res.Message;
            }
            else
            {
                ErrorMessage = res.Message;
            }
            Status = res.Message;
        }
        finally { IsBusy = false; RaiseAll(); }
    }

    public async Task StartGuardAsync()
    {
        IsBusy = true; ClearMessages();
        try
        {
            var res = await _service.StartGuardAsync();
            Status = res.Message;
            if (res.Success) { StatusMessage = res.Message; GuardStatus = "Guard active."; } else ErrorMessage = res.Message;
            ApplySnapshot(_service.GetSnapshot());
        }
        finally { IsBusy = false; RaiseAll(); }
    }

    public async Task StopGuardAsync()
    {
        IsBusy = true; ClearMessages();
        try
        {
            var res = await _service.StopGuardAsync();
            Status = res.Message;
            if (res.Success) { StatusMessage = res.Message; GuardStatus = "Guard stopped."; } else ErrorMessage = res.Message;
            ApplySnapshot(_service.GetSnapshot());
        }
        finally { IsBusy = false; RaiseAll(); }
    }

    public async Task AddWhitelistAsync()
    {
        if (string.IsNullOrWhiteSpace(NewWhitelistEntry)) { ErrorMessage = "Enter a process name."; return; }
        IsBusy = true; ClearMessages();
        try
        {
            var res = await _service.AddWhitelistEntryAsync(NewWhitelistEntry.Trim());
            if (res.Success) { StatusMessage = res.Message; NewWhitelistEntry = string.Empty; }
            else ErrorMessage = res.Message;
            ApplySnapshot(_service.GetSnapshot());
        }
        finally { IsBusy = false; RaiseAll(); }
    }

    public async Task RemoveWhitelistAsync(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        IsBusy = true; ClearMessages();
        try
        {
            var res = await _service.RemoveWhitelistEntryAsync(name);
            if (res.Success) StatusMessage = res.Message; else ErrorMessage = res.Message;
            ApplySnapshot(_service.GetSnapshot());
        }
        finally { IsBusy = false; RaiseAll(); }
    }

    private void ApplySnapshot(AntiInfostealerSnapshot snap)
    {
        GuardEnabled = snap.GuardEnabled;
        AutoBlockEnabled = _settings.Current.AntiInfostealerAutoBlockEnabled;
        GuardStatus = snap.Status;
        WatchedTargets = snap.WatchedTargetCount.ToString();
        ExistingTargets = snap.ExistingTargetCount.ToString();
        AlertsCount = snap.BlockedOrAlertedCount.ToString();
        WhitelistCount = snap.WhitelistCount.ToString();

        Targets.Clear();
        foreach (var t in snap.Targets.Where(x => x.Exists).OrderBy(x => x.Category).ThenBy(x => x.AppName).Take(200))
            Targets.Add(t);

        Whitelist.Clear();
        foreach (var w in snap.Whitelist.OrderBy(x => x.Name))
            Whitelist.Add(w);

        Alerts.Clear();
        foreach (var a in snap.RecentAlerts.Take(100))
            Alerts.Add(a);
    }

    private void RaiseAll()
    {
        ScanNowCommand.RaiseCanExecuteChanged();
        StartGuardCommand.RaiseCanExecuteChanged();
        StopGuardCommand.RaiseCanExecuteChanged();
        AddWhitelistCommand.RaiseCanExecuteChanged();
        RefreshCommand.RaiseCanExecuteChanged();
    }
}
