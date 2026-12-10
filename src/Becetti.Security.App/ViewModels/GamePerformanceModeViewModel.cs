using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// Game/Performance Mode page: one real toggle that switches the Windows
/// power plan to High performance and turns on Windows' own Game Mode
/// setting while active, restoring both exactly when turned off.
/// </summary>
public sealed class GamePerformanceModeViewModel : ViewModelBase
{
    private readonly IGamePerformanceModeService _mode;
    private readonly ISettingsService _settings;
    private readonly IFullscreenActivityMonitorService _fullscreenMonitor;
    private readonly Microsoft.UI.Dispatching.DispatcherQueue? _dispatcher;
    private GamePerformanceStatus? _status;
    private bool _fullscreenQuietModeEnabled;
    private bool _isFullscreenAppActive;
    private string? _activeFullscreenProcessName;
    private string _fullscreenStatusText = "Fullscreen detection is off.";
    private EventHandler<FullscreenActivityChangedEventArgs>? _fullscreenHandler;

    public GamePerformanceModeViewModel(
        IGamePerformanceModeService mode,
        ISettingsService settings,
        IFullscreenActivityMonitorService fullscreenMonitor)
    {
        _mode = mode;
        _settings = settings;
        _fullscreenMonitor = fullscreenMonitor;
        _dispatcher = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();
        ToggleCommand = new RelayCommand(ToggleAsync, () => !IsBusy);
        RefreshCommand = new RelayCommand(LoadAsync);
    }

    public RelayCommand ToggleCommand { get; }
    public RelayCommand RefreshCommand { get; }

    public GamePerformanceStatus? Status
    {
        get => _status;
        private set
        {
            if (SetProperty(ref _status, value))
            {
                OnPropertyChanged(nameof(IsActive));
                OnPropertyChanged(nameof(ToggleButtonLabel));
            }
        }
    }

    public bool IsActive => Status?.Active == true;

    public string ToggleButtonLabel => IsActive ? "Turn off" : "Turn on";

    public bool FullscreenQuietModeEnabled
    {
        get => _fullscreenQuietModeEnabled;
        set
        {
            if (SetProperty(ref _fullscreenQuietModeEnabled, value))
                _ = ApplyFullscreenQuietModeSettingAsync(value);
        }
    }

    public bool IsFullscreenAppActive
    {
        get => _isFullscreenAppActive;
        private set
        {
            if (SetProperty(ref _isFullscreenAppActive, value))
                OnPropertyChanged(nameof(FullscreenStatusText));
        }
    }

    public string? ActiveFullscreenProcessName
    {
        get => _activeFullscreenProcessName;
        private set
        {
            if (SetProperty(ref _activeFullscreenProcessName, value))
                OnPropertyChanged(nameof(FullscreenStatusText));
        }
    }

    public string FullscreenStatusText
    {
        get
        {
            if (!FullscreenQuietModeEnabled)
                return "Fullscreen quiet mode is off.";
            return IsFullscreenAppActive
                ? $"Active fullscreen app: {ActiveFullscreenProcessName ?? "Unknown"}. Scheduled scans are deferred; noncritical notifications are suppressed."
                : "Enabled — watching the foreground window for fullscreen apps.";
        }
        private set => SetProperty(ref _fullscreenStatusText, value);
    }

    public async Task InitializeAsync()
    {
        SetProperty(ref _fullscreenQuietModeEnabled, _settings.Current.FullscreenQuietModeEnabled, nameof(FullscreenQuietModeEnabled));
        // Explicitly ensure the real monitor matches saved settings.
        if (_settings.Current.FullscreenQuietModeEnabled)
            _fullscreenMonitor.Start();
        else
            _fullscreenMonitor.Stop();

        AttachFullscreenListener();
        IsFullscreenAppActive = _fullscreenMonitor.IsFullscreenAppActive;
        ActiveFullscreenProcessName = _fullscreenMonitor.ActiveProcessName;
        OnPropertyChanged(nameof(FullscreenStatusText));
        await LoadAsync();
    }

    public void Deactivate()
    {
        if (_fullscreenHandler is not null)
        {
            _fullscreenMonitor.ActivityChanged -= _fullscreenHandler;
            _fullscreenHandler = null;
        }
    }

    private void AttachFullscreenListener()
    {
        if (_fullscreenHandler is not null)
            return;

        _fullscreenHandler = (_, e) => _dispatcher?.TryEnqueue(() =>
        {
            IsFullscreenAppActive = e.IsActive;
            ActiveFullscreenProcessName = e.ProcessName;
            OnPropertyChanged(nameof(FullscreenStatusText));
        });
        _fullscreenMonitor.ActivityChanged += _fullscreenHandler;
    }

    private async Task ApplyFullscreenQuietModeSettingAsync(bool enabled)
    {
        try
        {
            _settings.Current.FullscreenQuietModeEnabled = enabled;
            await _settings.SaveAsync();
            if (enabled)
                _fullscreenMonitor.Start();
            else
                _fullscreenMonitor.Stop();

            IsFullscreenAppActive = _fullscreenMonitor.IsFullscreenAppActive;
            ActiveFullscreenProcessName = _fullscreenMonitor.ActiveProcessName;
            OnPropertyChanged(nameof(FullscreenStatusText));
            StatusMessage = enabled
                ? "Fullscreen quiet mode enabled. Due scheduled scans will wait until fullscreen use ends, and noncritical notifications will be muted."
                : "Fullscreen quiet mode disabled.";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Could not save the fullscreen quiet-mode setting: {ex.Message}";
        }
    }

    private async Task ToggleAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        ClearMessages();
        try
        {
            var result = IsActive ? await _mode.DisableAsync() : await _mode.EnableAsync();
            if (!result.Success)
            {
                ErrorMessage = result.Message;
                return;
            }

            StatusMessage = result.Message;
            await LoadAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task LoadAsync()
    {
        var result = await _mode.GetStatusAsync();
        if (result.Success && result.Value is not null)
        {
            Status = result.Value;
        }
        else
        {
            ErrorMessage = result.Message;
        }
    }
}
