using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

/// <summary>
/// SOC Platform connection page.
///
/// This is the screen that answers the only question that matters to a customer
/// on a managed plan: "is this machine actually reporting, and what is it
/// reporting?" Every value shown here is read from the agent's real state, so a
/// machine that is enrolled but failing to deliver says so instead of showing a
/// reassuring green dot.
///
/// The consent switch is deliberately prominent and defaults to off. Telemetry
/// leaves the device only when the user (or their administrator) turned it on.
/// </summary>
public sealed class PlatformAgentViewModel : ViewModelBase
{
    private readonly IPlatformAgentService _agent;
    private readonly ISettingsService _settings;
    private readonly IEventLogService _events;

    private string _platformUrl = string.Empty;
    private string _enrollmentCode = string.Empty;
    private string _connectionText = "Not configured";
    private string _enrollmentText = "This device is not enrolled.";
    private bool _telemetryOptIn;
    private string _queueText = "Nothing queued.";
    private string _lastDeliveryText = "Never delivered.";
    private string _pendingActionsText = "No pending actions.";

    public PlatformAgentViewModel(IPlatformAgentService agent, ISettingsService settings, IEventLogService events)
    {
        _agent = agent;
        _settings = settings;
        _events = events;

        PlatformUrl = settings.Current.PlatformBaseUrl;
        _telemetryOptIn = settings.Current.TelemetryOptIn && agent.IsEnrolled;

        EnrollCommand = new RelayCommand(EnrollAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(PlatformUrl));
        UnenrollCommand = new RelayCommand(UnenrollAsync, () => !IsBusy && _agent.IsEnrolled);
        SaveUrlCommand = new RelayCommand(SaveUrlAsync);
        ToggleConsentCommand = new RelayCommand(ToggleConsentAsync, () => _agent.IsEnrolled);
        SendNowCommand = new RelayCommand(SendNowAsync, () => _agent.IsReportingEnabled && _agent.SpoolDepth > 0);
        CheckinCommand = new RelayCommand(CheckinAsync, () => _agent.IsEnrolled);

        Refresh();
    }

    public RelayCommand EnrollCommand { get; }
    public RelayCommand UnenrollCommand { get; }
    public RelayCommand SaveUrlCommand { get; }
    public RelayCommand ToggleConsentCommand { get; }
    public RelayCommand SendNowCommand { get; }
    public RelayCommand CheckinCommand { get; }

    public ObservableCollection<string> PendingActions { get; } = new();

    public string PlatformUrl
    {
        get => _platformUrl;
        set => SetProperty(ref _platformUrl, value);
    }

    public string EnrollmentCode
    {
        get => _enrollmentCode;
        set => SetProperty(ref _enrollmentCode, value);
    }

    public string ConnectionText
    {
        get => _connectionText;
        set => SetProperty(ref _connectionText, value);
    }

    public string EnrollmentText
    {
        get => _enrollmentText;
        set => SetProperty(ref _enrollmentText, value);
    }

    public string QueueText
    {
        get => _queueText;
        set => SetProperty(ref _queueText, value);
    }

    public string LastDeliveryText
    {
        get => _lastDeliveryText;
        set => SetProperty(ref _lastDeliveryText, value);
    }

    public string PendingActionsText
    {
        get => _pendingActionsText;
        set => SetProperty(ref _pendingActionsText, value);
    }

    /// <summary>Whether telemetry is leaving this device right now.</summary>
    public bool TelemetryOptIn
    {
        get => _telemetryOptIn;
        private set
        {
            if (SetProperty(ref _telemetryOptIn, value))
            {
                OnPropertyChanged(nameof(ConsentButtonText));
                OnPropertyChanged(nameof(ReportingStateText));
            }
        }
    }

    public string ConsentButtonText => _telemetryOptIn ? "Stop reporting" : "Start reporting";

    public bool IsEnrolled => _agent.IsEnrolled;

    public string ReportingStateText => !_agent.IsEnrolled
        ? "Not enrolled — nothing is sent."
        : _telemetryOptIn
            ? "Reporting enabled — telemetry is sent to your SOC."
            : "Reporting paused — events are not sent.";

    /// <summary>Re-read every displayed value from the agent's live state.</summary>
    public void Refresh()
    {
        var url = _settings.Current.PlatformBaseUrl;
        ConnectionText = string.IsNullOrWhiteSpace(url)
            ? "Not configured — enter your SOC platform URL."
            : _agent.IsEnrolled
                ? $"Enrolled · device {_settings.Current.PlatformDeviceId?.ToString()[..8]}"
                : $"Configured · {url}";

        EnrollmentText = _agent.IsEnrolled
            ? "This device is enrolled and trusted by the platform."
            : "This device is not enrolled. Enrol to start sending telemetry.";

        QueueText = _agent.SpoolDepth switch
        {
            0 => "Nothing queued.",
            1 => "1 event waiting to be sent.",
            var n => $"{n} events waiting to be sent.",
        };

        LastDeliveryText = _settings.Current.PlatformLastDeliveryUtc is { } last
            ? $"Last delivery: {last.ToLocalTime():yyyy-MM-dd HH:mm} ({Relative(last)})"
            : "Never delivered.";

        TelemetryOptIn = _settings.Current.TelemetryOptIn && _agent.IsEnrolled;

        OnPropertyChanged(nameof(IsEnrolled));
        OnPropertyChanged(nameof(ReportingStateText));
        EnrollCommand.RaiseCanExecuteChanged();
        UnenrollCommand.RaiseCanExecuteChanged();
        ToggleConsentCommand.RaiseCanExecuteChanged();
        SendNowCommand.RaiseCanExecuteChanged();
        CheckinCommand.RaiseCanExecuteChanged();
    }

    private async Task SaveUrlAsync()
    {
        ClearMessages();
        var url = PlatformUrl.Trim().TrimEnd('/');

        // Validate before saving: a typo here means a device that silently never
        // reports, which is far worse than a rejected click.
        if (url.Length > 0 &&
            (!Uri.TryCreate(url, UriKind.Absolute, out var parsed) ||
             (parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != Uri.UriSchemeHttp)))
        {
            ErrorMessage = "Enter a full URL beginning with https:// — for example https://soc.example.com";
            return;
        }

        if (url.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            StatusMessage = "Saved. Warning: this address is not HTTPS, so telemetry would travel unencrypted.";

        PlatformUrl = url;
        _settings.Current.PlatformBaseUrl = url;
        await _settings.SaveAsync();

        if (StatusMessage.Length == 0) StatusMessage = "Platform address saved.";
        Refresh();
    }

    private async Task EnrollAsync()
    {
        ClearMessages();
        IsBusy = true;
        try
        {
            var url = PlatformUrl.Trim().TrimEnd('/');
            if (url.Length == 0)
            {
                ErrorMessage = "Enter your SOC platform URL first.";
                return;
            }

            _settings.Current.PlatformBaseUrl = url;
            await _settings.SaveAsync();

            var result = await _agent.EnrollAsync(EnrollmentCode.Trim());
            if (!result.Success)
            {
                ErrorMessage = result.Message;
                return;
            }

            StatusMessage = string.IsNullOrWhiteSpace(result.Value!.Warning)
                ? "Enrolled. This device now appears in your SOC console."
                : $"Enrolled, with a warning: {result.Value.Warning}";

            await _events.RecordAsync("Platform", "Device enrolled with SOC platform", true);
            EnrollmentCode = string.Empty;
        }
        finally
        {
            IsBusy = false;
            Refresh();
        }
    }

    private async Task UnenrollAsync()
    {
        ClearMessages();
        IsBusy = true;
        try
        {
            var result = await _agent.UnenrollAsync();
            if (!result.Success)
            {
                ErrorMessage = result.Message;
                return;
            }

            StatusMessage = "Unenrolled. This device stopped reporting and its key was discarded.";
            await _events.RecordAsync("Platform", "Device unenrolled from SOC platform", true);
        }
        finally
        {
            IsBusy = false;
            Refresh();
        }
    }

    private async Task ToggleConsentAsync()
    {
        ClearMessages();
        _settings.Current.TelemetryOptIn = !_settings.Current.TelemetryOptIn;
        await _settings.SaveAsync();

        TelemetryOptIn = _settings.Current.TelemetryOptIn;
        StatusMessage = _settings.Current.TelemetryOptIn
            ? "Reporting enabled. Security events from this device are sent to your SOC."
            : "Reporting paused. No events leave this device.";

        await _events.RecordAsync("Platform",
            _settings.Current.TelemetryOptIn ? "Platform telemetry enabled" : "Platform telemetry paused",
            true);
        Refresh();
    }

    private async Task SendNowAsync()
    {
        ClearMessages();
        IsBusy = true;
        try
        {
            var result = await _agent.FlushAsync();
            if (!result.Success)
            {
                // A failed flush keeps everything queued; say so plainly rather
                // than implying the data was lost.
                ErrorMessage = $"{result.Message} Queued events are retained and will retry automatically.";
                return;
            }

            StatusMessage = _agent.SpoolDepth == 0
                ? "All queued events delivered."
                : $"Delivered a batch. {_agent.SpoolDepth} events still queued.";
        }
        finally
        {
            IsBusy = false;
            Refresh();
        }
    }

    private async Task CheckinAsync()
    {
        ClearMessages();
        IsBusy = true;
        try
        {
            var result = await _agent.CheckinAsync();
            if (!result.Success)
            {
                ErrorMessage = result.Message;
                return;
            }

            PendingActions.Clear();
            foreach (var action in result.Value!.PendingActions)
                PendingActions.Add($"{action.Type} — {action.Id}");

            PendingActionsText = PendingActions.Count == 0
                ? "No pending actions."
                : $"{PendingActions.Count} action(s) requested by your SOC:";

            StatusMessage = "Checked in with the SOC platform.";
        }
        finally
        {
            IsBusy = false;
            Refresh();
        }
    }

    private static string Relative(DateTimeOffset when)
    {
        var delta = DateTimeOffset.UtcNow - when;
        return delta.TotalMinutes switch
        {
            < 1 => "just now",
            < 60 => $"{(int)delta.TotalMinutes} min ago",
            < 1440 => $"{(int)delta.TotalHours} h ago",
            _ => $"{(int)delta.TotalDays} d ago",
        };
    }
}
