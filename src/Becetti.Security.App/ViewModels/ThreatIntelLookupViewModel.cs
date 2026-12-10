using System.Collections.ObjectModel;
using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.App.ViewModels;

public sealed class ThreatIntelLookupViewModel : ViewModelBase
{
    private readonly IThreatIntelLookupService _service;
    private readonly ISettingsService _settings;

    private string _query = string.Empty;
    private string _apiKey = string.Empty;
    private string _status = "Enter a file, hash, IP, or URL and run a lookup.";
    private string _verdict = "No lookup yet.";
    private string _vtSummary = string.Empty;
    private string _mbSummary = string.Empty;
    private string _permalink = string.Empty;
    private double _malicious;
    private double _suspicious;
    private double _clean;
    private double _undetected;
    private double _total;
    private string _maliciousText = "0";
    private string _suspiciousText = "0";
    private string _cleanText = "0";
    private string _undetectedText = "0";
    private string _totalText = "0";
    private string _detectionNames = string.Empty;
    private bool _hasPermalink;
    private Microsoft.UI.Xaml.Visibility _permalinkVisibility = Microsoft.UI.Xaml.Visibility.Collapsed;

    public ThreatIntelLookupViewModel(IThreatIntelLookupService service, ISettingsService settings)
    {
        _service = service;
        _settings = settings;
        _apiKey = settings.Current.VirusTotalApiKey ?? string.Empty;

        LookupHashCommand = new RelayCommand(LookupHashAsync, () => !IsBusy);
        LookupIpCommand = new RelayCommand(LookupIpAsync, () => !IsBusy);
        LookupUrlCommand = new RelayCommand(LookupUrlAsync, () => !IsBusy);
        SaveApiKeyCommand = new RelayCommand(SaveApiKeyAsync, () => !IsBusy);
        ClearCommand = new RelayCommand(ClearAsync, () => !IsBusy);
    }

    public RelayCommand LookupHashCommand { get; }
    public RelayCommand LookupIpCommand { get; }
    public RelayCommand LookupUrlCommand { get; }
    public RelayCommand SaveApiKeyCommand { get; }
    public RelayCommand ClearCommand { get; }

    public ObservableCollection<LookupHistoryRow> History { get; } = new();

    public string Query { get => _query; set => SetProperty(ref _query, value); }
    public string ApiKey { get => _apiKey; set => SetProperty(ref _apiKey, value); }
    public string Status { get => _status; private set => SetProperty(ref _status, value); }
    public string Verdict { get => _verdict; private set => SetProperty(ref _verdict, value); }
    public string VtSummary { get => _vtSummary; private set => SetProperty(ref _vtSummary, value); }
    public string MbSummary { get => _mbSummary; private set => SetProperty(ref _mbSummary, value); }
    public string Permalink { get => _permalink; private set { if (SetProperty(ref _permalink, value)) { HasPermalink = !string.IsNullOrWhiteSpace(value); PermalinkVisibility = HasPermalink ? Microsoft.UI.Xaml.Visibility.Visible : Microsoft.UI.Xaml.Visibility.Collapsed; OnPropertyChanged(nameof(HasPermalink)); OnPropertyChanged(nameof(PermalinkUri)); } } }
    public bool HasPermalink { get => _hasPermalink; private set => SetProperty(ref _hasPermalink, value); }
    public Microsoft.UI.Xaml.Visibility PermalinkVisibility { get => _permalinkVisibility; private set => SetProperty(ref _permalinkVisibility, value); }
    public Uri? PermalinkUri => Uri.TryCreate(Permalink, UriKind.Absolute, out var u) ? u : null;
    public double Malicious { get => _malicious; private set => SetProperty(ref _malicious, value); }
    public double Suspicious { get => _suspicious; private set => SetProperty(ref _suspicious, value); }
    public double Clean { get => _clean; private set => SetProperty(ref _clean, value); }
    public double Undetected { get => _undetected; private set => SetProperty(ref _undetected, value); }
    public double Total { get => _total; private set => SetProperty(ref _total, value); }
    public string MaliciousText { get => _maliciousText; private set => SetProperty(ref _maliciousText, value); }
    public string SuspiciousText { get => _suspiciousText; private set => SetProperty(ref _suspiciousText, value); }
    public string CleanText { get => _cleanText; private set => SetProperty(ref _cleanText, value); }
    public string UndetectedText { get => _undetectedText; private set => SetProperty(ref _undetectedText, value); }
    public string TotalText { get => _totalText; private set => SetProperty(ref _totalText, value); }
    public string DetectionNames { get => _detectionNames; private set => SetProperty(ref _detectionNames, value); }

    public async Task SaveApiKeyAsync()
    {
        IsBusy = true; ClearMessages();
        try
        {
            await _service.SaveVirusTotalApiKeyAsync(ApiKey);
            StatusMessage = string.IsNullOrWhiteSpace(ApiKey) ? "VirusTotal API key cleared." : "VirusTotal API key saved locally.";
            Status = StatusMessage;
        }
        catch (Exception ex) { ErrorMessage = ex.Message; }
        finally { IsBusy = false; RaiseAll(); }
    }

    public async Task LookupHashAsync()
    {
        await RunLookupAsync(() => _service.LookupHashAsync(Query.Trim()));
    }

    public async Task LookupIpAsync()
    {
        await RunLookupAsync(() => _service.LookupIpAsync(Query.Trim()));
    }

    public async Task LookupUrlAsync()
    {
        await RunLookupAsync(() => _service.LookupUrlAsync(Query.Trim()));
    }

    public async Task LookupFileAsync(string filePath)
    {
        await RunLookupAsync(() => _service.LookupFileAsync(filePath));
    }

    private async Task RunLookupAsync(Func<Task<OperationResult<ThreatIntelLookupReport>>> action)
    {
        if (IsBusy) return;
        IsBusy = true; ClearMessages();
        try
        {
            var res = await action();
            if (!res.Success || res.Value is null)
            {
                ErrorMessage = res.Message;
                Status = res.Message;
                return;
            }

            ApplyReport(res.Value);
            StatusMessage = res.Message;
            Status = res.Message;
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            Status = ex.Message;
        }
        finally { IsBusy = false; RaiseAll(); }
    }

    private void ApplyReport(ThreatIntelLookupReport report)
    {
        var vt = report.VirusTotal;
        var mb = report.MalwareBazaar;

        Verdict = vt?.Found == true ? $"{vt.Verdict} ({vt.Malicious}/{vt.TotalEngines} engines)" : (report.ErrorMessage ?? "No result");
        VtSummary = vt?.RawSummary ?? report.ErrorMessage ?? "No VirusTotal result.";
        MbSummary = mb?.RawSummary ?? "MalwareBazaar lookup not run (hash lookups only).";
        Permalink = vt?.Permalink ?? string.Empty;

        Malicious = vt?.Malicious ?? 0;
        Suspicious = vt?.Suspicious ?? 0;
        Clean = vt?.Harmless ?? 0;
        Undetected = vt?.Undetected ?? 0;
        Total = Math.Max(1, vt?.TotalEngines ?? 0);
        MaliciousText = Malicious.ToString("0");
        SuspiciousText = Suspicious.ToString("0");
        CleanText = Clean.ToString("0");
        UndetectedText = Undetected.ToString("0");
        TotalText = Total.ToString("0");
        OnPropertyChanged(nameof(PermalinkUri));
        DetectionNames = vt?.DetectionNames is { Count: > 0 } names ? string.Join(", ", names) : (vt?.ThreatLabel ?? "—");

        History.Insert(0, new LookupHistoryRow
        {
            Time = report.LookedUpAt.ToLocalTime().ToString("HH:mm:ss"),
            Query = report.Query,
            Verdict = Verdict,
            Summary = vt?.RawSummary ?? mb?.RawSummary ?? report.ErrorMessage ?? ""
        });
        while (History.Count > 50) History.RemoveAt(History.Count - 1);
    }

    public Task ClearAsync()
    {
        Query = string.Empty;
        Verdict = "No lookup yet.";
        VtSummary = string.Empty;
        MbSummary = string.Empty;
        Permalink = string.Empty;
        Malicious = Suspicious = Clean = Undetected = 0;
        Total = 1;
        MaliciousText = SuspiciousText = CleanText = UndetectedText = TotalText = "0";
        OnPropertyChanged(nameof(PermalinkUri));
        DetectionNames = string.Empty;
        Status = "Cleared.";
        ClearMessages();
        return Task.CompletedTask;
    }

    private void RaiseAll()
    {
        LookupHashCommand.RaiseCanExecuteChanged();
        LookupIpCommand.RaiseCanExecuteChanged();
        LookupUrlCommand.RaiseCanExecuteChanged();
        SaveApiKeyCommand.RaiseCanExecuteChanged();
        ClearCommand.RaiseCanExecuteChanged();
    }

    public sealed class LookupHistoryRow
    {
        public string Time { get; init; } = string.Empty;
        public string Query { get; init; } = string.Empty;
        public string Verdict { get; init; } = string.Empty;
        public string Summary { get; init; } = string.Empty;
    }
}
