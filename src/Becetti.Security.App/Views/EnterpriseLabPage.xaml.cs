using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class EnterpriseLabPage : Page
{
    public EnterpriseLabViewModel ViewModel { get; }

    public EnterpriseLabPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<EnterpriseLabViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private async void BrowseSandbox_Click(object sender, RoutedEventArgs e)
    {
        // Let user pick either a file or a folder via a file picker first; fallback to folder picker.
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.Downloads
        };
        picker.FileTypeFilter.Add("*");
        InitializePicker(picker);
        var file = await picker.PickSingleFileAsync();
        if (file is not null)
        {
            ViewModel.SandboxPath = file.Path;
            return;
        }
    }

    private async void CheckSandbox_Click(object sender, RoutedEventArgs e) => await ViewModel.CheckSandboxAsync();
    private async void LaunchSandbox_Click(object sender, RoutedEventArgs e) => await ViewModel.LaunchSandboxAsync();

    private async void BrowseAmsi_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary
        };
        picker.FileTypeFilter.Add(".ps1");
        picker.FileTypeFilter.Add(".vbs");
        picker.FileTypeFilter.Add(".js");
        picker.FileTypeFilter.Add(".bat");
        picker.FileTypeFilter.Add(".cmd");
        picker.FileTypeFilter.Add(".txt");
        picker.FileTypeFilter.Add("*");
        InitializePicker(picker);
        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            ViewModel.AmsiPath = file.Path;
    }

    private async void ScanAmsiFile_Click(object sender, RoutedEventArgs e) => await ViewModel.ScanAmsiFileAsync();
    private async void ScanAmsiText_Click(object sender, RoutedEventArgs e) => await ViewModel.ScanAmsiTextAsync();
    private async void ScanMemory_Click(object sender, RoutedEventArgs e) => await ViewModel.ScanMemoryAsync();
    private async void SyslogTest_Click(object sender, RoutedEventArgs e) => await ViewModel.SendSyslogTestAsync();
    private async void SyslogExport_Click(object sender, RoutedEventArgs e) => await ViewModel.ExportSyslogAsync();
    private async void StartWatch_Click(object sender, RoutedEventArgs e) => await ViewModel.StartWatchAsync();
    private async void StopWatch_Click(object sender, RoutedEventArgs e) => await ViewModel.StopWatchAsync();
    private async void RefreshWatch_Click(object sender, RoutedEventArgs e) => await ViewModel.RefreshWatchAsync();

    private static void InitializePicker(object picker)
    {
        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));
    }


    /// <summary>Enterprise lab engine: watch-alert analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var alerts = ViewModel.WatchAlerts.ToList();
            int crit = alerts.Count(a => string.Equals(a.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = alerts.Count(a => string.Equals(a.Severity, "High", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Enterprise Lab — Live Engine",
                Subtitle = "Process-watch and memory analytics computed from the real lab telemetry only.",
                BadgeText = alerts.Count > 0 ? $"Alerts {alerts.Count}" : "No watch alerts",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Memory Findings", Count = ViewModel.MemoryFindings.Count.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "WATCH ALERTS", Value = alerts.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "MEMORY FINDINGS", Value = ViewModel.MemoryFindings.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "CRITICAL", Value = crit.ToString(), AccentKey = "CriticalBrush" },
                },
                Feed = alerts.OrderByDescending(a => a.DetectedAt).Take(8).Select(a => new EngineFeedItem
                {
                    Title = a.ProcessName,
                    Subtitle = string.IsNullOrEmpty(a.Technique) ? (a.ParentName ?? "—") : a.Technique,
                    Badge = a.Severity,
                    BadgeKind = a.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE730",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Process", "Parent", "Severity", "Technique" },
                    Rows = alerts.OrderByDescending(a => a.DetectedAt).Take(12).Select(a => new EngineTableRow
                    {
                        Cells = new[] { a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm"), a.ProcessName, a.ParentName ?? "—", a.Severity, string.IsNullOrEmpty(a.Technique) ? "—" : a.Technique },
                        CellKinds = new string?[] { null, null, null, a.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null },
                    }).ToList(),
                    EmptyText = "No Data — the lab watch records alerts as real process behavior is observed.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] EnterpriseLab refresh failed: " + ex.Message); }
    }
}
