using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class AdvancedDefensePage : Page
{
    public AdvancedDefenseViewModel ViewModel { get; }

    public AdvancedDefensePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<AdvancedDefenseViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private async void BrowseForensicsFile_Click(object sender, RoutedEventArgs e)
    {
        if (App.MainWindow is null)
            return;

        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
        InitializeWithWindow.Initialize(picker, hwnd);

        var file = await picker.PickSingleFileAsync();
        if (file is not null)
        {
            ViewModel.ForensicsFilePath = file.Path;
            await ViewModel.AnalyzeForensicsAsync();
        }
    }

    private async void RestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string id)
            await ViewModel.RestoreQuarantineEntryAsync(id);
    }

    private async void DeleteQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string id)
            await ViewModel.DeleteQuarantineEntryAsync(id);
    }


    /// <summary>Advanced defense engine: guard/quarantine/canary analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var guard = ViewModel.GuardEvents.ToList();
            var quarantine = ViewModel.QuarantineEntries.ToList();
            var canaries = ViewModel.Canaries.ToList();
            int compromised = canaries.Count(c => !c.IsIntact);
            int detected = guard.Count(g => g.ThreatDetected);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Advanced Defense — Live Engine",
                Subtitle = "Real-time guard, quarantine, canary and USB-scan analytics computed from the real defense events.",
                BadgeText = guard.Count > 0 ? $"Guard events {guard.Count}" : "No guard events",
                Pills = new[]
                {
                    new EnginePill { Label = "Guard Events", Count = guard.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Detections", Count = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Quarantine", Count = quarantine.Count.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Canary Alerts", Count = ViewModel.CanaryAlerts.Count.ToString(), AccentKey = "MajorBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "GUARD EVENTS", Value = guard.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "THREATS DETECTED", Value = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "QUARANTINED", Value = quarantine.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "CANARIES", Value = $"{canaries.Count - compromised}/{canaries.Count} intact", AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "CLIPBOARD ALERTS", Value = ViewModel.ClipboardAlerts.Count.ToString(), AccentKey = "MajorBrush" },
                    new EngineKpi { Label = "USB SCANS", Value = ViewModel.UsbScanEvents.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Feed = guard.OrderByDescending(g => g.Timestamp).Take(6).Select(g => new EngineFeedItem
                {
                    Title = System.IO.Path.GetFileName(g.FilePath),
                    Subtitle = string.IsNullOrEmpty(g.Note) ? g.MatchedRulesSummary : g.Note,
                    Badge = g.ThreatDetected ? "Threat" : g.AutoQuarantined ? "Quarantined" : "Observed",
                    BadgeKind = g.ThreatDetected ? "critical" : g.AutoQuarantined ? "high" : "info",
                    TimeText = g.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE72E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "File", "Detected", "Auto-Quarantined", "Rules", "Time (UTC)" },
                    Rows = guard.OrderByDescending(g => g.Timestamp).Take(12).Select(g => new EngineTableRow
                    {
                        Cells = new[] { System.IO.Path.GetFileName(g.FilePath), g.ThreatDetected ? "Yes" : "No", g.AutoQuarantined ? "Yes" : "No", g.MatchedRulesSummary, g.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm") },
                        CellKinds = new string?[] { null, g.ThreatDetected ? "critical" : "ok", g.AutoQuarantined ? "high" : null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — the real-time guard records events as files change.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Real-Time Guard", Category = "Monitor", Status = guard.Count > 0 ? $"{guard.Count} event(s)" : "Watching", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Quarantine", Category = "Response", Status = $"{quarantine.Count} item(s)", StatusKind = quarantine.Count > 0 ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Canary Files", Category = "Tripwire", Status = compromised > 0 ? $"{compromised} compromised" : $"{canaries.Count} intact", StatusKind = compromised > 0 ? "warn" : canaries.Count > 0 ? "ok" : "off", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "USB Auto-Scan", Category = "Media", Status = $"{ViewModel.UsbScanEvents.Count} scan(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Clipboard Guard", Category = "Anti-Hijack", Status = $"{ViewModel.ClipboardAlerts.Count} alert(s)", StatusKind = ViewModel.ClipboardAlerts.Count > 0 ? "warn" : "ok", AccentKey = "MajorBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] AdvancedDefense refresh failed: " + ex.Message); }
    }
}
