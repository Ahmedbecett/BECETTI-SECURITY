using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using Windows.System;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class ThreatIntelligencePage : Page
{
    public ThreatIntelligenceViewModel ViewModel { get; }

    public ThreatIntelligencePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<ThreatIntelligenceViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
    }

    private async void BrowseButton_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker
        {
            ViewMode = PickerViewMode.List,
            SuggestedStartLocation = PickerLocationId.Desktop
        };
        picker.FileTypeFilter.Add("*");

        if (App.MainWindow is not null)
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            ViewModel.SelectedFilePath = file.Path;
    }

    private async void OpenPermalinkButton_Click(object sender, RoutedEventArgs e)
    {
        var permalink = ViewModel.CurrentReport?.Permalink;
        if (string.IsNullOrWhiteSpace(permalink) || !Uri.TryCreate(permalink, UriKind.Absolute, out var uri))
            return;

        await Launcher.LaunchUriAsync(uri);
    }


    /// <summary>Threat intel engine: scan/verdict analytics over the REAL scan records.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var scans = ViewModel.History.ToList();
            var engines = ViewModel.FlaggedEngines.ToList();
            int flagged = engines.Count(e => !string.IsNullOrEmpty(e.Result) && !e.Result.Contains("clean", StringComparison.OrdinalIgnoreCase) && !e.Result.Contains("undetected", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Threat Intelligence — Live Engine",
                Subtitle = "Scan history, engine verdicts and link extraction computed from the real threat-intel service records.",
                BadgeText = scans.Count > 0 ? $"Scans {scans.Count}" : "No scans yet",
                Pills = new[]
                {
                    new EnginePill { Label = "Scans", Count = scans.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Engine Verdicts", Count = engines.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Flagged", Count = flagged.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Extracted Links", Count = ViewModel.ExtractedLinks.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "SCANS", Value = scans.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ENGINE VERDICTS", Value = engines.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "FLAGGED RESULTS", Value = flagged.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "EXTRACTED LINKS", Value = ViewModel.ExtractedLinks.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Bars = engines.GroupBy(e => string.IsNullOrEmpty(e.Category) ? (e.Result ?? "Unknown") : e.Category)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, engines.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = scans.OrderByDescending(s => s.Timestamp).Take(8).Select(s => new EngineFeedItem
                {
                    Title = s.TargetDisplay,
                    Subtitle = "Detection " + (s.DetectionRatio ?? "N/A"),
                    Badge = s.DetectionRatio ?? "N/A",
                    BadgeKind = "info",
                    TimeText = s.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE721",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Target", "SHA-256", "Detection" },
                    Rows = scans.OrderByDescending(s => s.Timestamp).Take(12).Select(s => new EngineTableRow
                    {
                        Cells = new[] { s.Timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), s.TargetDisplay, string.IsNullOrEmpty(s.Sha256) ? "—" : s.Sha256[..Math.Min(16, s.Sha256.Length)] + "…", s.DetectionRatio ?? "N/A" },
                        CellKinds = new string?[] { null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — scans appear here after the first real threat-intel query.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "File/URL Scan", Category = "Analysis", Status = scans.Count > 0 ? $"{scans.Count} scan(s)" : "Ready", StatusKind = "ok", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Engine Verdicts", Category = "Multi-engine", Status = $"{engines.Count} verdict(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Link Extraction", Category = "Forensics", Status = $"{ViewModel.ExtractedLinks.Count} link(s)", StatusKind = "info", AccentKey = "InfoBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] ThreatIntel refresh failed: " + ex.Message); }
    }
}
