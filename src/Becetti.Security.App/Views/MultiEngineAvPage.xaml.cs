using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class MultiEngineAvPage : Page
{
    public MultiEngineAvViewModel ViewModel { get; }

    public MultiEngineAvPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<MultiEngineAvViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        try
        {
            if (ViewModel.Engines.Count == 0)
                await ViewModel.RefreshEnginesAsync();
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    private async void OnPickFileClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            if (App.MainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

            var file = await picker.PickSingleFileAsync();
            if (file is not null)
                ViewModel.TargetPath = file.Path;
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    private async void OnPickFolderClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FolderPicker();
            picker.FileTypeFilter.Add("*");
            if (App.MainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

            var folder = await picker.PickSingleFolderAsync();
            if (folder is not null)
                ViewModel.TargetPath = folder.Path;
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }


    /// <summary>Multi-engine AV console: engine inventory + verdict analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var engines = ViewModel.Engines.ToList();
            var verdicts = ViewModel.ScanVerdicts.ToList();
            int installed = engines.Count(e => e.IsInstalled);
            int detected = verdicts.Count(v => v.ThreatDetected);

            var slices = new List<EngineSlice>
            {
                new EngineSlice { Label = "Installed", Value = installed, BrushKey = "AccentGreenBrush", PercentText = $"{installed * 100.0 / Math.Max(1, engines.Count):F0}%" },
                new EngineSlice { Label = "Not installed", Value = engines.Count - installed, BrushKey = "TextMutedBrush", PercentText = $"{(engines.Count - installed) * 100.0 / Math.Max(1, engines.Count):F0}%" },
            };

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Multi-Engine AV — Live Console",
                Subtitle = "Engine inventory and scan verdicts computed from the real multi-engine service state.",
                BadgeText = engines.Count > 0 ? $"Engines {installed}/{engines.Count} installed" : "No engines registered",
                Pills = new[]
                {
                    new EnginePill { Label = "Installed", Count = installed.ToString(), Selected = true, AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Verdicts", Count = verdicts.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Detections", Count = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "CAPA Caps", Count = ViewModel.CapaCapabilities.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ENGINES INSTALLED", Value = $"{installed}/{engines.Count}", AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "SCAN VERDICTS", Value = verdicts.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "DETECTIONS", Value = detected.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "CAPA CAPABILITIES", Value = ViewModel.CapaCapabilities.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Donut = engines.Count > 0 ? new EngineDonut { CenterLabel = "Engine inventory", CenterValue = $"{installed}/{engines.Count}", Slices = slices } : null,
                Feed = verdicts.Where(v => v.ThreatDetected).Take(8).Select(v => new EngineFeedItem
                {
                    Title = v.EngineName,
                    Subtitle = string.IsNullOrEmpty(v.DetectionSummary) ? v.Verdict : v.DetectionSummary!,
                    Badge = "Detected",
                    BadgeKind = "critical",
                    TimeText = string.Empty,
                    IconGlyph = "\uE73E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Engine", "Version", "Vendor / License", "Signature Update", "Installed" },
                    Rows = engines.Take(12).Select(e => new EngineTableRow
                    {
                        Cells = new[] { e.Name, string.IsNullOrEmpty(e.Version) ? "N/A" : e.Version, e.VendorAndLicense, e.SupportsSignatureUpdate ? "Supported" : "—", e.IsInstalled ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, null, e.SupportsSignatureUpdate ? "ok" : null, e.IsInstalled ? "ok" : "high" },
                    }).ToList(),
                    EmptyText = "No Data — the multi-engine registry is empty.",
                },
                Tools = engines.Take(8).Select(e => new EngineTool
                {
                    Name = e.Name,
                    Category = string.IsNullOrEmpty(e.VendorAndLicense) ? "Engine" : e.VendorAndLicense,
                    Status = e.IsInstalled ? (string.IsNullOrEmpty(e.Version) ? "Installed" : "v" + e.Version) : "Not installed",
                    StatusKind = e.IsInstalled ? "ok" : "off",
                    AccentKey = e.IsInstalled ? "AccentGreenBrush" : "TextMutedBrush",
                }).ToList(),
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] MultiEngine refresh failed: " + ex.Message); }
    }
}
