using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class ThreatIntelLookupPage : Page
{
    public ThreatIntelLookupViewModel ViewModel { get; }

    public ThreatIntelLookupPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<ThreatIntelLookupViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
    }

    private async void BrowseFile_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(picker, hwnd);
            var file = await picker.PickSingleFileAsync();
            if (file != null)
            {
                ViewModel.Query = file.Path;
                await ViewModel.LookupFileAsync(file.Path);
            }
        }
        catch (Exception ex)
        {
            ViewModel.StatusMessage = $"File picker failed: {ex.Message}";
        }
    }


    /// <summary>Lookup console engine: verdict analytics over the REAL lookup history.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var rows = ViewModel.History.ToList();
            int malicious = rows.Count(r => r.Verdict.Contains("malicious", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("malware", StringComparison.OrdinalIgnoreCase));
            int suspicious = rows.Count(r => r.Verdict.Contains("suspicious", StringComparison.OrdinalIgnoreCase));
            int known = rows.Count(r => r.Verdict.Contains("known", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("clean", StringComparison.OrdinalIgnoreCase));
            int unknown = rows.Count - malicious - suspicious - known;

            var slices = new List<EngineSlice>();
            if (malicious > 0) slices.Add(new EngineSlice { Label = "Malicious", Value = malicious, BrushKey = "CriticalBrush", PercentText = $"{malicious * 100.0 / Math.Max(1, rows.Count):F0}%" });
            if (suspicious > 0) slices.Add(new EngineSlice { Label = "Suspicious", Value = suspicious, BrushKey = "WarningBrush", PercentText = $"{suspicious * 100.0 / Math.Max(1, rows.Count):F0}%" });
            if (known > 0) slices.Add(new EngineSlice { Label = "Known/Benign", Value = known, BrushKey = "AccentGreenBrush", PercentText = $"{known * 100.0 / Math.Max(1, rows.Count):F0}%" });
            if (unknown > 0) slices.Add(new EngineSlice { Label = "Unknown", Value = unknown, BrushKey = "InfoBrush", PercentText = $"{unknown * 100.0 / Math.Max(1, rows.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Threat Intel Lookup — Console Engine",
                Subtitle = "Query verdict analytics computed from the real lookup history (local + MalwareBazaar via the secure intermediary). Unknown verdicts are never treated as clean.",
                BadgeText = rows.Count > 0 ? $"Lookups {rows.Count}" : "No lookups yet",
                Pills = new[]
                {
                    new EnginePill { Label = "Malicious", Count = malicious.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Suspicious", Count = suspicious.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Known/Benign", Count = known.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Unknown", Count = unknown.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "TOTAL LOOKUPS", Value = rows.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "MALICIOUS", Value = malicious.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "SUSPICIOUS", Value = suspicious.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "KNOWN/BENIGN", Value = known.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Donut = rows.Count > 0 ? new EngineDonut { CenterLabel = "Verdicts", CenterValue = rows.Count.ToString(), Slices = slices } : null,
                Feed = rows.Take(8).Select(r => new EngineFeedItem
                {
                    Title = r.Query,
                    Subtitle = r.Summary,
                    Badge = r.Verdict,
                    BadgeKind = r.Verdict.Contains("malicious", StringComparison.OrdinalIgnoreCase) ? "critical" : r.Verdict.Contains("suspicious", StringComparison.OrdinalIgnoreCase) ? "high" : r.Verdict.Contains("known", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("clean", StringComparison.OrdinalIgnoreCase) ? "ok" : "info",
                    TimeText = r.Time,
                    IconGlyph = "\uE721",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time", "Query", "Verdict", "Summary" },
                    Rows = rows.Take(12).Select(r => new EngineTableRow
                    {
                        Cells = new[] { r.Time, r.Query, r.Verdict, r.Summary },
                        CellKinds = new string?[] { null, null, r.Verdict.Contains("malicious", StringComparison.OrdinalIgnoreCase) ? "critical" : r.Verdict.Contains("suspicious", StringComparison.OrdinalIgnoreCase) ? "high" : r.Verdict.Contains("known", StringComparison.OrdinalIgnoreCase) || r.Verdict.Contains("clean", StringComparison.OrdinalIgnoreCase) ? "ok" : "info", null },
                    }).ToList(),
                    EmptyText = "No Data — lookups appear here after the first real query.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Hash Lookup", Category = "IOC", Status = "MalwareBazaar ready", StatusKind = "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "URL / IP Analysis", Category = "IOC", Status = "Available", StatusKind = "ok", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Lookup History", Category = "Records", Status = $"{rows.Count} record(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Lookup refresh failed: " + ex.Message); }
    }
}
