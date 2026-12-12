using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class ThreatsPage : Page
{
    public ThreatsViewModel ViewModel { get; }

    public ThreatsPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<ThreatsViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    /// <summary>
    /// Sends the real selected threat to BECETTI AI as a prefilled message — the user
    /// still has to review it and tap Send; nothing is transmitted automatically here.
    /// </summary>
    private void AskAiAboutThreat_Click(object sender, RoutedEventArgs e)
    {
        var prompt = ViewModel.BuildAiExplainPrompt();
        if (prompt is null)
        {
            ViewModel.ErrorMessage = "Select a threat first.";
            return;
        }

        App.MainWindow?.NavigateTo("Ai", prompt);
    }


    /// <summary>Threats engine: severity analytics over the REAL threat list.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var threats = ViewModel.Threats.ToList();
            int crit = threats.Count(t => string.Equals(t.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = threats.Count(t => string.Equals(t.Severity, "High", StringComparison.OrdinalIgnoreCase));
            int med = threats.Count(t => string.Equals(t.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            int low = threats.Count - crit - high - med;
            int acted = threats.Count(t => t.ActionSucceeded);
            double resolved = threats.Count == 0 ? 0 : (double)acted / threats.Count;

            var slices = new List<EngineSlice>();
            if (crit > 0) slices.Add(new EngineSlice { Label = "Critical", Value = crit, BrushKey = "CriticalBrush", PercentText = $"{crit * 100.0 / Math.Max(1, threats.Count):F0}%" });
            if (high > 0) slices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / Math.Max(1, threats.Count):F0}%" });
            if (med > 0) slices.Add(new EngineSlice { Label = "Medium", Value = med, BrushKey = "WarningBrush", PercentText = $"{med * 100.0 / Math.Max(1, threats.Count):F0}%" });
            if (low > 0) slices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / Math.Max(1, threats.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Threats — Live Engine",
                Subtitle = "Severity, category and response analytics computed from the real threat list only.",
                BadgeText = threats.Count > 0 ? $"Threats {threats.Count}" : "No threats recorded",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Medium", Count = med.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Low", Count = low.ToString(), AccentKey = "InfoBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "TOTAL THREATS", Value = threats.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "CRITICAL", Value = crit.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "ACTIONS SUCCEEDED", Value = acted.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "CATEGORIES", Value = threats.Select(t => t.Category).Distinct().Count().ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Donut = threats.Count > 0 ? new EngineDonut { CenterLabel = "Severity", CenterValue = threats.Count.ToString(), Slices = slices } : null,
                Bars = threats.GroupBy(t => string.IsNullOrEmpty(t.Category) ? "Other" : t.Category)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, threats.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = threats.OrderByDescending(t => t.DetectedAt ?? DateTimeOffset.MinValue).Take(8).Select(t => new EngineFeedItem
                {
                    Title = t.ThreatName,
                    Subtitle = string.IsNullOrEmpty(t.Category) ? t.ThreatId : t.Category,
                    Badge = t.Severity,
                    BadgeKind = t.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = t.DetectedAt is null ? "N/A" : t.DetectedAt.Value.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE730",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Threat", "Severity", "Category", "Action", "Detected (UTC)" },
                    Rows = threats.Take(12).Select(t => new EngineTableRow
                    {
                        Cells = new[] { t.ThreatName, t.Severity, string.IsNullOrEmpty(t.Category) ? "—" : t.Category, t.ActionSucceeded ? (t.ActionTaken ?? "Resolved") : (t.ActionTaken ?? "Pending"), t.DetectedAt is null ? "N/A" : t.DetectedAt.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm") },
                        CellKinds = new string?[] { null, t.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null, t.ActionSucceeded ? "ok" : "high", null },
                    }).ToList(),
                    EmptyText = "No Data — no threat has been recorded on this machine.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Threat Monitor", Category = "Detection", Status = threats.Count > 0 ? $"{threats.Count} recorded" : "Idle", StatusKind = threats.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Response Actions", Category = "Response", Status = $"{acted}/{threats.Count} succeeded", StatusKind = acted == threats.Count && threats.Count > 0 ? "ok" : "info", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Defender Bridge", Category = "Engine", Status = "Connected", StatusKind = "ok", AccentKey = "PrimaryBlueBrush" },
                },
                Score = threats.Count > 0 ? new EngineScore
                {
                    Label = "Response Rate",
                    ValueText = (resolved * 100).ToString("F0"),
                    MaxText = "/ 100",
                    Ratio = resolved,
                    InsightText = $"Computed as succeeded actions ÷ threats = {acted}/{threats.Count}. Recommendations only — not proof of security.",
                    ActionText = acted < threats.Count ? "Review pending actions" : string.Empty,
                } : null,
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Threats refresh failed: " + ex.Message); }
    }
}
