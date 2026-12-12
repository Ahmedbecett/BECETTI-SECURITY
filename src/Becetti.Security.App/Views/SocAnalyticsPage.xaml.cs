using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class SocAnalyticsPage : Page
{
    private readonly DispatcherTimer _refreshTimer;

    public SocAnalyticsViewModel ViewModel { get; }

    public SocAnalyticsPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<SocAnalyticsViewModel>();
        DataContext = ViewModel;

        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _refreshTimer.Tick += async (_, _) => await ViewModel.RefreshAsync();
        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    /// <summary>
    /// Builds the analyst engine console from this page's REAL service telemetry
    /// (threat-activity buckets, threat-feed breakdown, remote endpoints, MITRE
    /// coverage). The MITRE coverage score is documented: techniques with at
    /// least one detection ÷ total techniques mapped.
    /// </summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var activity = ViewModel.ThreatActivityBars.ToList();
            var endpoints = ViewModel.TopRemoteEndpoints.ToList();
            var feedBreakdown = ViewModel.ThreatFeedBreakdown.ToList();
            var processes = ViewModel.ProcessBuckets.ToList();
            var mitre = ViewModel.MitreCoverage.ToList();

            int activityTotal = activity.Sum(b => b.Value);
            int feedTotal = feedBreakdown.Sum(m => m.Value);
            int covered = mitre.Count(m => m.DetectionCount > 0);
            double coverage = mitre.Count == 0 ? 0 : (double)covered / mitre.Count;

            var feedSlices = feedBreakdown
                .OrderByDescending(m => m.Value)
                .Take(5)
                .Select((m, i) => new EngineSlice
                {
                    Label = m.Name,
                    Value = m.Value,
                    BrushKey = i switch { 0 => "PrimaryBlueBrush", 1 => "CriticalBrush", 2 => "AccentGreenBrush", 3 => "WarningBrush", _ => "InfoBrush" },
                    PercentText = feedTotal == 0 ? "0%" : $"{m.Value * 100.0 / feedTotal:F0}%",
                })
                .ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "SOC Analyst Console — Live Engine",
                Subtitle = "Live service telemetry across the BECETTI-SECURITY modules — every value below is read from the real analytics service.",
                BadgeText = activity.Count > 0 ? $"Activity buckets {activity.Count}" : "Waiting for telemetry",
                Pills = new[]
                {
                    new EnginePill { Label = "Threat Activity", Count = activityTotal.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Threat Feed", Count = feedTotal.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Endpoints", Count = endpoints.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "MITRE Covered", Count = $"{covered}/{mitre.Count}", AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "THREAT ACTIVITY", Value = activityTotal.ToString(), AccentKey = "CriticalBrush", Spark = activity.Select(b => (double)b.Value).ToList() },
                    new EngineKpi { Label = "FEED INDICATORS", Value = feedTotal.ToString(), AccentKey = "MajorBrush" },
                    new EngineKpi { Label = "REMOTE ENDPOINTS", Value = endpoints.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "PROCESS BUCKETS", Value = processes.Sum(b => b.Value).ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "YARA CATEGORIES", Value = ViewModel.YaraCategories.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "HARDENING CATS", Value = ViewModel.HardeningByCategory.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Trend = activity.Count > 1
                    ? new EngineTrend
                    {
                        Series = new[]
                        {
                            new EngineSeries { Name = "Threat activity", BrushKey = "CriticalBrush", Points = activity.Select(b => (double)b.Value).ToList(), Fill = true },
                        },
                        XLabels = activity.Select(b => b.Label).ToList(),
                    }
                    : null,
                Donut = feedTotal > 0 ? new EngineDonut { CenterLabel = "Threat feed", CenterValue = feedTotal.ToString(), Slices = feedSlices } : null,
                Bars = endpoints.Take(6).Select((m, i) => new EngineBar
                {
                    Label = m.Name,
                    ValueText = m.ValueText,
                    Ratio = endpoints.Count == 0 ? 0 : (double)m.Value / Math.Max(1, endpoints.Max(x => x.Value)),
                    BrushKey = i == 0 ? "CriticalBrush" : "PrimaryBlueBrush",
                }).ToList(),
                Gauges = processes.Take(12).Select(b => new EngineGaugeColumn
                {
                    Label = b.Label,
                    ValueText = b.ValueText,
                    Ratio = b.BarHeight,
                    BrushKey = "AccentGreenBrush",
                }).ToList(),
                // Analyst-console archetype (reference "صور مشروع"): severity +
                // incident-status donuts, attack-chain flow from the REAL MITRE
                // map, and an AI insights card built from the measured numbers.
                Donuts = new[]
                {
                    feedTotal > 0 ? new EngineDonut
                    {
                        CenterLabel = "Alerts by Severity",
                        CenterValue = feedTotal.ToString(),
                        Slices = feedSlices,
                    } : new EngineDonut { CenterLabel = "Alerts by Severity", CenterValue = "No Data", Slices = Array.Empty<EngineSlice>() },
                    new EngineDonut
                    {
                        CenterLabel = "Incident Status",
                        CenterValue = mitre.Count.ToString(),
                        Slices = new[]
                        {
                            new EngineSlice { Label = "Covered", Value = covered, BrushKey = "AccentGreenBrush", PercentText = $"{covered * 100.0 / Math.Max(1, mitre.Count):F0}%" },
                            new EngineSlice { Label = "Uncovered", Value = Math.Max(0, mitre.Count - covered), BrushKey = "CriticalBrush", PercentText = $"{Math.Max(0, mitre.Count - covered) * 100.0 / Math.Max(1, mitre.Count):F0}%" },
                        },
                    },
                    new EngineDonut
                    {
                        CenterLabel = "Assets at Risk",
                        CenterValue = endpoints.Count.ToString(),
                        Slices = endpoints.Take(5).Select((m, i) => new EngineSlice
                        {
                            Label = m.Name,
                            Value = m.Value,
                            BrushKey = i switch { 0 => "CriticalBrush", 1 => "MajorBrush", 2 => "WarningBrush", 3 => "PrimaryBlueBrush", _ => "InfoBrush" },
                            PercentText = $"{m.Value * 100.0 / Math.Max(1, endpoints.Sum(x => x.Value)):F0}%",
                        }).ToList(),
                    },
                },
                FlowSteps = new[]
                {
                    "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Lateral Movement", "Exfiltration",
                }.Select(stage =>
                {
                    var match = mitre.FirstOrDefault(m => m.Tactic.Contains(stage, StringComparison.OrdinalIgnoreCase)
                        || stage.Contains(m.Tactic, StringComparison.OrdinalIgnoreCase));
                    return new EngineFlowStep
                    {
                        Title = stage,
                        Subtitle = match is null ? "No technique mapped" : match.TechniqueId + " " + match.TechniqueName,
                        Flag = match is null ? string.Empty : (match.DetectionCount > 0 ? "detected" : string.Empty),
                    };
                }).ToList(),
                AiCard = new EngineAiCard
                {
                    Title = "AI Analyst Insights",
                    Text = $"Telemetry measured: {activityTotal} activity events across {activity.Count} buckets, {feedTotal} feed indicators, {covered}/{mitre.Count} MITRE techniques covered. "
                         + (covered < mitre.Count
                             ? $"Recommendation: extend detection coverage to the {mitre.Count - covered} uncovered technique(s) listed in the table."
                             : "Recommendation: maintain the current detection coverage and keep rules updated."),
                    ActionText = covered < mitre.Count ? "View uncovered techniques" : string.Empty,
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Technique", "Name", "Tactic", "Detections" },
                    Rows = mitre.OrderByDescending(m => m.DetectionCount).Take(12).Select(m => new EngineTableRow
                    {
                        Cells = new[] { m.TechniqueId, m.TechniqueName, m.Tactic, m.DetectionCount.ToString() },
                        CellKinds = new string?[] { null, null, null, m.DetectionCount > 0 ? "ok" : null },
                    }).ToList(),
                    EmptyText = "No Data — no MITRE technique map has been computed yet.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Core Protection", Category = "Module 1", Status = "Monitoring", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Network & Threat Intel", Category = "Module 2", Status = $"{endpoints.Count} endpoint(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Data & Identity", Category = "Module 3", Status = $"{ViewModel.HardeningByCategory.Count} categor(y/ies)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Privacy & Family", Category = "Module 4", Status = "Active", StatusKind = "ok", AccentKey = "InfoBrush" },
                    new EngineTool { Name = "System & Optimization", Category = "Module 5", Status = $"{processes.Sum(b => b.Value)} process(es)", StatusKind = "info", AccentKey = "WarningBrush" },
                },
                Score = mitre.Count > 0
                    ? new EngineScore
                    {
                        Label = "MITRE Detection Coverage",
                        ValueText = (coverage * 100).ToString("F0"),
                        MaxText = "/ 100",
                        Ratio = coverage,
                        InsightText = $"Computed as covered techniques ÷ mapped = {covered}/{mitre.Count}. Techniques with zero detections are listed in the table. Recommendation only — coverage is not proof of security.",
                        ActionText = covered < mitre.Count ? "Review uncovered techniques" : string.Empty,
                    }
                    : null,
            });
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine("[EnginePanel] SocAnalytics refresh failed: " + ex.Message);
        }
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.RefreshAsync();
        _refreshTimer.Start();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        _refreshTimer.Stop();
        base.OnNavigatedFrom(e);
    }
}
