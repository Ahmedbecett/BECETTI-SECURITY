using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class IncidentCorrelationPage : Page
{
    public IncidentCorrelationViewModel ViewModel { get; }

    public IncidentCorrelationPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<IncidentCorrelationViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.RefreshAsync();
    }


    /// <summary>Incident engine: attack-story analytics over the REAL correlation output.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var stories = ViewModel.Stories.ToList();
            int crit = stories.Count(s => string.Equals(s.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = stories.Count(s => string.Equals(s.Severity, "High", StringComparison.OrdinalIgnoreCase));
            int med = stories.Count(s => string.Equals(s.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            int low = stories.Count - crit - high - med;
            double avgScore = stories.Count == 0 ? 0 : stories.Average(s => s.Score);

            var slices = new List<EngineSlice>();
            if (crit > 0) slices.Add(new EngineSlice { Label = "Critical", Value = crit, BrushKey = "CriticalBrush", PercentText = $"{crit * 100.0 / Math.Max(1, stories.Count):F0}%" });
            if (high > 0) slices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / Math.Max(1, stories.Count):F0}%" });
            if (med > 0) slices.Add(new EngineSlice { Label = "Medium", Value = med, BrushKey = "WarningBrush", PercentText = $"{med * 100.0 / Math.Max(1, stories.Count):F0}%" });
            if (low > 0) slices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / Math.Max(1, stories.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Incident Correlation — Live Engine",
                Subtitle = "Attack-story severity, evidence and containment analytics computed from the real correlation output.",
                BadgeText = stories.Count > 0 ? $"Stories {stories.Count}" : "No correlated stories",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Medium", Count = med.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Evidence", Count = ViewModel.Evidence.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ATTACK STORIES", Value = stories.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "EVIDENCE ITEMS", Value = ViewModel.Evidence.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CONTAINMENTS", Value = ViewModel.ContainmentResults.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "AVG SCORE", Value = stories.Count == 0 ? "N/A" : avgScore.ToString("F0"), AccentKey = "WarningBrush" },
                },
                Donut = stories.Count > 0 ? new EngineDonut { CenterLabel = "Story severity", CenterValue = stories.Count.ToString(), Slices = slices } : null,
                Feed = stories.OrderByDescending(s => s.StartedAt).Take(8).Select(s => new EngineFeedItem
                {
                    Title = s.Title,
                    Subtitle = string.IsNullOrEmpty(s.Summary) ? s.Id : (s.Summary.Length > 70 ? s.Summary[..70] + "…" : s.Summary),
                    Badge = s.Severity,
                    BadgeKind = s.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = s.StartedAt.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE9D9",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Story", "Severity", "Score", "Started (UTC)", "Ended (UTC)" },
                    Rows = stories.Take(12).Select(s => new EngineTableRow
                    {
                        Cells = new[] { s.Title, s.Severity, string.IsNullOrEmpty(s.ScoreText) ? s.Score.ToString() : s.ScoreText, s.StartedAt.ToUniversalTime().ToString("MM-dd HH:mm"), s.EndedAt.ToUniversalTime().ToString("MM-dd HH:mm") },
                        CellKinds = new string?[] { null, s.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — correlated attack stories appear here as real events are joined.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Story Correlator", Category = "Analytics", Status = stories.Count > 0 ? $"{stories.Count} story(ies)" : "Monitoring", StatusKind = stories.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Evidence Store", Category = "Forensics", Status = $"{ViewModel.Evidence.Count} item(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Containment", Category = "Response", Status = $"{ViewModel.ContainmentResults.Count} action(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                },
                Score = stories.Count > 0 ? new EngineScore
                {
                    Label = "Mean Story Score",
                    ValueText = avgScore.ToString("F0"),
                    MaxText = "/ 100",
                    Ratio = Math.Clamp(avgScore / 100.0, 0, 1),
                    InsightText = $"Computed as the arithmetic mean of the {stories.Count} story score(s). Recommendations only — not proof of security.",
                    ActionText = crit + high > 0 ? "Review high-severity stories" : string.Empty,
                } : null,
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Incident refresh failed: " + ex.Message); }
    }
}
