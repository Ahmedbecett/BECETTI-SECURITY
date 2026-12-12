using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class HistoryPage : Page
{
    public HistoryViewModel ViewModel { get; }

    public HistoryPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<HistoryViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>History engine: 7-day trend + event feed from the REAL security history.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var events = ViewModel.Events.ToList();
            var chart = ViewModel.SevenDayChart.ToList();
            int alerts7 = chart.Sum(d => d.AlertCount);
            int total7 = chart.Sum(d => d.TotalCount);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Security History — Live Engine",
                Subtitle = "Event timeline and 7-day alert trend computed from the real security history only.",
                BadgeText = events.Count > 0 ? $"Events {events.Count}" : "No history yet",
                Pills = new[]
                {
                    new EnginePill { Label = "Events", Count = events.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Alerts (7d)", Count = alerts7.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Total (7d)", Count = total7.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "RECORDED EVENTS", Value = events.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ALERTS (7 DAYS)", Value = alerts7.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "ACTIVITY (7 DAYS)", Value = total7.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "CHART DAYS", Value = chart.Count.ToString(), AccentKey = "AccentGreenBrush", Spark = chart.Select(d => (double)d.TotalCount).ToList() },
                },
                Trend = chart.Count > 1 ? new EngineTrend
                {
                    Series = new[]
                    {
                        new EngineSeries { Name = "Total activity", BrushKey = "PrimaryBlueBrush", Points = chart.Select(d => (double)d.TotalCount).ToList(), Fill = true },
                        new EngineSeries { Name = "Alerts", BrushKey = "CriticalBrush", Points = chart.Select(d => (double)d.AlertCount).ToList(), Fill = true },
                    },
                    XLabels = chart.Select(d => d.DayLabel).ToList(),
                } : null,
                Gauges = chart.Select(d => new EngineGaugeColumn
                {
                    Label = d.DayLabel,
                    ValueText = d.AlertCount.ToString(),
                    Ratio = Math.Clamp(d.AlertBarHeight, 0, 1),
                    BrushKey = d.AlertCount > 0 ? "CriticalBrush" : "AccentGreenBrush",
                }).ToList(),
                Feed = events.OrderByDescending(e => e.Timestamp).Take(8).Select(e => new EngineFeedItem
                {
                    Title = string.IsNullOrEmpty(e.Summary) ? e.Type : e.Summary,
                    Subtitle = e.Type,
                    Badge = e.Type,
                    BadgeKind = "info",
                    TimeText = e.Timestamp.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE81C",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Type", "Summary" },
                    Rows = events.OrderByDescending(e => e.Timestamp).Take(12).Select(e => new EngineTableRow
                    {
                        Cells = new[] { e.Timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss"), e.Type, string.IsNullOrEmpty(e.Summary) ? (e.Detail ?? "—") : e.Summary },
                        CellKinds = new string?[] { null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — history appears as the app records real security events.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Event Timeline", Category = "History", Status = $"{events.Count} event(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "7-Day Chart", Category = "Trend", Status = $"{chart.Count} day(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Export", Category = "Reports", Status = "Available", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] History refresh failed: " + ex.Message); }
    }
}
