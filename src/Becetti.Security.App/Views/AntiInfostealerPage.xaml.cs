using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class AntiInfostealerPage : Page
{
    public AntiInfostealerViewModel ViewModel { get; }

    public AntiInfostealerPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<AntiInfostealerViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.RefreshAsync();
    }

    private async void RemoveWhitelist_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string name)
            await ViewModel.RemoveWhitelistAsync(name);
    }


    /// <summary>Anti-infostealer engine: alert + target analytics over REAL events.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var alerts = ViewModel.Alerts.ToList();
            int crit = alerts.Count(a => string.Equals(a.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = alerts.Count(a => string.Equals(a.Severity, "High", StringComparison.OrdinalIgnoreCase));
            int med = alerts.Count(a => string.Equals(a.Severity, "Medium", StringComparison.OrdinalIgnoreCase));
            int low = alerts.Count - crit - high - med;

            var slices = new List<EngineSlice>();
            if (crit > 0) slices.Add(new EngineSlice { Label = "Critical", Value = crit, BrushKey = "CriticalBrush", PercentText = $"{crit * 100.0 / Math.Max(1, alerts.Count):F0}%" });
            if (high > 0) slices.Add(new EngineSlice { Label = "High", Value = high, BrushKey = "MajorBrush", PercentText = $"{high * 100.0 / Math.Max(1, alerts.Count):F0}%" });
            if (med > 0) slices.Add(new EngineSlice { Label = "Medium", Value = med, BrushKey = "WarningBrush", PercentText = $"{med * 100.0 / Math.Max(1, alerts.Count):F0}%" });
            if (low > 0) slices.Add(new EngineSlice { Label = "Low", Value = low, BrushKey = "InfoBrush", PercentText = $"{low * 100.0 / Math.Max(1, alerts.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Anti-Infostealer — Live Engine",
                Subtitle = "Sensitive-data access analytics computed from the real monitoring alerts only.",
                BadgeText = alerts.Count > 0 ? $"Alerts {alerts.Count}" : "No access alerts",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Medium", Count = med.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Targets", Count = ViewModel.Targets.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ACCESS ALERTS", Value = alerts.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "PROTECTED TARGETS", Value = ViewModel.Targets.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "WHITELISTED", Value = ViewModel.Whitelist.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "CRITICAL", Value = crit.ToString(), AccentKey = "CriticalBrush" },
                },
                Donut = alerts.Count > 0 ? new EngineDonut { CenterLabel = "Alert severity", CenterValue = alerts.Count.ToString(), Slices = slices } : null,
                Feed = alerts.OrderByDescending(a => a.DetectedAt).Take(8).Select(a => new EngineFeedItem
                {
                    Title = a.ProcessName + " → " + System.IO.Path.GetFileName(a.TargetPath),
                    Subtitle = a.Reason,
                    Badge = a.Severity,
                    BadgeKind = a.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE72E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "Process", "Target", "Reason", "Action" },
                    Rows = alerts.OrderByDescending(a => a.DetectedAt).Take(12).Select(a => new EngineTableRow
                    {
                        Cells = new[] { a.DetectedAt.ToUniversalTime().ToString("MM-dd HH:mm"), a.ProcessName, System.IO.Path.GetFileName(a.TargetPath), a.Reason, a.ActionTaken },
                        CellKinds = new string?[] { null, null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — alerts appear when a process touches a protected target.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Target Monitor", Category = "Protection", Status = $"{ViewModel.Targets.Count} target(s)", StatusKind = ViewModel.Targets.Count > 0 ? "ok" : "off", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Alert Stream", Category = "Detection", Status = $"{alerts.Count} alert(s)", StatusKind = alerts.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Whitelist", Category = "Tuning", Status = $"{ViewModel.Whitelist.Count} entr(y/ies)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] AntiInfostealer refresh failed: " + ex.Message); }
    }
}
