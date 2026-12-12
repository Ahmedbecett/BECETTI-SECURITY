using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class AutonomousDefensePage : Page
{
    public AutonomousDefenseViewModel ViewModel { get; }

    public AutonomousDefensePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<AutonomousDefenseViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private void BehaviorSampleBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        // Any key press contributes one inter-key interval to the rhythm buffer.
        ViewModel.RecordTypingKey();
    }

    private void MeshToggle_Toggled(object sender, RoutedEventArgs e)
    {
        // Start/stop the socket through the command (IsOn already bound TwoWay).
        if (sender is ToggleSwitch)
            ViewModel.MeshToggleCommand.Execute(null);
    }


    /// <summary>Autonomous defense engine: mesh IoC analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var iocs = ViewModel.MeshIoCs.ToList();
            int crit = iocs.Count(i => string.Equals(i.Severity, "Critical", StringComparison.OrdinalIgnoreCase));
            int high = iocs.Count(i => string.Equals(i.Severity, "High", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Autonomous Defense — Live Engine",
                Subtitle = "Mesh IoC exchange analytics computed from the real mesh records only.",
                BadgeText = iocs.Count > 0 ? $"IoCs {iocs.Count}" : "No mesh IoCs",
                Pills = new[]
                {
                    new EnginePill { Label = "Critical", Count = crit.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "High", Count = high.ToString(), AccentKey = "MajorBrush" },
                    new EnginePill { Label = "Peers", Count = iocs.Select(i => i.SourcePeer).Distinct().Count().ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "MESH IOCS", Value = iocs.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "SOURCE PEERS", Value = iocs.Select(i => i.SourcePeer).Distinct().Count().ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "RULES", Value = iocs.Select(i => i.RuleId).Distinct().Count().ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Feed = iocs.OrderByDescending(i => i.ReceivedUtc).Take(8).Select(i => new EngineFeedItem
                {
                    Title = i.RuleId,
                    Subtitle = i.Sha256.Length > 16 ? i.Sha256[..16] + "…" : i.Sha256,
                    Badge = i.Severity,
                    BadgeKind = i.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" },
                    TimeText = i.ReceivedUtc.ToUniversalTime().ToString("MM-dd HH:mm 'UTC'"),
                    IconGlyph = "\uE968",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Received (UTC)", "Rule", "Severity", "Peer", "SHA-256" },
                    Rows = iocs.OrderByDescending(i => i.ReceivedUtc).Take(12).Select(i => new EngineTableRow
                    {
                        Cells = new[] { i.ReceivedUtc.ToUniversalTime().ToString("MM-dd HH:mm"), i.RuleId, i.Severity, i.SourcePeer, i.Sha256.Length > 16 ? i.Sha256[..16] + "…" : i.Sha256 },
                        CellKinds = new string?[] { null, null, i.Severity.ToLowerInvariant() switch { "critical" => "critical", "high" => "high", "medium" => "medium", _ => "low" }, null, null },
                    }).ToList(),
                    EmptyText = "No Data — mesh IoCs appear as peers exchange real indicators.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Autonomous refresh failed: " + ex.Message); }
    }
}
