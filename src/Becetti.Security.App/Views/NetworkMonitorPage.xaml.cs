using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class NetworkMonitorPage : Page
{
    public NetworkMonitorViewModel ViewModel { get; }

    public NetworkMonitorPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<NetworkMonitorViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private async void BrowseExeToBlock_Click(object sender, RoutedEventArgs e)
    {
        if (App.MainWindow is null)
            return;

        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add(".exe");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            ViewModel.AppPathToBlock = file.Path;
    }

    private async void UnblockApp_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string ruleName })
            await ViewModel.UnblockRuleAsync(ruleName);
    }


    /// <summary>Network engine: connection-state and process analytics over the REAL tables.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var conns = ViewModel.Connections.ToList();
            var established = conns.Count(c => string.Equals(c.State, "Established", StringComparison.OrdinalIgnoreCase));
            var listening = conns.Count(c => string.Equals(c.State, "Listen", StringComparison.OrdinalIgnoreCase) || string.Equals(c.State, "Listening", StringComparison.OrdinalIgnoreCase));
            int other = conns.Count - established - listening;

            var slices = new List<EngineSlice>();
            if (established > 0) slices.Add(new EngineSlice { Label = "Established", Value = established, BrushKey = "AccentGreenBrush", PercentText = $"{established * 100.0 / Math.Max(1, conns.Count):F0}%" });
            if (listening > 0) slices.Add(new EngineSlice { Label = "Listening", Value = listening, BrushKey = "PrimaryBlueBrush", PercentText = $"{listening * 100.0 / Math.Max(1, conns.Count):F0}%" });
            if (other > 0) slices.Add(new EngineSlice { Label = "Other states", Value = other, BrushKey = "WarningBrush", PercentText = $"{other * 100.0 / Math.Max(1, conns.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Network Monitor — Live Engine",
                Subtitle = "Adapter, connection and firewall analytics computed from the real network tables only.",
                BadgeText = conns.Count > 0 ? $"Connections {conns.Count}" : "No connections sampled",
                Pills = new[]
                {
                    new EnginePill { Label = "Established", Count = established.ToString(), Selected = true, AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Listening", Count = listening.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Adapters", Count = ViewModel.Adapters.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Firewall Blocks", Count = ViewModel.BlockedApps.Count.ToString(), AccentKey = "CriticalBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "ADAPTERS", Value = ViewModel.Adapters.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CONNECTIONS", Value = conns.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "ESTABLISHED", Value = established.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "LISTENING", Value = listening.ToString(), AccentKey = "InfoBrush" },
                    new EngineKpi { Label = "FIREWALL BLOCKS", Value = ViewModel.BlockedApps.Count.ToString(), AccentKey = "CriticalBrush" },
                },
                Donut = conns.Count > 0 ? new EngineDonut { CenterLabel = "Connection states", CenterValue = conns.Count.ToString(), Slices = slices } : null,
                Bars = conns.GroupBy(c => string.IsNullOrEmpty(c.ProcessName) ? "System" : c.ProcessName)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, conns.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = conns.Where(c => !string.IsNullOrEmpty(c.RemoteAddress)).Take(8).Select(c => new EngineFeedItem
                {
                    Title = (c.ProcessName ?? "System") + " → " + c.RemoteAddress + ":" + c.RemotePort,
                    Subtitle = c.State + " · PID " + c.OwningProcessId,
                    Badge = c.State,
                    BadgeKind = string.Equals(c.State, "Established", StringComparison.OrdinalIgnoreCase) ? "ok" : "info",
                    TimeText = string.Empty,
                    IconGlyph = "\uE968",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Process", "Local", "Remote", "State", "PID" },
                    Rows = conns.Take(12).Select(c => new EngineTableRow
                    {
                        Cells = new[] { string.IsNullOrEmpty(c.ProcessName) ? "System" : c.ProcessName, c.LocalEndpointDisplay, (c.RemoteAddress ?? "—") + ":" + c.RemotePort, c.State, c.OwningProcessId.ToString() },
                        CellKinds = new string?[] { null, null, null, string.Equals(c.State, "Established", StringComparison.OrdinalIgnoreCase) ? "ok" : null, null },
                    }).ToList(),
                    EmptyText = "No Data — network sampling has not produced connections yet.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Adapters", Category = "Interface", Status = $"{ViewModel.Adapters.Count} adapter(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Connection Table", Category = "Telemetry", Status = $"{conns.Count} row(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Firewall Blocks", Category = "Control", Status = $"{ViewModel.BlockedApps.Count} app(s)", StatusKind = ViewModel.BlockedApps.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Network refresh failed: " + ex.Message); }
    }
}
