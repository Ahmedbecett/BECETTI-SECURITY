using System.Diagnostics;
using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class GlobalIntelPage : Page
{
    public GlobalIntelViewModel ViewModel { get; }

    public GlobalIntelPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<GlobalIntelViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        try
        {
            if (ViewModel.PrivacyControls.Count == 0)
                await ViewModel.AuditPrivacyAsync();
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    private void OpenMitreUrl_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string url } &&
            Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Scheme == Uri.UriSchemeHttps)
        {
            try { Process.Start(new ProcessStartInfo { FileName = uri.ToString(), UseShellExecute = true }); }
            catch (Exception ex) { App.LogSwallowed("GlobalIntel.OpenMitreUrl", ex); }
        }
    }

    private async void TogglePrivacyControl_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (sender is Button { Tag: PrivacyControlItem item })
                await ViewModel.TogglePrivacyControlAsync(item);
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }


    /// <summary>Global intel engine: outbound + MITRE + privacy-control analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var outbound = ViewModel.OutboundConnections.ToList();
            var mitre = ViewModel.MitreTechniques.ToList();
            var controls = ViewModel.PrivacyControls.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Global Intelligence — Live Engine",
                Subtitle = "Outbound connection intel, MITRE reference coverage and privacy controls computed from the real service feeds.",
                BadgeText = outbound.Count > 0 ? $"Outbound {outbound.Count}" : "No outbound intel",
                Pills = new[]
                {
                    new EnginePill { Label = "Outbound", Count = outbound.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "MITRE Techniques", Count = mitre.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Privacy Controls", Count = controls.Count.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "OUTBOUND INTEL", Value = outbound.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "MITRE TECHNIQUES", Value = mitre.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PRIVACY CONTROLS", Value = controls.Count.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "REMOTE PORTS", Value = outbound.Select(o => o.RemotePort).Distinct().Count().ToString(), AccentKey = "WarningBrush" },
                },
                Bars = outbound.GroupBy(o => string.IsNullOrEmpty(o.ProcessName) ? "System" : o.ProcessName)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, outbound.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Feed = outbound.Take(8).Select(o => new EngineFeedItem
                {
                    Title = o.ProcessName + " → " + o.RemoteIp + ":" + o.RemotePort,
                    Subtitle = o.State + " · PID " + o.ProcessId,
                    Badge = o.State,
                    BadgeKind = "info",
                    TimeText = string.Empty,
                    IconGlyph = "\uE968",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Process", "Remote IP", "Port", "State", "PID" },
                    Rows = outbound.Take(12).Select(o => new EngineTableRow
                    {
                        Cells = new[] { o.ProcessName, o.RemoteIp, o.RemotePort.ToString(), o.State, o.ProcessId.ToString() },
                        CellKinds = new string?[] { null, null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — outbound intel appears here after the feed runs.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Outbound Intel", Category = "Network", Status = $"{outbound.Count} record(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "MITRE Reference", Category = "Knowledge", Status = $"{mitre.Count} technique(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Privacy Controls", Category = "Control", Status = $"{controls.Count} control(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] GlobalIntel refresh failed: " + ex.Message); }
    }
}
