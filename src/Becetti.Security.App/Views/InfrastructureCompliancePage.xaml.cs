using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class InfrastructureCompliancePage : Page
{
    public InfrastructureComplianceViewModel ViewModel { get; }

    public InfrastructureCompliancePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<InfrastructureComplianceViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        try
        {
            await ViewModel.RefreshVaultAsync();
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    private async void OnPickVaultFileClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            if (App.MainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

            var file = await picker.PickSingleFileAsync();
            if (file is not null)
                ViewModel.VaultSourcePath = file.Path;
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    private async void OnPickVaultFolderClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FolderPicker();
            picker.FileTypeFilter.Add("*");
            if (App.MainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

            var folder = await picker.PickSingleFolderAsync();
            if (folder is not null)
                ViewModel.VaultSourcePath = folder.Path;
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }

    private async void OnUnsealVaultItemClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FolderPicker();
            picker.FileTypeFilter.Add("*");
            if (App.MainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));

            var folder = await picker.PickSingleFolderAsync();
            if (folder is not null)
                await ViewModel.UnsealSelectedVaultItemAsync(folder.Path);
        }
        catch (Exception ex)
        {
            ViewModel.ErrorMessage = ex.Message;
        }
    }


    /// <summary>Compliance engine: control/asset analytics over the REAL compliance run.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var controls = ViewModel.ComplianceControls.ToList();
            int compliant = controls.Count(c => c.Status.Contains("pass", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("compliant", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("ok", StringComparison.OrdinalIgnoreCase));
            int failed = controls.Count(c => c.Status.Contains("fail", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("non-compliant", StringComparison.OrdinalIgnoreCase));
            int other = controls.Count - compliant - failed;

            var slices = new List<EngineSlice>();
            if (compliant > 0) slices.Add(new EngineSlice { Label = "Compliant", Value = compliant, BrushKey = "AccentGreenBrush", PercentText = $"{compliant * 100.0 / Math.Max(1, controls.Count):F0}%" });
            if (failed > 0) slices.Add(new EngineSlice { Label = "Failed", Value = failed, BrushKey = "CriticalBrush", PercentText = $"{failed * 100.0 / Math.Max(1, controls.Count):F0}%" });
            if (other > 0) slices.Add(new EngineSlice { Label = "Other", Value = other, BrushKey = "WarningBrush", PercentText = $"{other * 100.0 / Math.Max(1, controls.Count):F0}%" });

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Infrastructure Compliance — Live Engine",
                Subtitle = "Control posture and asset inventory computed from the real compliance scan only.",
                BadgeText = controls.Count > 0 ? $"Controls {compliant}/{controls.Count} compliant" : "No compliance run",
                Pills = new[]
                {
                    new EnginePill { Label = "Compliant", Count = compliant.ToString(), Selected = true, AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Failed", Count = failed.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "LAN Devices", Count = ViewModel.LanDevices.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Open Ports", Count = ViewModel.LocalPorts.Count.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "CONTROLS", Value = controls.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "COMPLIANT", Value = compliant.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "FAILED", Value = failed.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "LAN DEVICES", Value = ViewModel.LanDevices.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "LISTENING PORTS", Value = ViewModel.LocalPorts.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "DNS ENTRIES", Value = ViewModel.DnsEntries.Count.ToString(), AccentKey = "InfoBrush" },
                },
                Donut = controls.Count > 0 ? new EngineDonut { CenterLabel = "Control status", CenterValue = $"{compliant}/{controls.Count}", Slices = slices } : null,
                Feed = controls.Where(c => c.Status.Contains("fail", StringComparison.OrdinalIgnoreCase)).Take(8).Select(c => new EngineFeedItem
                {
                    Title = c.ControlId + " — " + c.Title,
                    Subtitle = string.IsNullOrEmpty(c.Remediation) ? c.Framework : c.Remediation,
                    Badge = "Failed",
                    BadgeKind = "critical",
                    TimeText = string.Empty,
                    IconGlyph = "\uE7BA",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Control", "Framework", "Title", "Status" },
                    Rows = controls.Take(12).Select(c => new EngineTableRow
                    {
                        Cells = new[] { c.ControlId, c.Framework, c.Title, c.Status },
                        CellKinds = new string?[] { null, null, null, c.Status.Contains("pass", StringComparison.OrdinalIgnoreCase) || c.Status.Contains("compliant", StringComparison.OrdinalIgnoreCase) ? "ok" : c.Status.Contains("fail", StringComparison.OrdinalIgnoreCase) ? "critical" : "medium" },
                    }).ToList(),
                    EmptyText = "No Data — run the compliance scan to collect real control results.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Compliance Scan", Category = "Controls", Status = controls.Count > 0 ? $"{controls.Count} control(s)" : "Idle", StatusKind = controls.Count > 0 ? "info" : "off", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "LAN Inventory", Category = "Assets", Status = $"{ViewModel.LanDevices.Count} device(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Port Audit", Category = "Exposure", Status = $"{ViewModel.LocalPorts.Count} port(s)", StatusKind = ViewModel.LocalPorts.Count > 0 ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Fleet", Category = "Estate", Status = $"{ViewModel.FleetDevices.Count} device(s)", StatusKind = "info", AccentKey = "AccentGreenBrush" },
                },
                Score = controls.Count > 0 ? new EngineScore
                {
                    Label = "Compliance Score",
                    ValueText = (compliant * 100.0 / controls.Count).ToString("F0"),
                    MaxText = "/ 100",
                    Ratio = (double)compliant / controls.Count,
                    InsightText = $"Computed as compliant ÷ controls = {compliant}/{controls.Count}. Failed controls are listed in the feed. Recommendations only — not proof of security.",
                    ActionText = failed > 0 ? "Review failed controls" : string.Empty,
                } : null,
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Compliance refresh failed: " + ex.Message); }
    }
}
