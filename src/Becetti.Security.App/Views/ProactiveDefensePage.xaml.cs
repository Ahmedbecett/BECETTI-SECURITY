using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Becetti.Security.App.Views;

public sealed partial class ProactiveDefensePage : Page
{
    public ProactiveDefenseViewModel ViewModel { get; }

    public ProactiveDefensePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<ProactiveDefenseViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }

    private void BreachPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is PasswordBox pb)
            ViewModel.PasswordToCheck = pb.Password;
    }

    private async void BrowseShredFile_Click(object sender, RoutedEventArgs e)
    {
        if (App.MainWindow is null) return;
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));
        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            ViewModel.ShredFilePath = file.Path;
    }

    private async void ImportPolicy_Click(object sender, RoutedEventArgs e)
    {
        if (App.MainWindow is null) return;
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add(".json");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(App.MainWindow));
        var file = await picker.PickSingleFileAsync();
        if (file is not null)
            await ViewModel.ImportPolicyFromFileAsync(file.Path);
    }


    /// <summary>Proactive defense engine: extension/ARP/DLL analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var arp = ViewModel.ArpEntries.ToList();
            var dlls = ViewModel.LoadedDlls.ToList();
            int suspiciousArp = arp.Count(a => a.IsSuspiciousDuplicate);
            int unsignedDlls = dlls.Count(d => !string.Equals(d.SignatureStatus, "Signed", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Proactive Defense — Live Engine",
                Subtitle = "Extension, package, ARP and DLL analytics computed from the real posture scans only.",
                BadgeText = $"ARP {arp.Count} · DLLs {dlls.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Extensions", Count = ViewModel.Extensions.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Outdated", Count = ViewModel.OutdatedPackages.Count.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "ARP Alerts", Count = ViewModel.WifiArpAlerts.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Loaded DLLs", Count = dlls.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "BROWSER EXTENSIONS", Value = ViewModel.Extensions.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "OUTDATED PACKAGES", Value = ViewModel.OutdatedPackages.Count.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "ARP ENTRIES", Value = arp.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "SUSPICIOUS ARP", Value = suspiciousArp.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "LOADED DLLS", Value = dlls.Count.ToString(), AccentKey = "InfoBrush" },
                    new EngineKpi { Label = "UNSIGNED DLLS", Value = unsignedDlls.ToString(), AccentKey = "MajorBrush" },
                },
                Feed = dlls.Where(d => !string.Equals(d.SignatureStatus, "Signed", StringComparison.OrdinalIgnoreCase)).Take(6)
                    .Select(d => new EngineFeedItem { Title = d.ModuleName, Subtitle = d.ProcessName + " · " + d.SignatureStatus, Badge = d.SignatureStatus, BadgeKind = "high", TimeText = string.Empty, IconGlyph = "\uE730" })
                    .ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Module", "Process", "Signature", "Publisher", "Path" },
                    Rows = dlls.Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.ModuleName, d.ProcessName, d.SignatureStatus, string.IsNullOrEmpty(d.Publisher) ? "—" : d.Publisher, string.IsNullOrEmpty(d.FilePath) ? "—" : (d.FilePath.Length > 50 ? d.FilePath[..50] + "…" : d.FilePath) },
                        CellKinds = new string?[] { null, null, string.Equals(d.SignatureStatus, "Signed", StringComparison.OrdinalIgnoreCase) ? "ok" : "high", null, null },
                    }).ToList(),
                    EmptyText = "No Data — run the posture scans to collect real entries.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Extension Audit", Category = "Browser", Status = $"{ViewModel.Extensions.Count} extension(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Package Freshness", Category = "Updates", Status = $"{ViewModel.OutdatedPackages.Count} outdated", StatusKind = ViewModel.OutdatedPackages.Count > 0 ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "ARP Guard", Category = "Network", Status = $"{suspiciousArp} suspicious", StatusKind = suspiciousArp > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "DLL Inspector", Category = "Memory", Status = $"{unsignedDlls} unsigned", StatusKind = unsignedDlls > 0 ? "warn" : "ok", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] ProactiveDefense refresh failed: " + ex.Message); }
    }
}
