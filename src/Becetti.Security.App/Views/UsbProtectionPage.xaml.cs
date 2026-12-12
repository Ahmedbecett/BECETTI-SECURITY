using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class UsbProtectionPage : Page
{
    public UsbProtectionViewModel ViewModel { get; }

    public UsbProtectionPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<UsbProtectionViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    /// <summary>Runs an explicit Microsoft Defender custom scan on the selected connected drive.</summary>
    private async void ScanSelectedDrive_Click(object sender, RoutedEventArgs e)
    {
        await ViewModel.ScanSelectedDriveWithDefenderAsync();
    }


    /// <summary>USB engine: drive analytics over the REAL removable media list.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var drives = ViewModel.Drives.ToList();
            int ready = drives.Count(d => d.IsReady);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "USB Protection — Live Engine",
                Subtitle = "Removable-media analytics computed from the real drive list only.",
                BadgeText = $"Drives {drives.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Detected", Count = drives.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Ready", Count = ready.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Not Ready", Count = (drives.Count - ready).ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "DRIVES DETECTED", Value = drives.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "READY", Value = ready.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "FILE SYSTEMS", Value = drives.Select(d => d.FileSystem ?? "Unknown").Distinct().Count().ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Root", "Volume Label", "File System", "Ready" },
                    Rows = drives.Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.RootPath, d.VolumeLabel ?? "—", d.FileSystem ?? "N/A", d.IsReady ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, null, d.IsReady ? "ok" : "warn" },
                    }).ToList(),
                    EmptyText = "No Data — no removable drive has been detected.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Auto-Scan", Category = "Media", Status = "On insertion", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Drive Inventory", Category = "Records", Status = $"{drives.Count} drive(s)", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] USB refresh failed: " + ex.Message); }
    }
}
