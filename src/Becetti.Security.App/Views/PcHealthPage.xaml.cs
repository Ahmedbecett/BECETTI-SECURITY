using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class PcHealthPage : Page
{
    public PcHealthViewModel ViewModel { get; }

    public PcHealthPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<PcHealthViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>PC health engine: disk/service/version analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var disks = ViewModel.Disks.ToList();
            var services = ViewModel.Services.ToList();
            int lowSpace = disks.Count(d => d.IsLowSpace);
            int secServices = services.Count(s => s.IsSecurityRelevant);
            int secRunning = services.Count(s => s.IsSecurityRelevant && s.IsRunning);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "PC Health — Live Engine",
                Subtitle = "Disk, service and version analytics computed from the real health snapshot only.",
                BadgeText = ViewModel.LastCheckedText,
                Kpis = new[]
                {
                    new EngineKpi { Label = "CPU", Value = string.IsNullOrEmpty(ViewModel.CpuText) ? "N/A" : ViewModel.CpuText, AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "MEMORY", Value = string.IsNullOrEmpty(ViewModel.MemoryText) ? "N/A" : ViewModel.MemoryText, AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "LOW-SPACE DISKS", Value = lowSpace.ToString(), AccentKey = lowSpace > 0 ? "CriticalBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "SECURITY SERVICES", Value = $"{secRunning}/{secServices}", AccentKey = secRunning == secServices ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "APP VERSION", Value = ViewModel.Snapshot.CurrentVersion, AccentKey = "InfoBrush" },
                    new EngineKpi { Label = "UPDATE", Value = ViewModel.Snapshot.UpdateAvailable ? "Available" : "Up to date", AccentKey = ViewModel.Snapshot.UpdateAvailable ? "WarningBrush" : "AccentGreenBrush" },
                },
                Gauges = disks.Take(8).Select(d => new EngineGaugeColumn
                {
                    Label = d.Name,
                    ValueText = d.FreePercent.ToString("F0") + "%",
                    Ratio = Math.Clamp(d.FreePercent / 100.0, 0, 1),
                    BrushKey = d.IsLowSpace ? "CriticalBrush" : "AccentGreenBrush",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Service", "Display Name", "Status", "Security Relevant" },
                    Rows = services.OrderByDescending(s => s.IsSecurityRelevant).Take(12).Select(s => new EngineTableRow
                    {
                        Cells = new[] { s.ServiceName, s.DisplayName, s.Status, s.IsSecurityRelevant ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, s.IsRunning ? "ok" : "warn", s.IsSecurityRelevant ? "high" : null },
                    }).ToList(),
                    EmptyText = "No Data — the health scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] PcHealth refresh failed: " + ex.Message); }
    }
}
