using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class DriverMonitorPage : Page
{
    public DriverMonitorViewModel ViewModel { get; }

    public DriverMonitorPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<DriverMonitorViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Driver engine: inventory analytics over the REAL driver table.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var drivers = ViewModel.Drivers.ToList();
            int old = drivers.Count(d => d.DriverDate is not null && d.DriverDate.Value < DateTimeOffset.UtcNow.AddYears(-3));
            var classes = drivers.Select(d => d.DeviceClass ?? "Unknown").Distinct().Count();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Driver Monitor — Live Engine",
                Subtitle = "Driver inventory analytics computed from the real driver table only.",
                BadgeText = $"Drivers {drivers.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Drivers", Count = drivers.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Older Than 3Y", Count = old.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Device Classes", Count = classes.ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "DRIVERS", Value = drivers.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "DEVICE CLASSES", Value = classes.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "OLDER THAN 3Y", Value = old.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "UNDATED", Value = drivers.Count(d => d.DriverDate is null).ToString(), AccentKey = "InfoBrush" },
                },
                Bars = drivers.GroupBy(d => d.DeviceClass ?? "Unknown")
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, drivers.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Device", "Class", "Manufacturer", "Version", "Date" },
                    Rows = drivers.Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.DeviceName, d.DeviceClass ?? "Unknown", d.Manufacturer ?? "—", d.DriverVersion ?? "N/A", d.DriverDate is null ? "N/A" : d.DriverDate.Value.ToUniversalTime().ToString("yyyy-MM-dd") },
                        CellKinds = new string?[] { null, null, null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — the driver scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Driver refresh failed: " + ex.Message); }
    }
}
