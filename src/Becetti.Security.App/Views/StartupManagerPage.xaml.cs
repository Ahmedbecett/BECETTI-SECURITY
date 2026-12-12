using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class StartupManagerPage : Page
{
    public StartupManagerViewModel ViewModel { get; }

    public StartupManagerPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<StartupManagerViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Startup engine: autorun analytics over the REAL startup entries.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var items = ViewModel.Items.ToList();
            int enabled = items.Count(i => i.IsEnabled);
            int elevated = items.Count(i => i.RequiresElevationToChange);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Startup Manager — Live Engine",
                Subtitle = "Autorun analytics computed from the real startup entries only.",
                BadgeText = $"Startup entries {items.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Entries", Count = items.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Enabled", Count = enabled.ToString(), AccentKey = "WarningBrush" },
                    new EnginePill { Label = "Disabled", Count = (items.Count - enabled).ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "STARTUP ENTRIES", Value = items.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "ENABLED", Value = enabled.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "DISABLED", Value = (items.Count - enabled).ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "ELEVATION NEEDED", Value = elevated.ToString(), AccentKey = "CriticalBrush" },
                },
                Bars = items.GroupBy(i => i.LocationDisplay)
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, items.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Name", "Location", "Enabled", "Elevation", "Command" },
                    Rows = items.Take(12).Select(i => new EngineTableRow
                    {
                        Cells = new[] { i.Name, i.LocationDisplay, i.IsEnabled ? "Yes" : "No", i.RequiresElevationToChange ? "Required" : "—", i.Command.Length > 50 ? i.Command[..50] + "…" : i.Command },
                        CellKinds = new string?[] { null, null, i.IsEnabled ? "warn" : "ok", i.RequiresElevationToChange ? "high" : null, null },
                    }).ToList(),
                    EmptyText = "No Data — no startup entry has been collected yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Startup refresh failed: " + ex.Message); }
    }
}
