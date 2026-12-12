using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class SoftwareManagerPage : Page
{
    public SoftwareManagerViewModel ViewModel { get; }

    public SoftwareManagerPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<SoftwareManagerViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Software inventory engine: publisher/update analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var apps = ViewModel.Apps.ToList();
            var publishers = apps.Select(a => a.Publisher ?? "Unknown").Distinct().Count();
            int removable = apps.Count(a => a.CanUninstall);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Software Inventory — Live Engine",
                Subtitle = "Inventory analytics computed from the real installed-programs table only.",
                BadgeText = $"Applications {apps.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Applications", Count = apps.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Publishers", Count = publishers.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EnginePill { Label = "Removable", Count = removable.ToString(), AccentKey = "AccentGreenBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "APPLICATIONS", Value = apps.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "PUBLISHERS", Value = publishers.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "REMOVABLE", Value = removable.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "DATED (LAST 30D)", Value = apps.Count(a => a.InstallDate >= DateTimeOffset.UtcNow.AddDays(-30)).ToString(), AccentKey = "WarningBrush" },
                },
                Bars = apps.GroupBy(a => a.Publisher ?? "Unknown")
                    .Select(g => new EngineBar { Label = g.Key, ValueText = g.Count().ToString(), Ratio = (double)g.Count() / Math.Max(1, apps.Count), BrushKey = "PrimaryBlueBrush" })
                    .OrderByDescending(b => int.Parse(b.ValueText)).Take(6).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Name", "Version", "Publisher", "Installed", "Removable" },
                    Rows = apps.Take(12).Select(a => new EngineTableRow
                    {
                        Cells = new[] { a.Name, a.Version ?? "N/A", a.Publisher ?? "Unknown", a.InstallDate is null ? "N/A" : a.InstallDate.Value.ToUniversalTime().ToString("yyyy-MM-dd"), a.CanUninstall ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, null, null, a.CanUninstall ? "ok" : null },
                    }).ToList(),
                    EmptyText = "No Data — the inventory scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Software refresh failed: " + ex.Message); }
    }
}
