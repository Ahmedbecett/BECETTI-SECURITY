using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class BrowserSecurityPage : Page
{
    public BrowserSecurityViewModel ViewModel { get; }

    public BrowserSecurityPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<BrowserSecurityViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Browser engine: inventory analytics over the REAL browser scan.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var browsers = ViewModel.Browsers.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Browser Security — Live Engine",
                Subtitle = "Browser inventory analytics computed from the real scan only.",
                BadgeText = $"Browsers {browsers.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "BROWSERS FOUND", Value = browsers.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "PUBLISHERS", Value = browsers.Select(b => b.Publisher ?? "Unknown").Distinct().Count().ToString(), AccentKey = "PrimaryBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Browser", "Version", "Publisher" },
                    Rows = browsers.Select(b => new EngineTableRow
                    {
                        Cells = new[] { b.Name, b.Version ?? "N/A", b.Publisher ?? "Unknown" },
                        CellKinds = new string?[] { null, null, null },
                    }).ToList(),
                    EmptyText = "No Data — the browser scan has not run yet.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Browser refresh failed: " + ex.Message); }
    }
}
