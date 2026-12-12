using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class ParentalControlPage : Page
{
    public ParentalControlViewModel ViewModel { get; }

    public ParentalControlPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<ParentalControlViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
    }

    private async void UnblockButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string domain })
            await ViewModel.UnblockAsync(domain);
    }


    /// <summary>Parental-control engine: blocklist analytics over REAL entries.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var domains = ViewModel.BlockedDomains.ToList();

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Parental Control — Live Engine",
                Subtitle = "Blocklist analytics computed from the real blocked-domain list only.",
                BadgeText = $"Blocked domains {domains.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "BLOCKED DOMAINS", Value = domains.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "ADDED (7 DAYS)", Value = domains.Count(d => d.AddedUtc >= DateTimeOffset.UtcNow.AddDays(-7)).ToString(), AccentKey = "ElectricBlueBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Domain", "Added (UTC)" },
                    Rows = domains.OrderByDescending(d => d.AddedUtc).Take(12).Select(d => new EngineTableRow
                    {
                        Cells = new[] { d.Domain, d.AddedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm") },
                        CellKinds = new string?[] { null, null },
                    }).ToList(),
                    EmptyText = "No Data — add domains to build the real blocklist.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] ParentalControl refresh failed: " + ex.Message); }
    }
}
