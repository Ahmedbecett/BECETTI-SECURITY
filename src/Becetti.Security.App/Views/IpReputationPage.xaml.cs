using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class IpReputationPage : Page
{
    public IpReputationViewModel ViewModel { get; }

    public IpReputationPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<IpReputationViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
    }


    /// <summary>IP reputation engine: check analytics over the REAL lookup history.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var history = ViewModel.History.ToList();
            int clean = history.Count(h => h.IsClean);
            int flagged = history.Count - clean;

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "IP Reputation — Live Engine",
                Subtitle = "Reputation-check analytics computed from the real lookup history only.",
                BadgeText = $"Checks {history.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "Checks", Count = history.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Clean", Count = clean.ToString(), AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "Flagged", Count = flagged.ToString(), AccentKey = "CriticalBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "CHECKS", Value = history.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CLEAN", Value = clean.ToString(), AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "FLAGGED", Value = flagged.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "AVG ABUSE SCORE", Value = history.Count == 0 ? "N/A" : history.Average(h => h.AbuseConfidenceScore).ToString("F0"), AccentKey = "WarningBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Time (UTC)", "IP Address", "Abuse Confidence", "Clean" },
                    Rows = history.OrderByDescending(h => h.Timestamp).Take(12).Select(h => new EngineTableRow
                    {
                        Cells = new[] { h.Timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), h.IpAddress, h.AbuseConfidenceScore + "%", h.IsClean ? "Yes" : "No" },
                        CellKinds = new string?[] { null, null, h.AbuseConfidenceScore >= 50 ? "critical" : h.AbuseConfidenceScore > 0 ? "high" : "ok", h.IsClean ? "ok" : "high" },
                    }).ToList(),
                    EmptyText = "No Data — run an IP check to collect real records.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] IpReputation refresh failed: " + ex.Message); }
    }
}
