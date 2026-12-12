using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class DataBreachPage : Page
{
    public DataBreachViewModel ViewModel { get; }

    public DataBreachPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<DataBreachViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
    }

    private void PasswordInputBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is PasswordBox box)
            ViewModel.PasswordInput = box.Password;
    }

    private void RemoveWatch_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.DataContext is BreachWatchEntry entry)
            ViewModel.RemoveWatch(entry);
    }


    /// <summary>Breach engine: breach-record analytics over the REAL breach results.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var breaches = ViewModel.EmailBreaches.ToList();
            var risky = breaches.Count(b => !string.IsNullOrEmpty(b.PasswordRisk) && !b.PasswordRisk.Contains("low", StringComparison.OrdinalIgnoreCase) && !b.PasswordRisk.Contains("none", StringComparison.OrdinalIgnoreCase));

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Data Breach — Live Engine",
                Subtitle = "Breach exposure analytics computed from real breach-check records only.",
                BadgeText = breaches.Count > 0 ? $"Breaches {breaches.Count}" : "No breach records",
                Pills = new[]
                {
                    new EnginePill { Label = "Breaches", Count = breaches.Count.ToString(), Selected = true, AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Watchlist", Count = ViewModel.Watchlist.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Password Risk", Count = risky.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "BREACH RECORDS", Value = breaches.Count.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "WATCHLIST", Value = ViewModel.Watchlist.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "CHECK HISTORY", Value = ViewModel.History.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PASSWORD RISK", Value = risky.ToString(), AccentKey = "WarningBrush" },
                },
                Feed = breaches.Take(8).Select(b => new EngineFeedItem
                {
                    Title = b.Name,
                    Subtitle = (b.Domain ?? "—") + " · " + (b.Industry ?? "—"),
                    Badge = b.PasswordRisk ?? "N/A",
                    BadgeKind = risky > 0 ? "high" : "info",
                    TimeText = b.BreachDate ?? "N/A",
                    IconGlyph = "\uE72E",
                }).ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Breach", "Domain", "Industry", "Breach Date", "Password Risk" },
                    Rows = breaches.Take(12).Select(b => new EngineTableRow
                    {
                        Cells = new[] { b.Name, b.Domain ?? "—", b.Industry ?? "—", b.BreachDate ?? "N/A", b.PasswordRisk ?? "N/A" },
                        CellKinds = new string?[] { null, null, null, null, b.PasswordRisk is null ? null : b.PasswordRisk.Contains("low", StringComparison.OrdinalIgnoreCase) || b.PasswordRisk.Contains("none", StringComparison.OrdinalIgnoreCase) ? "ok" : "high" },
                    }).ToList(),
                    EmptyText = "No Data — run a breach check to collect real records.",
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Breach Check", Category = "Exposure", Status = breaches.Count > 0 ? $"{breaches.Count} record(s)" : "Ready", StatusKind = breaches.Count > 0 ? "warn" : "ok", AccentKey = "CriticalBrush" },
                    new EngineTool { Name = "Watchlist", Category = "Monitoring", Status = $"{ViewModel.Watchlist.Count} watched", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Check History", Category = "Records", Status = $"{ViewModel.History.Count} check(s)", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] DataBreach refresh failed: " + ex.Message); }
    }
}
