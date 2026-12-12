using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

/// <summary>
/// SOC platform connection page.
///
/// The page existed as a ViewModel with no view and no navigation entry, which
/// meant enrollment could not be performed from the app at all — the agent
/// runner would start, find no agent key, and silently report nothing. Wiring it
/// up is the difference between "the agent supports enrollment" and "a user can
/// enroll".
/// </summary>
public sealed partial class PlatformAgentPage : Page
{
    public PlatformAgentViewModel ViewModel { get; }

    public PlatformAgentPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<PlatformAgentViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);

        // Re-read from the agent rather than trusting values from the last time
        // the page was open: enrollment, consent and queue depth all change while
        // the user is elsewhere in the app.
        ViewModel.Refresh();
    }


    /// <summary>Platform agent engine: pending-action analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var pending = ViewModel.PendingActions.ToList();
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Platform Agent — Live Engine",
                Subtitle = "Pending action analytics computed from the real agent queue only.",
                BadgeText = $"Pending {pending.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "PENDING ACTIONS", Value = pending.Count.ToString(), AccentKey = "WarningBrush" },
                },
                Table = new EngineTable
                {
                    Headers = new[] { "Action" },
                    Rows = pending.Take(12).Select(a => new EngineTableRow { Cells = new[] { a }, CellKinds = new string?[] { null } }).ToList(),
                    EmptyText = "No Data — the agent queue is empty.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] PlatformAgent refresh failed: " + ex.Message); }
    }
}
