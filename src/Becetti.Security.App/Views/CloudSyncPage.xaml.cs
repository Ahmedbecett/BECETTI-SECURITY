using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class CloudSyncPage : Page
{
    public CloudSyncViewModel ViewModel { get; }

    public CloudSyncPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<CloudSyncViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Cloud sync engine: real sync/auth state.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var st = ViewModel.Status;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Cloud Sync — Live Engine",
                Subtitle = "Sync and authentication state read from the real cloud service only.",
                BadgeText = ViewModel.StatusSummary,
                Kpis = new[]
                {
                    new EngineKpi { Label = "CONFIGURED", Value = st.Configured ? "Yes" : "No", AccentKey = st.Configured ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "REACHABLE", Value = st.Reachable ? "Yes" : "No", AccentKey = st.Reachable ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "AUTHENTICATED", Value = st.Authenticated ? "Yes" : "No", AccentKey = st.Authenticated ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "LAST SYNC (UTC)", Value = st.LastSyncedAt is null ? "Never" : st.LastSyncedAt.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] CloudSync refresh failed: " + ex.Message); }
    }
}
