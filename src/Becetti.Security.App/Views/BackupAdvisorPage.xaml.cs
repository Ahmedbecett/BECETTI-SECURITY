using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class BackupAdvisorPage : Page
{
    public BackupAdvisorViewModel ViewModel { get; }

    public BackupAdvisorPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<BackupAdvisorViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Backup engine: real restore/File History posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var st = ViewModel.Status;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Backup Advisor — Live Engine",
                Subtitle = "File History and restore-point posture read from Windows only.",
                BadgeText = st.FileHistoryConfigured == true ? "File History configured" : "File History not configured",
                Kpis = new[]
                {
                    new EngineKpi { Label = "AVAILABLE", Value = st.Available ? "Yes" : "No", AccentKey = st.Available ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "FILE HISTORY", Value = st.FileHistoryConfigured is null ? "N/A" : st.FileHistoryConfigured.Value ? "Configured" : "Not configured", AccentKey = st.FileHistoryConfigured == true ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "RESTORE POINTS", Value = st.RestorePointCount.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "LATEST", Value = st.LatestRestorePoint is null ? "N/A" : st.LatestRestorePoint.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm"), AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Backup refresh failed: " + ex.Message); }
    }
}
