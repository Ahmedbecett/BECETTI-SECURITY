using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class ProtectionPage : Page
{
    public ProtectionViewModel ViewModel { get; }

    public ProtectionPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<ProtectionViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Protection engine: real Defender layer posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            int enabled = (ViewModel.RealTimeEnabled ? 1 : 0);
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Protection — Live Engine",
                Subtitle = "Defender protection-layer posture read from Windows Security only.",
                BadgeText = ViewModel.RealTimeEnabled ? "Real-time ON" : "Real-time OFF",
                Kpis = new[]
                {
                    new EngineKpi { Label = "REAL-TIME", Value = ViewModel.RealTimeEnabled ? "ON" : "OFF", AccentKey = ViewModel.RealTimeEnabled ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "ADMIN", Value = ViewModel.IsAdministrator ? "Yes" : "No", AccentKey = "ElectricBlueBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Real-Time Protection", Category = "Layer", Status = ViewModel.StatusText, StatusKind = ViewModel.RealTimeEnabled ? "ok" : "warn", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Signatures", Category = "Layer", Status = ViewModel.SignatureText, StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Cloud Protection", Category = "Layer", Status = ViewModel.CloudProtectionText, StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Sample Submission", Category = "Layer", Status = ViewModel.SampleSubmissionText, StatusKind = "info", AccentKey = "InfoBrush" },
                    new EngineTool { Name = "Behavior Monitor", Category = "Layer", Status = ViewModel.BehaviorMonitorText, StatusKind = "info", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Network Protection", Category = "Layer", Status = ViewModel.NetworkProtectionText, StatusKind = "info", AccentKey = "MajorBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Protection refresh failed: " + ex.Message); }
    }
}
