using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class EmergencyCenterPage : Page
{
    public EmergencyCenterViewModel ViewModel { get; }

    public EmergencyCenterPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<EmergencyCenterViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private void OpenThreats_Click(object sender, RoutedEventArgs e)
    {
        Frame.Navigate(typeof(ThreatsPage), null, new EntranceNavigationTransitionInfo());
    }

    private void AskBecettiAi_Click(object sender, RoutedEventArgs e)
    {
        Frame.Navigate(typeof(BecettiAiPage), null, new EntranceNavigationTransitionInfo());
    }


    /// <summary>Emergency engine: real isolation/threat posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Emergency Center — Live Engine",
                Subtitle = "Isolation and threat posture computed from the real emergency state only.",
                BadgeText = ViewModel.IsAtRisk ? "AT RISK" : ViewModel.ProtectionHeadline,
                Kpis = new[]
                {
                    new EngineKpi { Label = "NETWORK", Value = ViewModel.IsNetworkIsolated ? "ISOLATED" : "Connected", AccentKey = ViewModel.IsNetworkIsolated ? "WarningBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "THREAT COUNT", Value = ViewModel.ThreatCount.ToString(), AccentKey = ViewModel.ThreatCount > 0 ? "CriticalBrush" : "AccentGreenBrush" },
                    new EngineKpi { Label = "AT RISK", Value = ViewModel.IsAtRisk ? "YES" : "No", AccentKey = ViewModel.IsAtRisk ? "CriticalBrush" : "AccentGreenBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Network Isolation", Category = "Response", Status = ViewModel.IsolationStatusText, StatusKind = ViewModel.IsNetworkIsolated ? "warn" : "ok", AccentKey = "WarningBrush" },
                    new EngineTool { Name = "Diagnostic Summary", Category = "Triage", Status = ViewModel.HasDiagnosticSummary ? "Generated" : "Not generated", StatusKind = ViewModel.HasDiagnosticSummary ? "ok" : "off", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Forensic Bundle", Category = "Evidence", Status = "Available", StatusKind = "ok", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Emergency refresh failed: " + ex.Message); }
    }
}
