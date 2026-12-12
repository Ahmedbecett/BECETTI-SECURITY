using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class WifiSecurityPage : Page
{
    public WifiSecurityViewModel ViewModel { get; }

    public WifiSecurityPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<WifiSecurityViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Wi-Fi engine: real connection security posture.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var info = ViewModel.Info;
            double signal = (info.SignalPercent ?? 0) / 100.0;
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Wi-Fi Security — Live Engine",
                Subtitle = "Connection security read from the Windows WLAN API only (approximate values with their real source).",
                BadgeText = info.Connected ? info.Ssid : "Not connected",
                Kpis = new[]
                {
                    new EngineKpi { Label = "CONNECTED", Value = info.Connected ? "Yes" : "No", AccentKey = info.Connected ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "SIGNAL", Value = info.SignalPercent is null ? "N/A" : info.SignalPercent + "%", AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "STRONG SECURITY", Value = info.IsStronglySecured is null ? "N/A" : info.IsStronglySecured.Value ? "Yes" : "No", AccentKey = info.IsStronglySecured == true ? "AccentGreenBrush" : "WarningBrush" },
                },
                Gauges = info.SignalPercent is null ? Array.Empty<EngineGaugeColumn>() : new[]
                {
                    new EngineGaugeColumn { Label = "Signal", ValueText = info.SignalPercent + "%", Ratio = signal, BrushKey = signal >= 0.5 ? "AccentGreenBrush" : "WarningBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "Authentication", Category = "WLAN", Status = info.AuthenticationType ?? "N/A", StatusKind = "info", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Cipher", Category = "WLAN", Status = info.CipherType ?? "N/A", StatusKind = "info", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "ARP/Gateway Guard", Category = "MITM", Status = "See Proactive Defense", StatusKind = "info", AccentKey = "WarningBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Wifi refresh failed: " + ex.Message); }
    }
}
