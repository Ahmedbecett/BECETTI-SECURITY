using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class GamePerformanceModePage : Page
{
    public GamePerformanceModeViewModel ViewModel { get; }

    public GamePerformanceModePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<GamePerformanceModeViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        ViewModel.Deactivate();
        base.OnNavigatedFrom(e);
    }


    /// <summary>Game mode engine: real toggle/quiet-mode state.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Game Performance Mode — Live Engine",
                Subtitle = "Mode state computed from the real toggle and fullscreen detection only.",
                BadgeText = ViewModel.IsActive ? "Active" : "Inactive",
                Kpis = new[]
                {
                    new EngineKpi { Label = "MODE", Value = ViewModel.IsActive ? "ACTIVE" : "OFF", AccentKey = ViewModel.IsActive ? "AccentGreenBrush" : "TextMutedBrush" },
                    new EngineKpi { Label = "QUIET MODE", Value = ViewModel.FullscreenQuietModeEnabled ? "Enabled" : "Disabled", AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "FULLSCREEN APP", Value = ViewModel.IsFullscreenAppActive ? "Detected" : "None", AccentKey = ViewModel.IsFullscreenAppActive ? "WarningBrush" : "AccentGreenBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] GameMode refresh failed: " + ex.Message); }
    }
}
