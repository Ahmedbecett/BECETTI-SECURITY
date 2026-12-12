using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class UpdatesPage : Page
{
    public UpdatesViewModel ViewModel { get; }

    public UpdatesPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<UpdatesViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadSignaturesAsync();
    }


    /// <summary>Updates engine: real update-source status.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Updates — Live Engine",
                Subtitle = "Update status read from the real app/Defender/Store sources only.",
                BadgeText = ViewModel.SignatureText,
                Kpis = new[]
                {
                    new EngineKpi { Label = "APP UPDATES", Value = string.IsNullOrEmpty(ViewModel.AppUpdateText) ? "N/A" : ViewModel.AppUpdateText, AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "SIGNATURES", Value = string.IsNullOrEmpty(ViewModel.SignatureText) ? "N/A" : ViewModel.SignatureText, AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "STORE", Value = string.IsNullOrEmpty(ViewModel.StoreText) ? "N/A" : ViewModel.StoreText, AccentKey = "PrimaryBlueBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "App Updater", Category = "Source", Status = string.IsNullOrEmpty(ViewModel.AppUpdateText) ? "N/A" : "Checked", StatusKind = "ok", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Defender Signatures", Category = "Source", Status = string.IsNullOrEmpty(ViewModel.SignatureText) ? "N/A" : "Checked", StatusKind = "ok", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Microsoft Store", Category = "Source", Status = string.IsNullOrEmpty(ViewModel.StoreText) ? "N/A" : "Checked", StatusKind = "ok", AccentKey = "PrimaryBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Updates refresh failed: " + ex.Message); }
    }
}
