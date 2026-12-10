using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class UsbProtectionPage : Page
{
    public UsbProtectionViewModel ViewModel { get; }

    public UsbProtectionPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<UsbProtectionViewModel>();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    /// <summary>Runs an explicit Microsoft Defender custom scan on the selected connected drive.</summary>
    private async void ScanSelectedDrive_Click(object sender, RoutedEventArgs e)
    {
        await ViewModel.ScanSelectedDriveWithDefenderAsync();
    }
}
