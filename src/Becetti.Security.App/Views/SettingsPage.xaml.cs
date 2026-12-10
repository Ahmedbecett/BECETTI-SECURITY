using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class SettingsPage : Page
{
    public SettingsViewModel ViewModel { get; }

    public SettingsPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<SettingsViewModel>();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.InitializeAsync();
    }

    private void VirusTotalApiKeyBox_PasswordChanged(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (sender is PasswordBox box)
            ViewModel.VirusTotalApiKey = box.Password;
    }

    private async void SaveVirusTotalApiKey_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        await ViewModel.SaveVirusTotalApiKeyAsync();
        if (!ViewModel.HasError)
            VirusTotalApiKeyBox.Password = string.Empty;
    }

    private async void ClearVirusTotalApiKey_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        await ViewModel.ClearVirusTotalApiKeyAsync();
        if (!ViewModel.HasError)
            VirusTotalApiKeyBox.Password = string.Empty;
    }

    private void AppLockPinBox_PasswordChanged(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (sender is PasswordBox pb)
            ViewModel.NewAppLockPin = pb.Password;
    }

    private void RelaunchOnboarding_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        App.MainWindow?.ShowOnboardingWizard();
    }
}
