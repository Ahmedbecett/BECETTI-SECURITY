using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class AntiInfostealerPage : Page
{
    public AntiInfostealerViewModel ViewModel { get; }

    public AntiInfostealerPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<AntiInfostealerViewModel>();
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.RefreshAsync();
    }

    private async void RemoveWhitelist_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string name)
            await ViewModel.RemoveWhitelistAsync(name);
    }
}
