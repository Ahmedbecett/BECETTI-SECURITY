using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class IncidentCorrelationPage : Page
{
    public IncidentCorrelationViewModel ViewModel { get; }

    public IncidentCorrelationPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<IncidentCorrelationViewModel>();
        DataContext = ViewModel;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.RefreshAsync();
    }
}
