using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class AutonomousDefensePage : Page
{
    public AutonomousDefenseViewModel ViewModel { get; }

    public AutonomousDefensePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<AutonomousDefenseViewModel>();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }

    private void BehaviorSampleBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        // Any key press contributes one inter-key interval to the rhythm buffer.
        ViewModel.RecordTypingKey();
    }

    private void MeshToggle_Toggled(object sender, RoutedEventArgs e)
    {
        // Start/stop the socket through the command (IsOn already bound TwoWay).
        if (sender is ToggleSwitch)
            ViewModel.MeshToggleCommand.Execute(null);
    }
}
