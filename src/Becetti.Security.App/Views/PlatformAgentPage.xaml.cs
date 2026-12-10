using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

/// <summary>
/// SOC platform connection page.
///
/// The page existed as a ViewModel with no view and no navigation entry, which
/// meant enrollment could not be performed from the app at all — the agent
/// runner would start, find no agent key, and silently report nothing. Wiring it
/// up is the difference between "the agent supports enrollment" and "a user can
/// enroll".
/// </summary>
public sealed partial class PlatformAgentPage : Page
{
    public PlatformAgentViewModel ViewModel { get; }

    public PlatformAgentPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<PlatformAgentViewModel>();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);

        // Re-read from the agent rather than trusting values from the last time
        // the page was open: enrollment, consent and queue depth all change while
        // the user is elsewhere in the app.
        ViewModel.Refresh();
    }
}
