using System.Collections.Specialized;
using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace Becetti.Security.App.Views;

/// <summary>
/// Shared chat surface hosted by both the embedded page and the floating
/// support window. Both resolve the same singleton SupportAssistantViewModel.
/// </summary>
public sealed partial class SupportAssistantView : UserControl
{
    public SupportAssistantViewModel ViewModel { get; }

    public SupportAssistantView()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<SupportAssistantViewModel>();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        ViewModel.Messages.CollectionChanged -= OnMessagesChanged;
        ViewModel.Messages.CollectionChanged += OnMessagesChanged;
        ScrollToLatest();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        // The singleton VM outlives this visual surface; avoid retaining a
        // closed popup/page through a collection event subscription.
        ViewModel.Messages.CollectionChanged -= OnMessagesChanged;
    }

    private void OnMessagesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        DispatcherQueue?.TryEnqueue(ScrollToLatest);
    }

    private void ScrollToLatest()
    {
        ChatScroller.UpdateLayout();
        ChatScroller.ChangeView(null, ChatScroller.ScrollableHeight, null, disableAnimation: false);
    }

    private void InputBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            if (ViewModel.SendCommand.CanExecute(null))
                ViewModel.SendCommand.Execute(null);
        }
    }
}
