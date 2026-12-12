using System.Collections.Specialized;
using System.ComponentModel;
using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Navigation;
using Windows.System;

namespace Becetti.Security.App.Views;

public sealed partial class BecettiAiPage : Page
{
    public BecettiAiViewModel ViewModel { get; }

    public BecettiAiPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<BecettiAiViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);

        Loaded += OnPageLoaded;
        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        ViewModel.Messages.CollectionChanged += OnMessagesChanged;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);

        if (e.Parameter is string seedText && !string.IsNullOrWhiteSpace(seedText))
        {
            ViewModel.SeedInput(seedText);
            if (seedText.StartsWith("Analyze ", StringComparison.OrdinalIgnoreCase) && ViewModel.SendCommand.CanExecute(null))
                ViewModel.SendCommand.Execute(null);
        }

        var localization = App.Services.GetRequiredService<LocalizationService>();
        var (welcomeText, languageTag) = localization.Current switch
        {
            AppLanguage.Arabic => ("مرحباً، أنت بأمان.", "ar-SA"),
            AppLanguage.French => ("Bienvenue, vous êtes en sécurité.", "fr-FR"),
            _ => ("Welcome, you are safe.", "en-US")
        };

        await ViewModel.PlayWelcomeIfEmptyAsync(welcomeText, languageTag);
    }

    private void InputBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter && ViewModel.SendCommand.CanExecute(null))
        {
            e.Handled = true;
            ViewModel.SendCommand.Execute(null);
        }
    }

    private void OnMessagesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        DispatcherQueue?.TryEnqueue(() =>
        {
            ChatScroller.UpdateLayout();
            ChatScroller.ChangeView(null, ChatScroller.ScrollableHeight, null, disableAnimation: false);
        });
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        if (Resources.TryGetValue("RobotEntranceStoryboard", out var entrance) && entrance is Storyboard storyboard)
            storyboard.Begin();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(BecettiAiViewModel.IsSpeaking))
            return;

        if (Resources.TryGetValue("RobotTalkingStoryboard", out var talking) && talking is Storyboard storyboard)
        {
            if (ViewModel.IsSpeaking)
                storyboard.Begin();
            else
                storyboard.Stop();
        }
    }


    /// <summary>AI engine: real conversation activity analytics.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var messages = ViewModel.Messages.ToList();
            int user = messages.Count(m => m.IsFromUser);
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "BECETTI AI — Live Engine",
                Subtitle = "Conversation activity computed from the real chat session only. AI output is analytical recommendations, never proof.",
                BadgeText = $"Messages {messages.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "MESSAGES", Value = messages.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "USER / AI", Value = $"{user}/{messages.Count - user}", AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "VOICE", Value = ViewModel.VoiceRepliesEnabled ? "On" : "Off", AccentKey = "InfoBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Ai refresh failed: " + ex.Message); }
    }
}
