using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;

namespace Becetti.Security.App.Views;

public sealed partial class KnowledgeBasePage : Page
{
    public KnowledgeBaseViewModel ViewModel { get; }

    public KnowledgeBasePage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<KnowledgeBaseViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }


    /// <summary>Knowledge engine: article analytics over the REAL article list.</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var articles = ViewModel.Articles.ToList();
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Knowledge Base — Live Engine",
                Subtitle = "Article inventory computed from the real knowledge base only.",
                BadgeText = $"Articles {articles.Count}",
                Kpis = new[]
                {
                    new EngineKpi { Label = "ARTICLES", Value = articles.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Knowledge refresh failed: " + ex.Message); }
    }
}
