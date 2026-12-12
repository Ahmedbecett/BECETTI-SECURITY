using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;

namespace Becetti.Security.App.Views;

public sealed partial class DomainHostingPage : Page
{
    public DomainHostingViewModel ViewModel { get; }

    public DomainHostingPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<DomainHostingViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
        DataContext = ViewModel;
    }


    /// <summary>Domain/hosting engine: DNS, header, blacklist and port analytics (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            var dns = ViewModel.DnsRecords.ToList();
            var headers = ViewModel.SecurityHeaders.ToList();
            var dnsbl = ViewModel.DnsblResults.ToList();
            var ports = ViewModel.PortProbes.ToList();
            int headersPresent = headers.Count(h => h.Present);
            int listed = dnsbl.Count(d => d.IsListed);
            int openPorts = ports.Count(p => p.IsOpen);
            int propagationOk = ViewModel.PropagationChecks.Count(p => p.Succeeded);

            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Domain & Hosting — Live Engine",
                Subtitle = "DNS, security-header, blacklist and port analytics computed from the real domain audit only.",
                BadgeText = $"Checks {dns.Count + headers.Count + dnsbl.Count + ports.Count}",
                Pills = new[]
                {
                    new EnginePill { Label = "DNS Records", Count = dns.Count.ToString(), Selected = true, AccentKey = "ElectricBlueBrush" },
                    new EnginePill { Label = "Headers Present", Count = $"{headersPresent}/{headers.Count}", AccentKey = "AccentGreenBrush" },
                    new EnginePill { Label = "DNSBL Listed", Count = listed.ToString(), AccentKey = "CriticalBrush" },
                    new EnginePill { Label = "Open Ports", Count = openPorts.ToString(), AccentKey = "WarningBrush" },
                },
                Kpis = new[]
                {
                    new EngineKpi { Label = "DNS RECORDS", Value = dns.Count.ToString(), AccentKey = "ElectricBlueBrush" },
                    new EngineKpi { Label = "SECURITY HEADERS", Value = $"{headersPresent}/{headers.Count}", AccentKey = "AccentGreenBrush" },
                    new EngineKpi { Label = "DNSBL LISTED", Value = listed.ToString(), AccentKey = "CriticalBrush" },
                    new EngineKpi { Label = "OPEN PORTS", Value = openPorts.ToString(), AccentKey = "WarningBrush" },
                    new EngineKpi { Label = "SUBDOMAINS", Value = ViewModel.Subdomains.Count.ToString(), AccentKey = "PrimaryBlueBrush" },
                    new EngineKpi { Label = "PROPAGATION OK", Value = $"{propagationOk}/{ViewModel.PropagationChecks.Count}", AccentKey = "InfoBrush" },
                },
                Feed = ports.Where(p => p.IsOpen).Take(4).Select(p => new EngineFeedItem { Title = "Port " + p.Port + " (" + p.ServiceName + ") open", Subtitle = p.ExposureNote, Badge = "Open", BadgeKind = "high", TimeText = string.Empty, IconGlyph = "\uE968" })
                    .Concat(dnsbl.Where(d => d.IsListed).Take(4).Select(d => new EngineFeedItem { Title = "Listed on " + d.BlacklistZone, Subtitle = d.ResponseCode, Badge = "Listed", BadgeKind = "critical", TimeText = string.Empty, IconGlyph = "\uE730" }))
                    .ToList(),
                Table = new EngineTable
                {
                    Headers = new[] { "Header", "Present", "Recommendation" },
                    Rows = headers.Take(12).Select(h => new EngineTableRow
                    {
                        Cells = new[] { h.HeaderName, h.Present ? "Yes" : "No", string.IsNullOrEmpty(h.Recommendation) ? "—" : h.Recommendation },
                        CellKinds = new string?[] { null, h.Present ? "ok" : "high", null },
                    }).ToList(),
                    EmptyText = "No Data — run the domain audit to collect real checks.",
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] DomainHosting refresh failed: " + ex.Message); }
    }
}
