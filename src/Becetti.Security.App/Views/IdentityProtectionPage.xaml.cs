using Becetti.Security.App.ViewModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Becetti.Security.App.Views;

public sealed partial class IdentityProtectionPage : Page
{
    public IdentityProtectionViewModel ViewModel { get; }

    public IdentityProtectionPage()
    {
        InitializeComponent();
        ViewModel = App.Services.GetRequiredService<IdentityProtectionViewModel>();

        Loaded += (_, _) => RefreshEnginePanel();
        ViewModel.PropertyChanged += (_, _) => DispatcherQueue.TryEnqueue(RefreshEnginePanel);
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await ViewModel.LoadAsync();
    }


    /// <summary>Identity engine: TPM/SecureBoot/CredentialGuard/BitLocker posture (real).</summary>
    private void RefreshEnginePanel()
    {
        try
        {
            int pillarsOn = (ViewModel.Tpm.Ready ? 1 : 0) + (ViewModel.SecureBoot.Enabled ? 1 : 0) + (ViewModel.CredentialGuard.Running ? 1 : 0) + (ViewModel.DiskEncryption.IsProtected ? 1 : 0);
            EnginePanel.Apply(new FeatureEngineModel
            {
                Title = "Identity Protection — Live Engine",
                Subtitle = "Hardware identity posture read from TPM, Secure Boot, Credential Guard and BitLocker APIs only.",
                BadgeText = $"Pillars {pillarsOn}/4 active",
                Kpis = new[]
                {
                    new EngineKpi { Label = "TPM READY", Value = ViewModel.Tpm.Ready ? "Yes" : "No", AccentKey = ViewModel.Tpm.Ready ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "SECURE BOOT", Value = ViewModel.SecureBoot.Enabled ? "Enabled" : "Disabled", AccentKey = ViewModel.SecureBoot.Enabled ? "AccentGreenBrush" : "CriticalBrush" },
                    new EngineKpi { Label = "CREDENTIAL GUARD", Value = ViewModel.CredentialGuard.Running ? "Running" : "Off", AccentKey = ViewModel.CredentialGuard.Running ? "AccentGreenBrush" : "WarningBrush" },
                    new EngineKpi { Label = "DISK ENCRYPTION", Value = ViewModel.DiskEncryption.IsProtected ? "Protected" : ViewModel.DiskEncryption.ProtectionStatus ?? "N/A", AccentKey = ViewModel.DiskEncryption.IsProtected ? "AccentGreenBrush" : "WarningBrush" },
                },
                Tools = new[]
                {
                    new EngineTool { Name = "TPM", Category = "Hardware", Status = ViewModel.Tpm.Present ? (ViewModel.Tpm.ManufacturerVersion ?? "Present") : "Not present", StatusKind = ViewModel.Tpm.Ready ? "ok" : "warn", AccentKey = "AccentGreenBrush" },
                    new EngineTool { Name = "Secure Boot", Category = "Firmware", Status = ViewModel.SecureBoot.Enabled ? "Enabled" : "Disabled", StatusKind = ViewModel.SecureBoot.Enabled ? "ok" : "warn", AccentKey = "ElectricBlueBrush" },
                    new EngineTool { Name = "Credential Guard", Category = "Isolation", Status = ViewModel.CredentialGuard.Running ? "Running" : "Stopped", StatusKind = ViewModel.CredentialGuard.Running ? "ok" : "warn", AccentKey = "PrimaryBlueBrush" },
                    new EngineTool { Name = "Disk Encryption", Category = "BitLocker", Status = ViewModel.DiskEncryption.ProtectionStatus ?? "N/A", StatusKind = ViewModel.DiskEncryption.IsProtected ? "ok" : "warn", AccentKey = "WarningBrush" },
                },
                Score = new EngineScore
                {
                    Label = "Identity Posture",
                    ValueText = (pillarsOn * 25).ToString(),
                    MaxText = "/ 100",
                    Ratio = pillarsOn / 4.0,
                    InsightText = "Computed as active pillars ÷ 4 × 100 (TPM ready, Secure Boot, Credential Guard, disk encryption). Recommendations only — not proof of security.",
                    ActionText = pillarsOn < 4 ? "Review inactive pillars" : string.Empty,
                },
            });
        }
        catch (Exception ex) { System.Diagnostics.Debug.WriteLine("[EnginePanel] Identity refresh failed: " + ex.Message); }
    }
}
