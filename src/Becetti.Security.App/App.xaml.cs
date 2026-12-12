using Becetti.Security.App.ViewModels;
using Becetti.Security.Core.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI.Xaml;

namespace Becetti.Security.App;

/// <summary>
/// Application entry point. Wires up dependency injection, loads persisted
/// settings and restores the cloud session before showing the main window.
/// </summary>
public partial class App : Application
{
    public static IServiceProvider Services { get; private set; } = null!;

    public static MainWindow? MainWindow { get; private set; }

    private Window? _window;

    public App()
    {
        InitializeComponent();
        UnhandledException += OnAppUnhandledException;
    }

    private void OnAppUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        LogSwallowed("AppUnhandledException", e.Exception ?? new Exception(e.Message ?? "Unexpected UI exception"));

        // Keep the security dashboard alive on recoverable UI exceptions
        e.Handled = true;
    }

    /// <summary>
    /// 1.2.0: records an exception that a UI path chose to swallow instead of
    /// letting it vanish silently — Debug output plus a best-effort entry in the
    /// local security history. Never throws (it runs inside catch blocks).
    /// </summary>
    internal static void LogSwallowed(string context, Exception ex)
    {
        try
        {
            System.Diagnostics.Debug.WriteLine($"[BECETTI swallowed] {context}: {ex}");
            var events = Services?.GetService<IEventLogService>();
            if (events is not null)
                _ = events.RecordAsync(context, ex.Message, false);
        }
        catch
        {
            // Logging must never turn a handled exception into a crash.
        }
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            await InitializeAndLaunchAsync();
        }
        catch (Exception ex)
        {
            // A silent launch failure is indistinguishable from "the app does not
            // work": the process starts, no window ever appears, and the user has
            // nothing to report. Write a crash log first (so a support report can
            // name the fault), then show the failure in a Win32 message box that
            // works even when the WinUI window itself never came up.
            System.Diagnostics.Debug.WriteLine($"[BECETTI LaunchError] {ex}");
            var logPath = WriteLaunchCrashLog(ex);
            ShowLaunchFailureDialog(ex, logPath);
        }
    }

    /// <summary>
    /// Writes the full startup exception to %LOCALAPPDATA%\BecettiSecurity\logs
    /// (or %TEMP% when even that is unavailable) and returns the file path.
    /// Never throws.
    /// </summary>
    private static string WriteLaunchCrashLog(Exception ex)
    {
        try
        {
            var dir = System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "BecettiSecurity", "logs");
            try { System.IO.Directory.CreateDirectory(dir); }
            catch { dir = System.IO.Path.GetTempPath(); }
            var path = System.IO.Path.Combine(dir, $"launch-error-{DateTime.UtcNow:yyyyMMdd-HHmmss}.txt");
            System.IO.File.WriteAllText(path,
                $"BECETTI SECURITY startup failure{Environment.NewLine}" +
                $"UTC: {DateTime.UtcNow:O}{Environment.NewLine}" +
                $"Version: {typeof(App).Assembly.GetName().Version}{Environment.NewLine}" +
                $"OS: {Environment.OSVersion}{Environment.NewLine}{Environment.NewLine}" +
                ex);
            return path;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static void ShowLaunchFailureDialog(Exception ex, string logPath)
    {
        try
        {
            var text =
                "BECETTI SECURITY could not start.\n\n" +
                $"Reason: {ex.GetBaseException().Message}\n\n" +
                (string.IsNullOrEmpty(logPath)
                    ? "The crash log could not be written."
                    : $"Full crash log:\n{logPath}\n\nPlease send this file with your bug report.");
            _ = MessageBoxW(IntPtr.Zero, text, "BECETTI SECURITY - startup failure", 0x10 /* MB_ICONERROR */);
        }
        catch
        {
            // Nothing more can be done; the crash log already exists.
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    private async Task InitializeAndLaunchAsync()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ISettingsService, SettingsService>();
        services.AddSingleton<ITokenStore, TokenStore>();
        services.AddSingleton<ISecretStore, SecretStore>();
        services.AddSingleton<IUserSecretStore, DpapiUserSecretStore>();
        services.AddSingleton<IDefenderService, DefenderService>();
        services.AddSingleton<ISystemInfoService, SystemInfoService>();
        services.AddSingleton<IPcHealthService, PcHealthService>();
        services.AddSingleton<IStartupManagerService, StartupManagerService>();
        services.AddSingleton<ISoftwareManagerService, SoftwareManagerService>();
        services.AddSingleton<IDriverMonitorService, DriverMonitorService>();
        services.AddSingleton<IUsbProtectionService, UsbProtectionService>();
        services.AddSingleton<INetworkMonitorService, NetworkMonitorService>();
        services.AddSingleton<IPlatformSecurityService, PlatformSecurityService>();
        services.AddSingleton<IVulnerabilityAdvisorService, VulnerabilityAdvisorService>();
        services.AddSingleton<IBrowserSecurityService, BrowserSecurityService>();
        services.AddSingleton<ISecurityReportService, SecurityReportService>();
        services.AddSingleton<ICloudSyncService, CloudSyncService>();
        services.AddSingleton<IScheduledScanService, ScheduledScanService>();
        services.AddSingleton<IBackupAdvisorService, BackupAdvisorService>();
        services.AddSingleton<IWifiSecurityService, WifiSecurityService>();
        services.AddSingleton<IKnowledgeBaseService, KnowledgeBaseService>();
        services.AddSingleton<IEventLogService, EventLogService>();
        services.AddSingleton<IThreatIntelHistoryService, ThreatIntelHistoryService>();
        services.AddSingleton<IDataBreachHistoryService, DataBreachHistoryService>();
        services.AddSingleton<IIpReputationHistoryService, IpReputationHistoryService>();
        services.AddSingleton<IFileShredderService, FileShredderService>();
        services.AddSingleton<ISecureVaultService, SecureVaultService>();
        services.AddSingleton<IParentalControlService, ParentalControlService>();
        services.AddSingleton<IGamePerformanceModeService, GamePerformanceModeService>();
        services.AddSingleton<IFullscreenActivityMonitorService, FullscreenActivityMonitorService>();
        services.AddSingleton<IQuarantineService, QuarantineService>();
        services.AddSingleton<IFileForensicsService, FileForensicsService>();
        services.AddSingleton<IRealTimeYaraGuardService, RealTimeYaraGuardService>();
        services.AddSingleton<IRansomwareCanaryService, RansomwareCanaryService>();
        services.AddSingleton<IBreachWatchService, BreachWatchService>();
        services.AddSingleton<ISelfHealingService, SelfHealingService>();
        services.AddSingleton<IBehavioralBiometricsService, BehavioralBiometricsService>();
        services.AddSingleton<ITpmBindingService, TpmBindingService>();
        services.AddSingleton<IIncidentResponseService, IncidentResponseService>();
        services.AddSingleton<IThreatGossipService, ThreatGossipService>();
        services.AddSingleton<IClipboardGuardService, ClipboardGuardService>();
        services.AddSingleton<IUsbAutoScanService, UsbAutoScanService>();
        services.AddSingleton<IScheduledYaraUpdateService, ScheduledYaraUpdateService>();
        services.AddSingleton<IExplorerContextMenuService, ExplorerContextMenuService>();
        services.AddSingleton<IPerAppFirewallService, PerAppFirewallService>();
        services.AddSingleton<IPersistenceHunterService, PersistenceHunterService>();
        services.AddSingleton<IHostsDnsGuardService, HostsDnsGuardService>();
        services.AddSingleton<ICameraMicAuditorService, CameraMicAuditorService>();
        services.AddSingleton<IScriptCommandAuditorService, ScriptCommandAuditorService>();
        services.AddSingleton<IUrlPhishingInspectorService, UrlPhishingInspectorService>();
        services.AddSingleton<INetworkKillSwitchService, NetworkKillSwitchService>();
        services.AddSingleton<IIncidentEvidenceService, IncidentEvidenceService>();
        services.AddSingleton<IFileIntegrityMonitorService, FileIntegrityMonitorService>();
        services.AddSingleton<IWindowsHardeningService, WindowsHardeningService>();
        services.AddSingleton<IBrowserExtensionAuditorService, BrowserExtensionAuditorService>();
        services.AddSingleton<ISoftwareUpdateAuditorService, SoftwareUpdateAuditorService>();
        services.AddSingleton<IWifiArpGuardService, WifiArpGuardService>();
        services.AddSingleton<IProcessDllInspectorService, ProcessDllInspectorService>();
        services.AddSingleton<ISecureShredderService, SecureShredderService>();
        services.AddSingleton<IScanSchedulerService, ScanSchedulerService>();
        services.AddSingleton<IExecutiveHtmlReportService, ExecutiveHtmlReportService>();
        services.AddSingleton<IAppLockService, AppLockService>();
        services.AddSingleton<IWindowsPrivacyHardenerService, WindowsPrivacyHardenerService>();
        // 12-Module Enterprise Mega-Suite Core Services
        services.AddSingleton<ILocalSiemService, LocalSiemService>();
        services.AddSingleton<IEtwMonitoringService, EtwMonitoringService>();
        services.AddSingleton<ILanDiscoveryService, LanDiscoveryService>();
        services.AddSingleton<IPrivacyCleanerService, PrivacyCleanerService>();
        services.AddSingleton<ISoarPlaybookService, SoarPlaybookService>();
        services.AddSingleton<IRootCertAuditorService, RootCertAuditorService>();
        services.AddSingleton<IVaultProService, VaultProService>();
        services.AddSingleton<IEmailForensicsService, EmailForensicsService>();
        services.AddSingleton<IProcessTreeHunterService, ProcessTreeHunterService>();
        services.AddSingleton<ISigmaRuleScannerService, SigmaRuleScannerService>();
        services.AddSingleton<INetworkDnsMonitorService, NetworkDnsMonitorService>();
        services.AddSingleton<IFleetDashboardService, FleetDashboardService>();
        services.AddSingleton<IComplianceCenterService, ComplianceCenterService>();
        services.AddSingleton<IWindowsSandboxService, WindowsSandboxService>();
        services.AddSingleton<IAmsiScanService, AmsiScanService>();
        services.AddSingleton<IUnbackedMemoryHunterService, UnbackedMemoryHunterService>();
        services.AddSingleton<ISyslogExportService, SyslogExportService>();
        services.AddSingleton<IProcessThreatWatchService, ProcessThreatWatchService>();
        services.AddSingleton<ISocAnalyticsService, SocAnalyticsService>();
        services.AddSingleton<IAntiInfostealerService, AntiInfostealerService>();
        services.AddSingleton<IIncidentCorrelationService, IncidentCorrelationService>();
        services.AddSingleton<Services.IAiTriageNavigator, Services.AiTriageNavigator>();
        services.AddSingleton<LocalizationService>();
        services.AddSingleton<Services.ThemeService>();
        services.AddSingleton<Services.SystemTrayService>();
        services.AddSingleton<Services.SoundService>();
        services.AddSingleton<Services.SpeechService>();
        services.AddSingleton<Services.NotificationService>();
        // Real-device testing surfaced timeouts reaching the BECETTI AI backend on a
        // machine where a normal browser worked fine. HttpClient's default SocketsHttpHandler
        // has no explicit connect timeout, so when a restrictive firewall/antivirus or a flaky
        // network silently drops the TCP/TLS handshake instead of refusing it outright, the
        // whole request can sit doing nothing until the much longer per-request timeout below
        // finally gives up. An explicit, shorter ConnectTimeout makes that specific failure
        // mode fail fast with a clear, distinguishable error instead of a long silent hang.
        static SocketsHttpHandler NetworkResilientHandler() => new()
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };

        // Control-plane agent (enterprise / MSP edition): enrollment, central policy,
        // signed remote commands, telemetry and posture upload.
        services.AddSingleton<IAgentSessionStore, DpapiAgentSessionStore>();
        services.AddHttpClient<IControlPlaneClient, ControlPlaneClient>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddSingleton<AgentTelemetryQueue>();
        services.AddSingleton<AgentPolicyApplier>();
        services.AddSingleton<IAgentPostureCollector, WindowsAgentPostureCollector>();
        services.AddSingleton<IAgentCommandActions, WindowsAgentCommandActions>();
        services.AddSingleton<AgentCommandExecutor>();
        services.AddSingleton<IAgentInventoryCollector, WindowsAgentInventoryCollector>();
        services.AddSingleton<ControlPlaneAgentService>();
        services.AddSingleton<DlpPolicyState>();
        services.AddSingleton<DlpClipboardInspector>();
        services.AddSingleton<IAgentPluginService, AgentPluginService>();
        services.AddSingleton<AgentBrandingState>();

        services.AddHttpClient<ICloudService, CloudService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IPlatformAgentService, PlatformAgentService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        // One live event stream for the process. Registered as a singleton so the
        // agent loop and any page that displays channel status observe the same
        // subscription rather than each creating an OS watcher.
        services.AddSingleton<IEventStreamService, EventStreamService>();
        services.AddSingleton<PlatformAgentRunner>();
        services.AddHttpClient<IBecettiAiService, BecettiAiService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<ISupportTicketService, SupportTicketService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IYaraEngineService, YaraEngineService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IThreatIntelligenceService, ThreatIntelligenceService>()
            .ConfigurePrimaryHttpMessageHandler(() =>
            {
                var handler = NetworkResilientHandler();
                // Do not let HttpClient automatically carry the personal API-key header
                // across a redirect, especially HTTPS -> HTTP or to an untrusted host.
                handler.AllowAutoRedirect = false;
                return handler;
            });
        services.AddHttpClient<IDataBreachService, DataBreachService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IIpReputationService, IpReputationService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IPasswordBreachService, PasswordBreachService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IThreatFeedService, ThreatFeedService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IThreatIntelLookupService, ThreatIntelLookupService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IOutboundRadarService, OutboundRadarService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IAppUpdaterService, AppUpdaterService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IMultiEngineAvService, MultiEngineAvService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);
        services.AddHttpClient<IDomainHostingIntelService, DomainHostingIntelService>().ConfigurePrimaryHttpMessageHandler(NetworkResilientHandler);

        services.AddTransient<DashboardViewModel>();
        services.AddTransient<ScanViewModel>();
        services.AddTransient<YaraScannerViewModel>();
        services.AddTransient<MultiEngineAvViewModel>();
        services.AddTransient<DomainHostingViewModel>();
        services.AddTransient<AdvancedDefenseViewModel>();
        services.AddTransient<EdrCenterViewModel>();
        services.AddTransient<ProactiveDefenseViewModel>();
        services.AddTransient<GlobalIntelViewModel>();
        services.AddTransient<SocOperationsViewModel>();
        services.AddTransient<InfrastructureComplianceViewModel>();
        services.AddTransient<ProtectionViewModel>();
        services.AddTransient<CloudViewModel>();
        services.AddTransient<PlatformAgentViewModel>();
        services.AddTransient<ThreatsViewModel>();
        services.AddTransient<PrivacyViewModel>();
        services.AddTransient<HistoryViewModel>();
        services.AddTransient<UpdatesViewModel>();
        services.AddTransient<SettingsViewModel>();
        services.AddTransient<AboutViewModel>();
        services.AddTransient<BecettiAiViewModel>();
        services.AddSingleton<SupportAssistantViewModel>();
        services.AddTransient<ContactViewModel>();
        services.AddTransient<RansomwareViewModel>();
        services.AddTransient<PcHealthViewModel>();
        services.AddTransient<StartupManagerViewModel>();
        services.AddTransient<SoftwareManagerViewModel>();
        services.AddTransient<DriverMonitorViewModel>();
        services.AddTransient<EmergencyCenterViewModel>();
        services.AddTransient<UsbProtectionViewModel>();
        services.AddTransient<NetworkMonitorViewModel>();
        services.AddTransient<VulnerabilityAdvisorViewModel>();
        services.AddTransient<BrowserSecurityViewModel>();
        services.AddTransient<SecurityReportsViewModel>();
        services.AddTransient<IdentityProtectionViewModel>();
        services.AddTransient<CloudSyncViewModel>();
        services.AddTransient<ScheduledScanViewModel>();
        services.AddTransient<BackupAdvisorViewModel>();
        services.AddTransient<WifiSecurityViewModel>();
        services.AddTransient<KnowledgeBaseViewModel>();
        services.AddTransient<ThreatIntelligenceViewModel>();
        services.AddTransient<DataBreachViewModel>();
        services.AddTransient<AutonomousDefenseViewModel>();
        services.AddTransient<IpReputationViewModel>();
        services.AddTransient<FileShredderViewModel>();
        services.AddTransient<SecureVaultViewModel>();
        services.AddTransient<ParentalControlViewModel>();
        services.AddTransient<GamePerformanceModeViewModel>();
        services.AddTransient<PowerShellConsoleViewModel>();
        services.AddTransient<EnterpriseLabViewModel>();
        services.AddTransient<SocAnalyticsViewModel>();
        services.AddTransient<AntiInfostealerViewModel>();
        services.AddTransient<ThreatIntelLookupViewModel>();
        services.AddTransient<IncidentCorrelationViewModel>();

        Services = services.BuildServiceProvider();

        var settings = Services.GetRequiredService<ISettingsService>();
        await settings.LoadAsync();

        // Apply the persisted UI language before any window/resw lookup happens,
        // and synchronize our live LocalizationService catalog with the loaded setting.
        ApplyLanguageOverride(settings.Current.Language);
        Services.GetRequiredService<LocalizationService>().SyncFromSettings();

        // Apply the persisted Obsidian/Light theme before any window paints.
        Services.GetRequiredService<Services.ThemeService>().SyncFromSettings();

        var cloud = Services.GetRequiredService<ICloudService>();
        if (cloud is CloudService concreteCloud)
            await concreteCloud.RestoreSessionAsync();

        // "--enroll <server-url> <tenant-token>": machine enrollment driven by a deployment
        // script (Intune / GPO). The process exits with 0 on success and a non-zero code on
        // failure, and writes the outcome to enroll.log next to the settings.
        var commandLine = Environment.GetCommandLineArgs();
        var enrollIndex = Array.FindIndex(commandLine, a => string.Equals(a, "--enroll", StringComparison.OrdinalIgnoreCase));
        if (enrollIndex >= 0 && enrollIndex + 2 < commandLine.Length)
        {
            var exitCode = await EnrollFromCommandLineAsync(commandLine[enrollIndex + 1], commandLine[enrollIndex + 2]);
            Environment.Exit(exitCode);
            return;
        }

        var notifications = Services.GetRequiredService<Services.NotificationService>();
        notifications.Initialize();

        var mainWindow = new MainWindow();
        _window = mainWindow;
        MainWindow = mainWindow;
        mainWindow.Activate();

        // The organization's branding (title and title bar color) is applied when the agent
        // receives it; nothing is fetched when the endpoint is not enrolled.
        var brandingState = Services.GetRequiredService<AgentBrandingState>();
        brandingState.Changed += branding => mainWindow.DispatcherQueue.TryEnqueue(
            () => mainWindow.ApplyTenantBranding(branding.BrandName, branding.PrimaryColor));
        if (brandingState.Current is { } currentBranding)
            mainWindow.ApplyTenantBranding(currentBranding.BrandName, currentBranding.PrimaryColor);

        // MG Ads starts only after the first-run wizard has been completed.
        // A first-run user sees the onboarding flow, not an interstitial ad.
        if (settings.Current.OnboardingCompleted && settings.Current.AdsEnabled)
            _ = mainWindow.StartMgAdsAsync();

        WireAdvancedSecurityGuards(settings, notifications, mainWindow.DispatcherQueue);

        // Handle Windows Explorer Right-Click ("Scan with BECETTI YARA") launch argument
        var yaraScanArg = ExtractYaraScanArgument(Environment.GetCommandLineArgs());
        if (!string.IsNullOrWhiteSpace(yaraScanArg))
            mainWindow.NavigateTo("Yara", "AUTO:" + yaraScanArg);

        await StartControlPlaneAgentAsync();
    }

    private static CancellationTokenSource? _agentCancellation;

    /// <summary>
    /// Starts the control-plane agent when this endpoint is enrolled: one background loop that
    /// heartbeats, applies the central policy, executes signed commands and uploads telemetry
    /// and posture. Nothing runs - and nothing is uploaded - when the endpoint is not enrolled.
    /// </summary>
    private static async Task StartControlPlaneAgentAsync()
    {
        var client = Services.GetRequiredService<IControlPlaneClient>();
        if (client is ControlPlaneClient concrete)
            await concrete.LoadAsync();

        if (!client.IsEnrolled)
            return;

        var agent = Services.GetRequiredService<ControlPlaneAgentService>();
        WireAgentTelemetry(agent);
        _agentCancellation = new CancellationTokenSource();
        _ = agent.RunAsync(_agentCancellation.Token);
    }

    /// <summary>Feeds the agent with the detections the local guards already raise.</summary>
    private static void WireAgentTelemetry(ControlPlaneAgentService agent)
    {
        var folderGuard = Services.GetRequiredService<IRealTimeYaraGuardService>();
        folderGuard.ThreatDetected += (_, ev) => agent.Telemetry.Enqueue(new AgentTelemetryEvent
        {
            EventType = "yara.detection",
            Severity = "Critical",
            Title = "YARA detection: " + ev.MatchedRulesSummary,
            Detail = ev.FilePath + (ev.AutoQuarantined ? " (quarantined)" : string.Empty),
            OccurredAt = ev.Timestamp
        });

        var canary = Services.GetRequiredService<IRansomwareCanaryService>();
        canary.CanaryTripped += (_, alert) => agent.Telemetry.Enqueue(new AgentTelemetryEvent
        {
            EventType = "ransomware.canary",
            Severity = "Critical",
            Title = "Ransomware canary " + alert.ChangeType,
            Detail = alert.FilePath + " - " + alert.Details,
            OccurredAt = alert.DetectedAt
        });

        var clipboardGuard = Services.GetRequiredService<IClipboardGuardService>();
        clipboardGuard.HijackDetected += (_, alert) => agent.Telemetry.Enqueue(new AgentTelemetryEvent
        {
            EventType = "clipboard.hijack",
            Severity = "High",
            Title = "Clipboard hijack (" + alert.AssetType + ")",
            Detail = alert.Message,
            OccurredAt = alert.DetectedAt
        });

        var usbAutoScan = Services.GetRequiredService<IUsbAutoScanService>();
        usbAutoScan.UsbThreatDetected += (_, ev) => agent.Telemetry.Enqueue(new AgentTelemetryEvent
        {
            EventType = "usb.threat",
            Severity = "High",
            Title = "USB threat on " + ev.DriveRoot,
            Detail = ev.Summary,
            OccurredAt = ev.Timestamp
        });

        var hostsGuard = Services.GetRequiredService<IHostsDnsGuardService>();
        hostsGuard.HostsTampered += (_, alert) => agent.Telemetry.Enqueue(new AgentTelemetryEvent
        {
            EventType = "hosts.tampered",
            Severity = "High",
            Title = "Hosts file modified",
            Detail = alert.Message,
            Sha256 = alert.NewSha256,
            OccurredAt = alert.Timestamp
        });
    }

    /// <summary>Enrolls this machine with a tenant enrollment token and returns a process exit code.</summary>
    private static async Task<int> EnrollFromCommandLineAsync(string serverUrl, string enrollmentToken)
    {
        string outcome;
        try
        {
            var settings = Services.GetRequiredService<ISettingsService>();
            if (string.IsNullOrWhiteSpace(settings.Current.DeviceId))
            {
                settings.Current.DeviceId = Guid.NewGuid().ToString("N");
                await settings.SaveAsync();
            }

            var client = Services.GetRequiredService<IControlPlaneClient>();
            var result = await client.EnrollAsync(new AgentEnrollment
            {
                BaseUrl = serverUrl,
                EnrollmentToken = enrollmentToken,
                DeviceId = settings.Current.DeviceId,
                DeviceName = Environment.MachineName,
                Platform = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                AppVersion = typeof(App).Assembly.GetName().Version?.ToString(4) ?? "1.3.0.0"
            });

            outcome = result.Success
                ? $"ENROLLED organization={result.Value!.OrganizationName} device={result.Value.DeviceRecordId}"
                : $"FAILED {result.ErrorCode}: {result.Message}";
            await WriteEnrollmentLogAsync(settings.DataDirectory, outcome);
            Console.WriteLine(outcome);
            return result.Success ? 0 : 1;
        }
        catch (Exception ex)
        {
            outcome = "FAILED " + ex.Message;
            Console.WriteLine(outcome);
            return 2;
        }
    }

    private static async Task WriteEnrollmentLogAsync(string directory, string line)
    {
        try
        {
            Directory.CreateDirectory(directory);
            await File.AppendAllTextAsync(
                Path.Combine(directory, "enroll.log"),
                $"{DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ssZ} {line}{Environment.NewLine}");
        }
        catch
        {
            // The exit code already tells the deployment script what happened.
        }
    }

    /// <summary>
    /// Applies the tenant's DLP policy to clipboard content. This is the only DLP channel the
    /// endpoint enforces: the content itself is never stored or uploaded - only which detector
    /// matched, the process that owned the foreground window, and what the policy did.
    /// </summary>
    private static async Task ApplyClipboardDataPolicyAsync(string text, Services.NotificationService notifications)
    {
        try
        {
            var process = ForegroundProcessName();
            var decision = Services.GetRequiredService<DlpClipboardInspector>().Inspect(text, process);
            if (!decision.Sensitive)
                return;

            var client = Services.GetRequiredService<IControlPlaneClient>();
            if (client.IsEnrolled)
            {
                Services.GetRequiredService<ControlPlaneAgentService>().Telemetry.Enqueue(new AgentTelemetryEvent
                {
                    EventType = "dlp.clipboard",
                    Severity = decision.Detectors.Contains("Secret", StringComparer.OrdinalIgnoreCase) ? "High" : "Medium",
                    Title = "Sensitive data copied to the clipboard",
                    Detail = $"detectors={string.Join(',', decision.Detectors)}; process={process ?? "unknown"}; " +
                             $"action={decision.Action}; characters={text.Length}",
                    OccurredAt = DateTimeOffset.UtcNow
                });
            }

            var notice = string.IsNullOrWhiteSpace(decision.Notice)
                ? "Your organization's data policy recorded this copy."
                : decision.Notice;
            if (decision.Action == "Block")
                Windows.ApplicationModel.DataTransfer.Clipboard.Clear();
            await notifications.NotifyCriticalAsync("BECETTI SECURITY - data policy", notice);
        }
        catch (Exception ex)
        {
            LogSwallowed("ClipboardDataPolicy", ex);
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    /// <summary>Name of the process that owned the foreground window (the usual source of a copy).</summary>
    private static string? ForegroundProcessName()
    {
        try
        {
            var window = GetForegroundWindow();
            if (window == IntPtr.Zero)
                return null;
            GetWindowThreadProcessId(window, out var processId);
            return processId == 0 ? null : System.Diagnostics.Process.GetProcessById((int)processId).ProcessName + ".exe";
        }
        catch
        {
            return null;
        }
    }

    private static Services.BehavioralMouseProbe? _mouseProbe;

    private static void WireAdvancedSecurityGuards(ISettingsService settings, Services.NotificationService notifications, Microsoft.UI.Dispatching.DispatcherQueue uiQueue)
    {
        var fullscreenMonitor = Services.GetRequiredService<IFullscreenActivityMonitorService>();
        if (settings.Current.FullscreenQuietModeEnabled)
            fullscreenMonitor.Start();

        var folderGuard = Services.GetRequiredService<IRealTimeYaraGuardService>();
        folderGuard.AutoQuarantineEnabled = settings.Current.RealTimeYaraAutoQuarantine;
        folderGuard.ThreatDetected += (_, ev) =>
            _ = notifications.NotifyCriticalAsync("BECETTI YARA Folder Guard Alert", ev.DisplayLine);

        var canary = Services.GetRequiredService<IRansomwareCanaryService>();
        canary.CanaryTripped += (_, alert) =>
            _ = notifications.NotifyCriticalAsync("Ransomware Canary Alert!", $"{alert.ChangeType}: {alert.Details}");

        var clipboardGuard = Services.GetRequiredService<IClipboardGuardService>();
        clipboardGuard.IsEnabled = settings.Current.ClipboardGuardEnabled;
        clipboardGuard.HijackDetected += (_, alert) =>
            _ = notifications.NotifyCriticalAsync("Clipboard Hijack Detected!", alert.Message);

        var usbAutoScan = Services.GetRequiredService<IUsbAutoScanService>();
        usbAutoScan.UsbThreatDetected += (_, ev) =>
            _ = notifications.NotifyCriticalAsync("USB YARA Threat Detected!", ev.Summary);

        var hostsGuard = Services.GetRequiredService<IHostsDnsGuardService>();
        hostsGuard.HostsTampered += (_, alert) =>
            _ = notifications.NotifyCriticalAsync("Hosts File Modified!", alert.Message);

        // Autonomous self-healing: when the hosts guard reports tampering and
        // the feature is on, roll the file back from the latest micro-snapshot.
        var selfHeal = Services.GetRequiredService<ISelfHealingService>();
        hostsGuard.HostsTampered += (_, _) =>
        {
            if (!settings.Current.SelfHealEnabled)
                return;
            _ = Task.Run(async () =>
            {
                try
                {
                    var restored = await selfHeal.RestoreHostsAsync();
                    if (restored.Success)
                        await notifications.NotifyCriticalAsync("BECETTI SECURITY — self-healed", restored.Message);
                }
                catch
                {
                    // Self-heal is best-effort; the tamper alert already fired.
                }
            });
        };

        var fim = Services.GetRequiredService<IFileIntegrityMonitorService>();
        fim.IntegrityViolation += (_, alert) =>
            _ = notifications.NotifyCriticalAsync("File Integrity Alert (FIM)!", $"{alert.ChangeType}: {alert.FilePath}");

        // Subscribe to real Windows Clipboard changes on the UI thread
        try
        {
            Windows.ApplicationModel.DataTransfer.Clipboard.ContentChanged += async (_, _) =>
            {
                if (!clipboardGuard.IsEnabled)
                    return;
                try
                {
                    var pkg = Windows.ApplicationModel.DataTransfer.Clipboard.GetContent();
                    if (pkg.Contains(Windows.ApplicationModel.DataTransfer.StandardDataFormats.Text))
                    {
                        var text = await pkg.GetTextAsync();
                        clipboardGuard.ObserveClipboardText(text);
                        await ApplyClipboardDataPolicyAsync(text, notifications);
                    }
                }
                catch
                {
                    // Ignore transient clipboard lock from other apps
                }
            };
        }
        catch
        {
            // Clipboard API unavailable in restricted contexts
        }

        // Start user-enabled persistent background guards cleanly in the background
        _ = Task.Run(async () =>
        {
            try
            {
                if (settings.Current.RealTimeYaraGuardEnabled)
                    await folderGuard.StartAsync();

                if (settings.Current.RansomwareCanaryEnabled)
                    await canary.ArmAsync();

                if (settings.Current.UsbAutoScanEnabled)
                    usbAutoScan.Start();

                if (settings.Current.HostsGuardEnabled)
                    hostsGuard.StartWatching();

                if (settings.Current.FimAutoWatchEnabled)
                    await fim.StartWatchingAsync();

                if (settings.Current.AntiInfostealerGuardEnabled)
                {
                    var antiInfostealer = Services.GetRequiredService<IAntiInfostealerService>();
                    await antiInfostealer.StartGuardAsync();
                }

                // Data Breach watchlist: re-check watched emails once per app
                // start. Bounded by the watchlist cap (20) which stays inside
                // the backend's per-minute rate limit; failures leave the
                // entries marked for the next sweep and never block startup.
                try
                {
                    var watch = Services.GetRequiredService<IBreachWatchService>();
                    if (watch.GetWatchlist().Count > 0)
                    {
                        var watchResult = await watch.CheckAllAsync();
                        if (watchResult.Success &&
                            watchResult.Value is { NewBreaches: > 0 } watchSummary)
                        {
                            await notifications.NotifyCriticalAsync(
                                "BECETTI SECURITY — new breach exposure",
                                $"{watchSummary.NewBreaches} watched email(s) appeared in new data breaches.");
                        }
                    }
                }
                catch
                {
                    // Background nicety — never block startup on it.
                }

                // Autonomous defense wave: micro-snapshot cadence, threat mesh
                // and behavioural biometrics — each independent and failure-
                // isolated so a broken feature can never block startup.
                try
                {
                    if (settings.Current.SelfHealEnabled)
                    {
                        var snaps = await selfHeal.GetSnapshotsAsync();
                        var stale = snaps.Count == 0 ||
                                    DateTimeOffset.UtcNow - snaps[0].TakenUtc > TimeSpan.FromHours(24);
                        if (stale)
                            await selfHeal.TakeSnapshotAsync("startup");
                        await selfHeal.TrimAsync();
                    }
                }
                catch
                {
                    // Snapshot cadence is a background nicety.
                }

                try
                {
                    var mesh = Services.GetRequiredService<IThreatGossipService>();
                    if (settings.Current.ThreatMeshEnabled)
                        mesh.Start();

                    // Broadcast locally detected threats so peers learn in seconds.
                    folderGuard.ThreatDetected += async (_, ev) =>
                    {
                        try
                        {
                            if (!settings.Current.ThreatMeshEnabled || !ev.ThreatDetected)
                                return;
                            var info = new FileInfo(ev.FilePath);
                            if (!info.Exists || info.Length > 50L * 1024 * 1024)
                                return;
                            await using var fs = File.OpenRead(ev.FilePath);
                            var hash = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(fs)).ToLowerInvariant();
                            await mesh.BroadcastThreatAsync(hash, ev.MatchedRulesSummary, "high");
                        }
                        catch
                        {
                            // Never let telemetry break the guard pipeline.
                        }
                    };
                }
                catch
                {
                    // Mesh is optional.
                }

                try
                {
                    var behavior = Services.GetRequiredService<IBehavioralBiometricsService>();
                    await behavior.LoadAsync();

                    behavior.AnomalyDetected += (_, similarity) =>
                    {
                        _ = notifications.NotifyCriticalAsync(
                            "BECETTI SECURITY — behavioural anomaly",
                            $"Input rhythm deviates from the enrolled baseline (similarity {similarity}/100).");
                        if (settings.Current.BehavioralLockOnAnomaly)
                            Services.GetRequiredService<IAppLockService>().LockSession();
                    };

                    if (settings.Current.BehavioralBiometricsEnabled)
                    {
                        var queue = uiQueue;
                        if (queue is not null)
                        {
                            _mouseProbe?.Dispose();
                            _mouseProbe = new Services.BehavioralMouseProbe(
                                queue, speed => behavior.RecordMouseSpeed(speed));
                            _mouseProbe.Start();
                        }
                    }
                }
                catch
                {
                    // Biometrics is optional.
                }

                var scheduledYara = Services.GetRequiredService<IScheduledYaraUpdateService>();
                await scheduledYara.LoadConfigAsync();
                if (scheduledYara.CurrentConfig.Enabled)
                    scheduledYara.StartBackgroundLoop();

                var scanScheduler = Services.GetRequiredService<IScanSchedulerService>();
                scanScheduler.ScanCompleted += (_, res) =>
                {
                    if (res.YaraThreatsFound > 0)
                        _ = notifications.NotifyCriticalAsync("Scheduled YARA Audit Alert!", res.Summary);
                };
                if (settings.Current.ScheduledScanEnabled)
                    scanScheduler.Start();

                // SOC platform agent: opt-in only, and only once a platform is
                // configured. The runner checks consent on every tick, so turning
                // reporting off in Settings stops it without an app restart.
                if (settings.Current.TelemetryOptIn && !string.IsNullOrWhiteSpace(settings.Current.PlatformBaseUrl))
                {
                    Services.GetRequiredService<PlatformAgentRunner>().Start();
                }
            }
            catch
            {
                // Non-fatal startup guard error
            }
        });
    }

    private static string? ExtractYaraScanArgument(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--yara-scan", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(args[i + 1]))
            {
                return args[i + 1].Trim('"');
            }
        }
        return null;
    }

    /// <summary>
    /// Sets the resource language override used by Windows/WinUI3 resource loaders.
    /// Live UI updates are handled immediately by LocalizationService + helpers:Loc.Uid.
    /// </summary>
    public static void ApplyLanguageOverride(string languageCode)
    {
        var bcp47 = languageCode switch
        {
            "ar" or "ar-SA" => "ar-SA",
            "fr" or "fr-FR" => "fr-FR",
            "es" or "es-ES" => "es-ES",
            "de" or "de-DE" => "de-DE",
            "tr" or "tr-TR" => "tr-TR",
            _ => "en-US"
        };

        try
        {
            Windows.Globalization.ApplicationLanguages.PrimaryLanguageOverride = bcp47;
        }
        catch
        {
            // Best-effort: if the override can't be set (e.g. unpackaged dev run),
            // the app falls back to the OS-selected display language.
        }
    }
}
