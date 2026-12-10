using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>Persisted application settings (no secrets here).</summary>
public sealed class AppSettings
{
    /// <summary>"en" or "ar".</summary>
    public string Language { get; set; } = "en";

    /// <summary>Licensing API base URL. Empty means cloud features are not configured.</summary>
    public string ApiBaseUrl { get; set; } = string.Empty;

    /// <summary>
    /// BECETTI SOC Platform base URL (the <c>platform/</c> service). Separate from
    /// <see cref="ApiBaseUrl"/>: the licensing API owns accounts and updates, the
    /// SOC platform owns telemetry, detections and response.
    /// </summary>
    public string PlatformBaseUrl { get; set; } = string.Empty;

    /// <summary>Platform device id assigned at enrolment. Null until enrolled.</summary>
    public Guid? PlatformDeviceId { get; set; }

    /// <summary>Last successful telemetry delivery, for the UI to report honestly.</summary>
    public DateTimeOffset? PlatformLastDeliveryUtc { get; set; }

    /// <summary>Telemetry is opt-in and OFF by default.</summary>
    public bool TelemetryOptIn { get; set; }

    /// <summary>
    /// MG Ads banner + full-screen advertising. ON by default; turning it off
    /// stops the out-of-process MG Ads host and removes all ad requests.
    /// </summary>
    public bool AdsEnabled { get; set; } = true;

    /// <summary>"dark", "light" or "system". Default: dark (product design).</summary>
    public string Theme { get; set; } = "dark";

    /// <summary>Timestamp of the last scan that actually ran. Never fabricated.</summary>
    public DateTimeOffset? LastVerifiedScan { get; set; }

    public string? LastScanSummary { get; set; }

    /// <summary>Decorative UI animations (robot idle, shield glow, transitions). On by default; can be turned off (reduced motion).</summary>
    public bool EnableAnimations { get; set; } = true;

    /// <summary>Sound cues for genuine events only (scan completed, update completed, warnings). On by default.</summary>
    public bool EnableSounds { get; set; } = true;

    /// <summary>
    /// Base URL of the BECETTI AI backend (a small server that holds the real
    /// AI provider key; never embedded in this app). Points at the deployed
    /// BECETTI AI service by default; can be repointed in Settings.
    /// </summary>
    public string AiApiBaseUrl { get; set; } = "https://becetti-ai-backend-ahmed-d33b.vercel.app";

    /// <summary>
    /// Explicit, separate opt-in: when true, BECETTI AI may be given real,
    /// current app/device state (e.g. Defender status) as context for a
    /// question. OFF by default — the assistant must ask the user to turn
    /// this on rather than assuming consent.
    /// </summary>
    public bool AiShareDeviceState { get; set; }

    /// <summary>When true, BECETTI AI chat history is kept on disk between app runs. OFF by default.</summary>
    public bool AiSaveHistory { get; set; }

    /// <summary>
    /// When true, BECETTI AI reads its replies aloud using the Windows
    /// text-to-speech engine (BECETTI AI page only). On by default — it is
    /// the assistant's signature presentation; a mute control is always
    /// visible on the page.
    /// </summary>
    public bool AiVoiceRepliesEnabled { get; set; } = true;

    /// <summary>Destination address for the "Contact Becetti" feature's prefilled email. Editable in Settings.</summary>
    public string SupportEmail { get; set; } = "ahmedbecetti41@gmail.com";

    /// <summary>WhatsApp number (E.164, no "+") for the "Contact Becetti" feature's WhatsApp option.</summary>
    public string SupportWhatsAppNumber { get; set; } = "213784302071";

    /// <summary>
    /// Timestamp of the last time this device actually completed a real
    /// cloud health/auth check (Cloud Sync page). Null until one succeeds;
    /// never backfilled with a guessed value.
    /// </summary>
    public DateTimeOffset? LastCloudSyncAt { get; set; }

    /// <summary>When enabled, fullscreen foreground apps defer scheduled scans and suppress noncritical notifications.</summary>
    public bool FullscreenQuietModeEnabled { get; set; }

    /// <summary>True while Game/Performance Mode is active (power plan switched to High performance).</summary>
    public bool GamePerformanceModeActive { get; set; }

    /// <summary>The real Windows power scheme GUID that was active before Game/Performance Mode was turned on, so it can be restored exactly.</summary>
    public string? GamePerformancePreviousPowerSchemeGuid { get; set; }

    /// <summary>The real value of HKCU GameBar\AutoGameModeEnabled before Game/Performance Mode changed it, so it can be restored exactly (null = the value did not exist).</summary>
    public int? GamePerformancePreviousGameModeValue { get; set; }

    /// <summary>Optional webhook URL (e.g. Slack/Discord/generic JSON endpoint) BECETTI SECURITY posts critical security alerts to, in addition to the local Windows notification. Empty = disabled.</summary>
    public string CriticalAlertWebhookUrl { get; set; } = string.Empty;

    /// <summary>Local Windows toast notifications for critical events (threat found, breach found, malicious file/URL). On by default.</summary>
    public bool CriticalAlertNotificationsEnabled { get; set; } = true;

    /// <summary>
    /// Stable identifier for this installation. Empty until the first real
    /// device heartbeat is sent, at which point ICloudService generates one
    /// and saves it immediately — this is how the cloud API's multi-device
    /// dashboard tells this device apart from every other device on the same
    /// account. Not tied to any hardware serial number; reinstalling the app
    /// or clearing settings produces a new one.
    /// </summary>
    public string DeviceId { get; set; } = string.Empty;

    /// <summary>When true, Real-Time YARA Folder Guard monitors Downloads, Desktop, Temp, and Startup.</summary>
    public bool RealTimeYaraGuardEnabled { get; set; }

    /// <summary>When true, threats detected by Real-Time YARA Folder Guard are automatically moved to AES-256-GCM Quarantine.</summary>
    public bool RealTimeYaraAutoQuarantine { get; set; }

    /// <summary>When true, Ransomware Canary decoy files are deployed and watched in user folders.</summary>
    public bool RansomwareCanaryEnabled { get; set; }

    /// <summary>When true, Clipboard Hijack Guard monitors copied wallet/IBAN addresses for clipper tampering.</summary>
    public bool ClipboardGuardEnabled { get; set; }

    /// <summary>When true, newly inserted USB removable drives are scanned automatically by Native YARA Engine.</summary>
    public bool UsbAutoScanEnabled { get; set; }

    /// <summary>When true, closing the window minimizes BECETTI SECURITY to the Windows System Tray so active shields continue running.</summary>
    public bool MinimizeToTrayOnClose { get; set; } = true;

    /// <summary>When true, Hosts & DNS Hijack Guard watches System32\drivers\etc\hosts in real time.</summary>
    public bool HostsGuardEnabled { get; set; } = true;

    /// <summary>When true, File Integrity Monitor (FIM) watches tracked files for unexpected byte modifications.</summary>
    public bool FimAutoWatchEnabled { get; set; }

    /// <summary>When true, Automated Scan Scheduler periodically runs YARA Quick Scan and Hardening Audit.</summary>
    public bool ScheduledScanEnabled { get; set; }

    /// <summary>Interval in hours between automated scheduled scans (default 24h = daily, 168h = weekly).</summary>
    public int ScheduledScanIntervalHours { get; set; } = 24;

    /// <summary>UTC timestamp of the last automated scheduled scan run.</summary>
    public DateTimeOffset? LastScheduledScanUtc { get; set; }

    /// <summary>When true, sensitive security controls require Windows Hello or PIN verification.</summary>
    public bool AppLockEnabled { get; set; }

    /// <summary>PBKDF2-SHA256 Base64 hash of optional fallback local PIN (empty if using Windows Hello only).</summary>
    public string AppLockPinHash { get; set; } = string.Empty;

    /// <summary>Random Base64 salt for optional fallback local PIN.</summary>
    public string AppLockPinSalt { get; set; } = string.Empty;

    /// <summary>True once the user has completed or dismissed the First-Run Onboarding Wizard.</summary>
    public bool OnboardingCompleted { get; set; }

    /// <summary>User-provided VirusTotal API v3 key (stored locally). Empty = VT lookups disabled.</summary>
    public string VirusTotalApiKey { get; set; } = string.Empty;

    /// <summary>When true, Anti-Infostealer Shield monitors sensitive browser/wallet paths for unauthorized access.</summary>
    public bool AntiInfostealerGuardEnabled { get; set; }

    /// <summary>When true (and guard enabled), suspicious non-whitelisted processes touching sensitive data paths may be terminated automatically. Off by default.</summary>
    public bool AntiInfostealerAutoBlockEnabled { get; set; }

    /// <summary>User-managed whitelist of process names allowed to access sensitive browser/wallet data (e.g. chrome.exe).</summary>
    public List<string> AntiInfostealerWhitelist { get; set; } = new();

    /// <summary>
    /// Emails watched by the Data Breach Monitor (re-checked at every app start
    /// and on demand). Local only; capped at 20 entries by BreachWatchService.
    /// </summary>
    public List<BreachWatchEntry> BreachWatchlist { get; set; } = new();

    /// <summary>Autonomous self-healing: auto-restore hosts from the latest micro-snapshot when a guard reports tampering. On by default.</summary>
    public bool SelfHealEnabled { get; set; } = true;

    /// <summary>Behavioural biometrics: collect typing/mouse rhythm and score deviations against the enrolled baseline. Off until the user enrolls.</summary>
    public bool BehavioralBiometricsEnabled { get; set; }

    /// <summary>When a behavioural anomaly is proven, also lock the app session (AppLock). Off by default.</summary>
    public bool BehavioralLockOnAnomaly { get; set; }

    /// <summary>Decentralised threat mesh: exchange signed IoC alerts with peers over UDP broadcast on the local network. Off by default.</summary>
    public bool ThreatMeshEnabled { get; set; }
}

public interface ISettingsService
{
    AppSettings Current { get; }
    Task LoadAsync(CancellationToken ct = default);
    Task SaveAsync(CancellationToken ct = default);

    /// <summary>
    /// Persist the current settings synchronously. Used by background workers
    /// (telemetry delivery) that have no async context of their own.
    /// </summary>
    void Save();

    string DataDirectory { get; }
}

/// <summary>
/// Small secret store for values that must be encrypted at rest and never appear
/// in the settings file: currently the platform agent key.
///
/// Separate from <see cref="ITokenStore"/> because the lifetimes differ — a
/// session token is short-lived and rotating, an agent key is long-lived and is
/// the only credential that lets this device report telemetry.
/// </summary>
public interface ISecretStore
{
    /// <summary>True when values are protected with DPAPI.</summary>
    bool ProtectionActive { get; }

    string? Get(string name);
    void Set(string name, string value);
    void Delete(string name);
}

/// <summary>Names of stored secrets, centralised so a typo cannot silently disable reporting.</summary>
public static class SecretNames
{
    public const string PlatformAgentKey = "platform.agentKey";
}

public interface ITokenStore
{
    /// <summary>True when tokens are protected with DPAPI.</summary>
    bool ProtectionActive { get; }
    Task SaveAsync(AuthTokens tokens, CancellationToken ct = default);
    Task<AuthTokens?> LoadAsync(CancellationToken ct = default);
    Task ClearAsync(CancellationToken ct = default);
}

/// <summary>Local, per-user DPAPI-protected storage for optional third-party API credentials.</summary>
public interface IUserSecretStore
{
    bool ProtectionActive { get; }
    Task<string?> GetSecretAsync(string name, CancellationToken ct = default);
    Task SaveSecretAsync(string name, string secret, CancellationToken ct = default);
    Task DeleteSecretAsync(string name, CancellationToken ct = default);
}
