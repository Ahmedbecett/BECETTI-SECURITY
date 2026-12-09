using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>What applying a policy changed, and what it asked the agent loop to do.</summary>
public sealed class AgentPolicyApplication
{
    public IReadOnlyList<string> Changed { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Skipped { get; init; } = Array.Empty<string>();
    public int? HeartbeatSeconds { get; init; }
    public bool? UploadTelemetry { get; init; }
    public bool? UploadPosture { get; init; }
}

/// <summary>
/// Writes the settings a central policy manages into the endpoint's own settings. A setting the
/// policy does not manage (null) is left untouched - the policy never resets local choices it
/// does not own.
/// </summary>
public sealed class AgentPolicyApplier
{
    private readonly ISettingsService _settings;
    private readonly DlpPolicyState? _dlp;

    public AgentPolicyApplier(ISettingsService settings, DlpPolicyState? dlp = null)
    {
        _settings = settings;
        _dlp = dlp;
    }

    public async Task<AgentPolicyApplication> ApplyAsync(AgentPolicySettings policy, CancellationToken ct = default)
    {
        var current = _settings.Current;
        var changed = new List<string>();
        var skipped = new List<string>();

        void Managed(string name, bool? value, bool existing, Action<bool> apply)
        {
            if (value is not bool desired || desired == existing)
                return;
            apply(desired);
            changed.Add(name);
        }

        Managed("RealTimeYaraGuard", policy.RealTimeYaraGuard, current.RealTimeYaraGuardEnabled, v => current.RealTimeYaraGuardEnabled = v);
        Managed("AutoQuarantine", policy.AutoQuarantine, current.RealTimeYaraAutoQuarantine, v => current.RealTimeYaraAutoQuarantine = v);
        Managed("RansomwareCanary", policy.RansomwareCanary, current.RansomwareCanaryEnabled, v => current.RansomwareCanaryEnabled = v);
        Managed("ClipboardGuard", policy.ClipboardGuard, current.ClipboardGuardEnabled, v => current.ClipboardGuardEnabled = v);
        Managed("UsbAutoScan", policy.UsbAutoScan, current.UsbAutoScanEnabled, v => current.UsbAutoScanEnabled = v);
        Managed("HostsGuard", policy.HostsGuard, current.HostsGuardEnabled, v => current.HostsGuardEnabled = v);
        Managed("FimAutoWatch", policy.FimAutoWatch, current.FimAutoWatchEnabled, v => current.FimAutoWatchEnabled = v);
        Managed("ScheduledScan", policy.ScheduledScan, current.ScheduledScanEnabled, v => current.ScheduledScanEnabled = v);
        Managed("SelfHeal", policy.SelfHeal, current.SelfHealEnabled, v => current.SelfHealEnabled = v);
        Managed("BehavioralBiometrics", policy.BehavioralBiometrics, current.BehavioralBiometricsEnabled, v => current.BehavioralBiometricsEnabled = v);
        Managed("LockOnAnomaly", policy.LockOnAnomaly, current.BehavioralLockOnAnomaly, v => current.BehavioralLockOnAnomaly = v);
        Managed("ThreatMesh", policy.ThreatMesh, current.ThreatMeshEnabled, v => current.ThreatMeshEnabled = v);
        Managed("CriticalAlertNotifications", policy.CriticalAlertNotifications, current.CriticalAlertNotificationsEnabled, v => current.CriticalAlertNotificationsEnabled = v);
        Managed("AiShareDeviceState", policy.AiShareDeviceState, current.AiShareDeviceState, v => current.AiShareDeviceState = v);

        // App lock without a PIN would lock the user out of the app.
        if (policy.AppLock is bool appLock && appLock != current.AppLockEnabled)
        {
            if (appLock && string.IsNullOrEmpty(current.AppLockPinHash))
            {
                skipped.Add("AppLock (no PIN is configured on this endpoint)");
            }
            else
            {
                current.AppLockEnabled = appLock;
                changed.Add("AppLock");
            }
        }

        if (policy.ScheduledScanIntervalHours is int hours)
        {
            var clamped = Math.Clamp(hours, 1, 168);
            if (clamped != current.ScheduledScanIntervalHours)
            {
                current.ScheduledScanIntervalHours = clamped;
                changed.Add("ScheduledScanIntervalHours");
            }
        }

        if (policy.CriticalAlertWebhookUrl is string webhook &&
            !string.Equals(webhook, current.CriticalAlertWebhookUrl, StringComparison.Ordinal))
        {
            if (webhook.Length == 0 || webhook.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                current.CriticalAlertWebhookUrl = webhook;
                changed.Add("CriticalAlertWebhookUrl");
            }
            else
            {
                skipped.Add("CriticalAlertWebhookUrl (only HTTPS webhooks are accepted)");
            }
        }

        if (changed.Count > 0)
            await _settings.SaveAsync(ct).ConfigureAwait(false);

        // The DLP part of the policy is not a persisted app setting: it lives in the state the
        // clipboard inspector reads, and only the fields the policy manages are replaced.
        if (_dlp is not null &&
            (policy.DlpClipboardInspection is not null || policy.DlpClipboardAction is not null ||
             policy.DlpDetectors is not null || policy.DlpNoticeText is not null ||
             policy.DlpExceptionProcesses is not null))
        {
            _dlp.Apply(policy);
            changed.Add("DlpPolicy");
        }

        return new AgentPolicyApplication
        {
            Changed = changed,
            Skipped = skipped,
            HeartbeatSeconds = policy.HeartbeatSeconds is int seconds ? Math.Clamp(seconds, 30, 3600) : null,
            UploadTelemetry = policy.UploadTelemetry,
            UploadPosture = policy.UploadPosture
        };
    }
}
