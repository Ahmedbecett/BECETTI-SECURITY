using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>Measures the endpoint's real security posture for the console.</summary>
public interface IAgentPostureCollector
{
    Task<AgentPostureReport> CollectAsync(CancellationToken ct = default);
}

/// <summary>
/// Reads live Windows state (Defender, firewall, hardening audit, YARA engine, isolation) and
/// reports what could actually be measured. A value that cannot be read stays null.
/// </summary>
public sealed class WindowsAgentPostureCollector : IAgentPostureCollector
{
    private readonly IDefenderService _defender;
    private readonly IWindowsHardeningService _hardening;
    private readonly IYaraEngineService _yara;
    private readonly INetworkKillSwitchService _network;

    public WindowsAgentPostureCollector(
        IDefenderService defender,
        IWindowsHardeningService hardending,
        IYaraEngineService yara,
        INetworkKillSwitchService network)
    {
        _defender = defender;
        _hardening = hardending;
        _yara = yara;
        _network = network;
    }

    public async Task<AgentPostureReport> CollectAsync(CancellationToken ct = default)
    {
        var report = new AgentPostureReport
        {
            OsVersion = Environment.OSVersion.VersionString,
            AppVersion = typeof(WindowsAgentPostureCollector).Assembly.GetName().Version?.ToString(4)
        };

        DefenderStatus? defenderStatus = null;
        var defender = await _defender.GetStatusAsync(ct).ConfigureAwait(false);
        if (defender.Success && defender.Value is { Available: true } status)
        {
            defenderStatus = status;
            report.AntivirusEnabled = status.AntivirusEnabled;
            report.RealTimeProtection = status.RealTimeProtectionEnabled;
            report.LastScanUtc = status.QuickScanEndTime ?? status.FullScanEndTime;
        }

        IReadOnlyList<FirewallProfileStatus>? profiles = null;
        var firewall = await _defender.GetFirewallAsync(ct).ConfigureAwait(false);
        if (firewall.Success && firewall.Value is { Count: > 0 } firewallProfiles)
        {
            profiles = firewallProfiles;
            report.FirewallEnabled = firewallProfiles.All(p => p.Enabled);
        }

        var ransomware = await _defender.GetRansomwareProtectionAsync(ct).ConfigureAwait(false);
        if (defenderStatus is not null)
            report.SecurityScore = SecurityScoreEvaluator.Evaluate(defenderStatus, profiles, ransomware.Value).Score;

        var hardening = await _hardening.AuditAsync(ct).ConfigureAwait(false);
        if (hardening.Success && hardening.Value is { } audit)
        {
            report.HardeningScore = audit.ScorePercent;
            report.BitLockerEnabled = Passed(audit, "bitlocker");
            report.SecureBootEnabled = Passed(audit, "secureboot");
            report.TpmReady = Passed(audit, "tpm");
        }

        var yara = await _yara.GetEngineInfoAsync(ct).ConfigureAwait(false);
        if (yara.Success && yara.Value is { } engine)
        {
            report.YaraVersion = engine.Version;
            report.YaraRuleCount = engine.ValidRuleFiles;
        }

        var isolation = await _network.GetStatusAsync(ct).ConfigureAwait(false);
        if (isolation.Success && isolation.Value is { } network)
            report.Isolated = network.IsIsolated;

        return report;
    }

    /// <summary>True when the check passed, false when it did not, null when it could not be measured.</summary>
    private static bool? Passed(WindowsHardeningReport report, string id)
    {
        var check = report.Checks.FirstOrDefault(c => string.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase));
        if (check is null || check.Status == "Unavailable")
            return null;
        return check.Status == "Passed";
    }
}
