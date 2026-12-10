using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// One scored signal in the privacy posture calculation. <c>Penalty</c> is the
/// number of points subtracted from the 100-point base; <c>Code</c> is a stable
/// identifier for tests and telemetry-free diagnostics.
/// </summary>
public sealed class PrivacyScoreFinding
{
    public string Code { get; init; } = string.Empty;
    public int Penalty { get; init; }
    public string Detail { get; init; } = string.Empty;
}

/// <summary>Result of <see cref="PrivacyScoreCalculator.Compute"/>.</summary>
public sealed class PrivacyScoreResult
{
    /// <summary>0–100 (100 = fully locked-down privacy posture).</summary>
    public int Score { get; init; }

    /// <summary>Letter grade for the score: A/B/C/D/F.</summary>
    public string Grade { get; init; } = "A";

    public IReadOnlyList<PrivacyScoreFinding> Findings { get; init; } = Array.Empty<PrivacyScoreFinding>();
}

/// <summary>
/// Computes the shareable privacy-posture score shown on the Privacy page.
/// Pure logic — every signal is supplied by the caller, so the exact scoring
/// rules are unit-testable without any Windows API. The score measures how
/// locked-down the measured configuration is (more restrictions = higher
/// privacy posture), which is what a "privacy score" promises to the user.
/// </summary>
public static class PrivacyScoreCalculator
{
    /// <summary>Points deducted per device permission that apps may access.</summary>
    public const int PermissionPenaltyEach = 3;

    /// <summary>Upper bound for the combined permission deduction (keeps one noisy signal from dominating).</summary>
    public const int PermissionPenaltyCap = 18;

    public const int UacDisabledPenalty = 20;
    public const int RealTimeProtectionOffPenalty = 15;
    public const int FirewallOffPenalty = 10;

    /// <summary>
    /// Computes the score. Unknown signals (<c>null</c>) are never penalised —
    /// the score only reflects what was actually measured.
    /// </summary>
    /// <param name="permissions">Device-wide permission states (null-safe).</param>
    /// <param name="uacEnabled">Windows User Account Control state.</param>
    /// <param name="realTimeProtectionEnabled">Antivirus real-time protection state.</param>
    /// <param name="firewallAllProfilesEnabled">True only when the firewall is on for every network profile.</param>
    public static PrivacyScoreResult Compute(
        IReadOnlyList<PrivacyPermissionInfo>? permissions,
        bool? uacEnabled,
        bool? realTimeProtectionEnabled,
        bool? firewallAllProfilesEnabled)
    {
        var findings = new List<PrivacyScoreFinding>();
        var penalty = 0;

        if (permissions is { Count: > 0 })
        {
            var allowed = 0;
            foreach (var permission in permissions)
            {
                if (permission.Allowed == true)
                    allowed++;
            }

            if (allowed > 0)
            {
                var points = Math.Min(allowed * PermissionPenaltyEach, PermissionPenaltyCap);
                penalty += points;
                findings.Add(new PrivacyScoreFinding
                {
                    Code = "permissions_allowed",
                    Penalty = points,
                    Detail = $"{allowed} device permission(s) are allowed for apps."
                });
            }
        }

        if (uacEnabled == false)
        {
            penalty += UacDisabledPenalty;
            findings.Add(new PrivacyScoreFinding
            {
                Code = "uac_disabled",
                Penalty = UacDisabledPenalty,
                Detail = "User Account Control (UAC) is disabled."
            });
        }

        if (realTimeProtectionEnabled == false)
        {
            penalty += RealTimeProtectionOffPenalty;
            findings.Add(new PrivacyScoreFinding
            {
                Code = "realtime_off",
                Penalty = RealTimeProtectionOffPenalty,
                Detail = "Real-time protection is off."
            });
        }

        if (firewallAllProfilesEnabled == false)
        {
            penalty += FirewallOffPenalty;
            findings.Add(new PrivacyScoreFinding
            {
                Code = "firewall_off",
                Penalty = FirewallOffPenalty,
                Detail = "The firewall is off for at least one network profile."
            });
        }

        var score = Math.Clamp(100 - penalty, 0, 100);
        return new PrivacyScoreResult
        {
            Score = score,
            Grade = GradeFor(score),
            Findings = findings
        };
    }

    /// <summary>Letter grade boundaries for a 0–100 score.</summary>
    public static string GradeFor(int score) => score switch
    {
        >= 90 => "A",
        >= 75 => "B",
        >= 60 => "C",
        >= 40 => "D",
        _ => "F"
    };
}
