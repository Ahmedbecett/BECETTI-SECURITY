using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Pure-logic coverage for the shareable privacy score shown on the Privacy
/// page: exact penalties, clamping and grade boundaries. No Windows API is
/// involved — every signal is supplied by the test.
/// </summary>
public sealed class PrivacyScoreCalculatorTests
{
    private static List<PrivacyPermissionInfo> Permissions(params bool?[] states)
    {
        var list = new List<PrivacyPermissionInfo>();
        var i = 0;
        foreach (var state in states)
        {
            list.Add(new PrivacyPermissionInfo { Name = $"Permission{i++}", Allowed = state });
        }
        return list;
    }

    [Fact]
    public void AllSignalsHealthy_Scores100_GradeA()
    {
        var result = PrivacyScoreCalculator.Compute(
            Permissions(false, false, false),
            uacEnabled: true,
            realTimeProtectionEnabled: true,
            firewallAllProfilesEnabled: true);

        Assert.Equal(100, result.Score);
        Assert.Equal("A", result.Grade);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void UnknownSignals_AreNeverPenalised()
    {
        var result = PrivacyScoreCalculator.Compute(
            permissions: null,
            uacEnabled: null,
            realTimeProtectionEnabled: null,
            firewallAllProfilesEnabled: null);

        Assert.Equal(100, result.Score);
        Assert.Equal("A", result.Grade);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void UacDisabled_Penalises20()
    {
        var result = PrivacyScoreCalculator.Compute(
            Permissions(),
            uacEnabled: false,
            realTimeProtectionEnabled: true,
            firewallAllProfilesEnabled: true);

        Assert.Equal(80, result.Score);
        Assert.Equal("B", result.Grade);
        Assert.Contains(result.Findings, f => f.Code == "uac_disabled" && f.Penalty == 20);
    }

    [Fact]
    public void RealtimeAndFirewallOff_Penalise25()
    {
        var result = PrivacyScoreCalculator.Compute(
            Permissions(),
            uacEnabled: true,
            realTimeProtectionEnabled: false,
            firewallAllProfilesEnabled: false);

        Assert.Equal(75, result.Score);
        Assert.Equal("B", result.Grade);
        Assert.Contains(result.Findings, f => f.Code == "realtime_off" && f.Penalty == 15);
        Assert.Contains(result.Findings, f => f.Code == "firewall_off" && f.Penalty == 10);
    }

    [Fact]
    public void AllowedPermissions_PenalisePerItem_ButRespectTheCap()
    {
        // 7 allowed × 3 points = 21 → capped at 18 → 82.
        var result = PrivacyScoreCalculator.Compute(
            Permissions(true, true, true, true, true, true, true),
            uacEnabled: true,
            realTimeProtectionEnabled: true,
            firewallAllProfilesEnabled: true);

        Assert.Equal(82, result.Score);
        var permissionFinding = Assert.Single(result.Findings, f => f.Code == "permissions_allowed");
        Assert.Equal(PrivacyScoreCalculator.PermissionPenaltyCap, permissionFinding.Penalty);
    }

    [Fact]
    public void BlockedAndUnknownPermissions_AreNotPenalised()
    {
        var result = PrivacyScoreCalculator.Compute(
            Permissions(false, null, false),
            uacEnabled: true,
            realTimeProtectionEnabled: true,
            firewallAllProfilesEnabled: true);

        Assert.Equal(100, result.Score);
        Assert.DoesNotContain(result.Findings, f => f.Code == "permissions_allowed");
    }

    [Theory]
    [InlineData(100, "A")]
    [InlineData(90, "A")]
    [InlineData(89, "B")]
    [InlineData(75, "B")]
    [InlineData(74, "C")]
    [InlineData(60, "C")]
    [InlineData(59, "D")]
    [InlineData(40, "D")]
    [InlineData(39, "F")]
    [InlineData(0, "F")]
    public void GradeBoundaries_AreExact(int score, string expectedGrade)
    {
        Assert.Equal(expectedGrade, PrivacyScoreCalculator.GradeFor(score));
    }

    [Fact]
    public void WorstCaseSignalSet_StillStaysWithinDocumentedRange()
    {
        // Every measurable penalty at once: 18 (cap) + 20 + 15 + 10 = 63 → 37.
        var result = PrivacyScoreCalculator.Compute(
            Permissions(true, true, true, true, true, true, true, true, true, true),
            uacEnabled: false,
            realTimeProtectionEnabled: false,
            firewallAllProfilesEnabled: false);

        Assert.Equal(37, result.Score);
        // 37 is below the D floor (40) → F, exactly as GradeFor documents.
        Assert.Equal("F", result.Grade);
        Assert.Equal(4, result.Findings.Count);
    }
}
