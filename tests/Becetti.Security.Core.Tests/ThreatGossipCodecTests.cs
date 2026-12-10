using System.Security.Cryptography;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// P2P threat-mesh codec coverage: ECDSA-P256 sign/verify round-trips,
/// tamper rejection, hash validation (the only field that reaches the
/// generated YARA rule), expiry, rate limiting and IoC store dedupe. No
/// sockets are opened in these tests.
/// </summary>
public sealed class ThreatGossipCodecTests
{
    private static ECDsa NewKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private static string ValidSha =>
        Convert.ToHexString(SHA256.HashData("malware-sample"u8.ToArray())).ToLowerInvariant();

    [Fact]
    public void CreateThenVerify_RoundTrips()
    {
        using var key = NewKey();
        var msg = GossipCodec.Create(key, ValidSha, "rule_x", "high", DateTimeOffset.UtcNow);

        Assert.True(GossipCodec.Verify(msg));
        Assert.Equal("ioc", msg.Type);
        Assert.Equal(64, msg.Sha256.Length);
        Assert.False(string.IsNullOrWhiteSpace(msg.Pub));
        Assert.False(string.IsNullOrWhiteSpace(msg.Sig));
    }

    [Fact]
    public void Verify_RejectsTamperedPayload()
    {
        using var key = NewKey();
        var msg = GossipCodec.Create(key, ValidSha, "rule_x", "high", DateTimeOffset.UtcNow);

        msg.Severity = "low"; // attacker flips severity after signing
        Assert.False(GossipCodec.Verify(msg));
    }

    [Fact]
    public void Verify_RejectsForgedHash_NotSignedByTheKey()
    {
        using var realKey = NewKey();
        using var attackerKey = NewKey();

        var msg = GossipCodec.Create(realKey, ValidSha, "rule_x", "high", DateTimeOffset.UtcNow);
        // Re-sign with a different key but keep claiming the original payload.
        msg.Sig = Convert.ToBase64String(attackerKey.SignData(
            System.Text.Encoding.UTF8.GetBytes(GossipCodec.BuildPayload(msg)), HashAlgorithmName.SHA256));

        Assert.False(GossipCodec.Verify(msg));
    }

    [Fact]
    public void Verify_RejectsNonHexOrWrongLengthHash()
    {
        using var key = NewKey();
        Assert.False(GossipCodec.IsAcceptableSha256("NOT-A-HASH"));
        Assert.False(GossipCodec.IsAcceptableSha256(new string('a', 63)));
        Assert.False(GossipCodec.IsAcceptableSha256(new string('z', 64)));
        Assert.False(GossipCodec.IsAcceptableSha256(null));
        Assert.True(GossipCodec.IsAcceptableSha256(new string('a', 64)));

        var msg = GossipCodec.Create(key, ValidSha, "rule_x", "high", DateTimeOffset.UtcNow);
        msg.Sha256 = "zzzz"; // invalid after signing → payload no longer matches AND format fails
        Assert.False(GossipCodec.Verify(msg));
    }

    [Fact]
    public void IsExpired_RespectsMaxAge()
    {
        var now = DateTimeOffset.UtcNow;
        var fresh = GossipCodec.Create(NewKey(), ValidSha, "r", "high", now);
        var ancient = GossipCodec.Create(NewKey(), ValidSha, "r", "high", now - TimeSpan.FromDays(30));

        Assert.False(GossipCodec.IsExpired(fresh, now, ThreatGossipService.MaxMessageAge));
        Assert.True(GossipCodec.IsExpired(ancient, now, ThreatGossipService.MaxMessageAge));
    }

    [Fact]
    public void AcceptUnderRateLimit_DropsAfterBurst()
    {
        var buckets = new Dictionary<string, Queue<long>>();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        for (var i = 0; i < ThreatGossipServiceMax(); i++)
            Assert.True(ThreatGossipService.AcceptUnderRateLimit(buckets, "peer1", now));

        Assert.False(ThreatGossipService.AcceptUnderRateLimit(buckets, "peer1", now));
        // Another peer is unaffected.
        Assert.True(ThreatGossipService.AcceptUnderRateLimit(buckets, "peer2", now));

        // Window slides → accepted again a minute later.
        Assert.True(ThreatGossipService.AcceptUnderRateLimit(buckets, "peer1", now + 61));
    }

    private static int ThreatGossipServiceMax() => 30; // mirrors MaxAcceptedPerMinute

    [Fact]
    public void TryAddIoC_DedupesAndCaps()
    {
        var store = new List<MeshIoC>();

        Assert.True(ThreatGossipService.TryAddIoC(store, new MeshIoC { Sha256 = ValidSha, RuleId = "r1" }));
        Assert.False(ThreatGossipService.TryAddIoC(store, new MeshIoC { Sha256 = ValidSha, RuleId = "r1" }));
        Assert.True(ThreatGossipService.TryAddIoC(store, new MeshIoC { Sha256 = ValidSha, RuleId = "r2" }));
        Assert.Equal(2, store.Count);

        for (var i = 0; i < 600; i++)
            ThreatGossipService.TryAddIoC(store, new MeshIoC { Sha256 = i.ToString("x64"), RuleId = "r" });

        Assert.True(store.Count <= 500, $"cap exceeded: {store.Count}");
        Assert.All(store, x => Assert.Equal(64, x.Sha256.Length));
    }

    [Fact]
    public void PeerId_IsStableAndShort()
    {
        using var key = NewKey();
        var pub = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());

        var id1 = GossipCodec.PeerId(pub);
        var id2 = GossipCodec.PeerId(pub);

        Assert.Equal(id1, id2);
        Assert.Equal(8, id1.Length);
        Assert.Equal("unknown", GossipCodec.PeerId("!!!not-base64!!!"));
    }
}
