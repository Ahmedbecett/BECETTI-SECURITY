using Becetti.Security.Core.Models;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Incident-response pack coverage: the SHA-256 evidence chain (tamper
/// detection), full collection with in-memory collaborators, and verification
/// that flags any post-collection modification.
/// </summary>
public sealed class IncidentResponseTests
{
    private sealed class FakeEventLog : IEventLogService
    {
        public Task RecordAsync(string type, string summary, bool success, string? detail = null, CancellationToken ct = default)
            => Task.CompletedTask;

        public Task<IReadOnlyList<SecurityEvent>> ReadRecentAsync(int count = 200, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<SecurityEvent>>(new List<SecurityEvent>
            {
                new() { Summary = "Sample security event", Success = true }
            });
    }

    private sealed class FakeQuarantine : IQuarantineService
    {
        public bool IsKeyProtectionAvailable => true;

        public Task<OperationResult<IReadOnlyList<QuarantineEntry>>> GetEntriesAsync(CancellationToken ct = default)
            => Task.FromResult(OperationResult<IReadOnlyList<QuarantineEntry>>.Ok(Array.Empty<QuarantineEntry>()));

        public Task<OperationResult<QuarantineEntry>> QuarantineFileAsync(
            string filePath, string ruleOrThreatName, string reason,
            string detectionEngine = "YARA", CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<OperationResult<string>> RestoreFileAsync(string entryId, string? overrideDestinationPath = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<OperationResult> DeletePermanentlyAsync(string entryId, CancellationToken ct = default)
            => throw new NotSupportedException();
    }

    private static IncidentResponseService CreateService(string dir) =>
        new(new FakeEventLog(), new FakeQuarantine(), dir);

    // ------------------------------------------------------------------
    // Pure chain logic
    // ------------------------------------------------------------------

    [Fact]
    public void ApplyChain_IsDeterministicAndOrderSensitive()
    {
        var a = new IncidentManifest
        {
            Items =
            {
                new EvidenceItem { Name = "a.json", Sha256 = "aa" },
                new EvidenceItem { Name = "b.json", Sha256 = "bb" }
            }
        };
        var b = new IncidentManifest
        {
            Items =
            {
                new EvidenceItem { Name = "a.json", Sha256 = "aa" },
                new EvidenceItem { Name = "b.json", Sha256 = "bb" }
            }
        };

        IncidentResponseService.ApplyChain(a);
        IncidentResponseService.ApplyChain(b);

        Assert.Equal(a.RootDigest, b.RootDigest);
        Assert.Equal(64, a.RootDigest.Length);
        Assert.NotEqual(a.Items[0].ChainHash, a.Items[1].ChainHash);

        // Changing ANY recorded hash breaks the root.
        b.Items[1].Sha256 = "cc";
        IncidentResponseService.ApplyChain(b);
        Assert.NotEqual(a.RootDigest, b.RootDigest);
    }

    [Fact]
    public void ApplyChain_EmptyManifest_ProducesEmptyRoot()
    {
        var manifest = new IncidentManifest();
        IncidentResponseService.ApplyChain(manifest);
        Assert.Equal(string.Empty, manifest.RootDigest);
    }

    // ------------------------------------------------------------------
    // Full collect + verify flow
    // ------------------------------------------------------------------

    [Fact]
    public async Task CollectAndVerify_ProducesSealedPack_ThatDetectsTampering()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-ir-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var service = CreateService(dir);

            var collected = await service.CollectAsync("INC-Test-1");

            Assert.True(collected.Success, collected.Message);
            var pack = collected.Value!;
            Assert.True(Directory.Exists(pack.PackDirectory));
            Assert.True(File.Exists(Path.Combine(pack.PackDirectory, "manifest.json")));
            Assert.True(File.Exists(Path.Combine(pack.PackDirectory, "report.html")));
            Assert.True(File.Exists(Path.Combine(pack.PackDirectory, "security-events.json")));
            Assert.True(File.Exists(Path.Combine(pack.PackDirectory, "quarantine.json")));
            Assert.True(pack.Manifest.Items.Count >= 4);
            Assert.Equal(64, pack.Manifest.RootDigest.Length);

            // Untouched pack verifies clean.
            var verified = await service.VerifyPackAsync(pack.PackDirectory);
            Assert.True(verified.Success, verified.Message);
            Assert.True(verified.Value!.Intact);
            Assert.Empty(verified.Value.Problems);

            // Tamper with one evidence file → chain must flag it.
            var victim = Path.Combine(pack.PackDirectory, "security-events.json");
            await File.WriteAllTextAsync(victim, "[]");

            var reverified = await service.VerifyPackAsync(pack.PackDirectory);
            Assert.True(reverified.Success);
            Assert.False(reverified.Value!.Intact);
            Assert.Contains(reverified.Value.Problems, p => p.Contains("security-events.json"));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* temp */ }
        }
    }

    [Fact]
    public async Task Collect_RejectsEmptyCaseId()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-ir-" + Guid.NewGuid().ToString("N"));
        try
        {
            var service = CreateService(dir);
            var result = await service.CollectAsync("  ");
            Assert.False(result.Success);
            Assert.Equal("NO_CASE_ID", result.ErrorCode);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* temp */ }
        }
    }

    [Fact]
    public async Task Collect_IncludesTargetFolderTimeline_WhenProvided()
    {
        var dir = Path.Combine(Path.GetTempPath(), "becetti-ir-" + Guid.NewGuid().ToString("N"));
        var target = Path.Combine(Path.GetTempPath(), "becetti-ir-target-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(target);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(target, "sample.txt"), "evidence");
            var service = CreateService(dir);

            var collected = await service.CollectAsync("INC-Test-2", target);

            Assert.True(collected.Success, collected.Message);
            Assert.True(File.Exists(Path.Combine(collected.Value!.PackDirectory, "target-folder.json")));

            var verified = await service.VerifyPackAsync(collected.Value.PackDirectory);
            Assert.True(verified.Value!.Intact);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* temp */ }
            try { Directory.Delete(target, recursive: true); } catch { /* temp */ }
        }
    }
}
