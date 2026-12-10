using Becetti.Security.Core.Services;
using Microsoft.Win32;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Micro-snapshot rollback coverage: hosts capture/restore/drift detection,
/// registry Run-key dump/restore round-trip against a disposable HKCU test
/// key, and retention trimming. All file state lives in temp directories.
/// </summary>
public sealed class SelfHealingServiceTests : IDisposable
{
    private readonly string _dir;
    private readonly string _hostsPath;
    private readonly string _regKeyPath;

    public SelfHealingServiceTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "becetti-selfheal-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
        _hostsPath = Path.Combine(_dir, "hosts");
        File.WriteAllText(_hostsPath, "127.0.0.1 localhost\n");
        _regKeyPath = @"Software\BecettiSelfHealTest-" + Guid.NewGuid().ToString("N")[..8];
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* temp */ }
        try { Registry.CurrentUser.DeleteSubKeyTree(_regKeyPath, throwOnMissingSubKey: false); } catch { /* temp */ }
    }

    private SelfHealingService CreateService() =>
        new(_dir, _hostsPath, new[] { _regKeyPath });

    [Fact]
    public async Task Snapshot_CapturesHostsAndRegistry_ThenDetectsDrift()
    {
        using var key = Registry.CurrentUser.CreateSubKey(_regKeyPath);
        key.SetValue("BecettiTestApp", @"C:\test\app.exe", RegistryValueKind.String);
        key.Close();

        var service = CreateService();
        var snapshot = await service.TakeSnapshotAsync("test");

        Assert.True(snapshot.Success);
        Assert.Equal(2, snapshot.Value!.Entries.Count);
        Assert.Contains(snapshot.Value.Entries, e => e.Id == "hosts" && e.Kind == "file");
        Assert.Contains(snapshot.Value.Entries, e => e.Kind == "registry" && e.Hive == "HKCU");

        // Everything is intact right after the snapshot.
        var verify = await service.VerifyLatestAsync();
        Assert.True(verify.Success);
        Assert.Equal(0, verify.Value);

        // Tamper with both state items → drift must be reported.
        File.AppendAllText(_hostsPath, "0.0.0.0 evil.example\n");
        using (var key2 = Registry.CurrentUser.OpenSubKey(_regKeyPath, writable: true))
        {
            key2!.SetValue("BecettiTestApp", @"C:\malware.exe", RegistryValueKind.String);
        }

        var drifted = await service.VerifyLatestAsync();
        Assert.True(drifted.Success);
        Assert.Equal(2, drifted.Value);
    }

    [Fact]
    public async Task RestoreLatest_RollsBackHostsAndRegistry()
    {
        using var key = Registry.CurrentUser.CreateSubKey(_regKeyPath);
        key.SetValue("BecettiTestApp", "clean-value", RegistryValueKind.String);
        key.Close();

        var service = CreateService();
        var healed = new List<string>();
        service.SelfHealed += (_, ev) => healed.Add(ev.ItemPath);

        await service.TakeSnapshotAsync("test");

        File.AppendAllText(_hostsPath, "0.0.0.0 evil.example\n");
        using (var key2 = Registry.CurrentUser.OpenSubKey(_regKeyPath, writable: true))
        {
            key2!.SetValue("BecettiTestApp", "evil-value", RegistryValueKind.String);
            key2.SetValue("EvilEntry", "dropper", RegistryValueKind.String);
        }

        var restored = await service.RestoreLatestAsync();

        Assert.True(restored.Success);
        Assert.Equal(2, healed.Count);
        Assert.DoesNotContain("evil.example", File.ReadAllText(_hostsPath));
        using (var key3 = Registry.CurrentUser.OpenSubKey(_regKeyPath, writable: false))
        {
            Assert.Equal("clean-value", key3!.GetValue("BecettiTestApp"));
            Assert.Null(key3.GetValue("EvilEntry"));
        }

        var verify = await service.VerifyLatestAsync();
        Assert.Equal(0, verify.Value);
    }

    [Fact]
    public async Task Trim_KeepsOnlyTheNewestSnapshots()
    {
        var service = CreateService();
        for (var i = 0; i < 5; i++)
        {
            var result = await service.TakeSnapshotAsync($"snap-{i}");
            Assert.True(result.Success);
            await Task.Delay(5); // distinct snapshot ids
        }

        var removed = await service.TrimAsync(keep: 2);
        Assert.Equal(3, removed);

        var remaining = await service.GetSnapshotsAsync();
        Assert.Equal(2, remaining.Count);
    }

    [Fact]
    public async Task Verify_WithoutSnapshots_FailsWithClearCode()
    {
        var service = CreateService();
        var result = await service.VerifyLatestAsync();
        Assert.False(result.Success);
        Assert.Equal("NO_SNAPSHOT", result.ErrorCode);
    }
}
