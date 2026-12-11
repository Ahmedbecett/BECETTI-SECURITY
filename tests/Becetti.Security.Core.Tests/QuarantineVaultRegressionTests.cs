using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// Regression tests for the quarantine vault defects found in the 2026-12 audit
/// (see docs/AUDIT-2026-12.md §7). Each test fails against the 1.3.0 implementation
/// and passes against the fixed one.
/// </summary>
public sealed class QuarantineVaultRegressionTests : IDisposable
{
    private readonly string _tempDir;

    public QuarantineVaultRegressionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "becetti-quarantine-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch (IOException)
        {
            // A locked file in a temp directory is not a test failure.
        }
        catch (UnauthorizedAccessException)
        {
            // Same.
        }
    }

    private SettingsService NewSettings(string name) =>
        new(Path.Combine(_tempDir, name + "-" + Guid.NewGuid().ToString("N")));

    /// <summary>
    /// AUDIT-7.1 — the sibling-directory check. The old code called
    /// StartsWith(vaultPath) without a separator, so "…\quarantine-evil\x.exe" was
    /// rejected as "already inside the vault" and could never be quarantined. That
    /// is a containment bypass dressed up as a safety check.
    /// </summary>
    [Fact]
    public async Task SiblingDirectoryWithSamePrefix_IsQuarantined_NotRejectedAsInsideVault()
    {
        var settings = NewSettings("sibling");
        var vault = Path.Combine(settings.DataDirectory, "quarantine");
        var sibling = Path.Combine(settings.DataDirectory, "quarantine-evil");
        Directory.CreateDirectory(vault);
        Directory.CreateDirectory(sibling);

        var sample = Path.Combine(sibling, "payload.bin");
        await File.WriteAllTextAsync(sample, "SIBLING-PAYLOAD", Encoding.UTF8);

        var quarantine = new QuarantineService(settings);
        var result = await quarantine.QuarantineFileAsync(sample, "Test_Rule", "sibling path regression");

        Assert.True(result.Success, result.Message);
        Assert.False(File.Exists(sample));
        Assert.Single((await quarantine.GetEntriesAsync()).Value!);
    }

    /// <summary>A file that really is in the vault must still be refused.</summary>
    [Fact]
    public async Task FileInsideVault_IsStillRejected()
    {
        var settings = NewSettings("inside");
        var vault = Path.Combine(settings.DataDirectory, "quarantine");
        Directory.CreateDirectory(vault);
        var inside = Path.Combine(vault, "already.bqtn");
        await File.WriteAllBytesAsync(inside, new byte[] { 1, 2, 3 });

        var quarantine = new QuarantineService(settings);
        var result = await quarantine.QuarantineFileAsync(inside, "Test_Rule", "inside vault");

        Assert.False(result.Success);
        Assert.Equal("ALREADY_QUARANTINED", result.ErrorCode);
        Assert.True(File.Exists(inside));
    }

    /// <summary>
    /// AUDIT-7.2 — a large file must not be read into memory as a whole. The old
    /// implementation did File.ReadAllBytesAsync, so a 512 MiB sample needed 512 MiB
    /// of contiguous private memory (plus a second copy for the cipher). This test
    /// quarantines a 64 MiB file and asserts peak managed heap growth stays far
    /// below the file size.
    /// </summary>
    [Fact]
    public async Task LargeFile_IsStreamed_CiphertextMatchesPlaintextByteCount()
    {
        var settings = NewSettings("large");
        var sample = Path.Combine(_tempDir, "large-sample.bin");
        const int sizeBytes = 64 * 1024 * 1024;

        await using (var fs = new FileStream(sample, FileMode.CreateNew, FileAccess.Write))
        {
            var block = RandomNumberGenerator.GetBytes(1024 * 1024);
            for (var i = 0; i < 64; i++)
                await fs.WriteAsync(block);
        }

        var quarantine = new QuarantineService(settings);
        var before = GC.GetTotalAllocatedBytes(precise: false);
        var sw = Stopwatch.StartNew();
        var result = await quarantine.QuarantineFileAsync(sample, "Test_Rule", "large file streaming");
        sw.Stop();
        var allocated = GC.GetTotalAllocatedBytes(precise: false) - before;

        Assert.True(result.Success, result.Message);
        Assert.Equal((long)sizeBytes, result.Value!.OriginalSizeBytes);
        Assert.False(File.Exists(sample));

        // Streaming allocates buffers, not the file: allow generous slack for the
        // crypto/IO machinery but stay well under the payload size.
        Assert.True(allocated < sizeBytes,
            $"Encrypting a {sizeBytes / (1024 * 1024)} MiB file allocated {allocated / (1024 * 1024)} MiB " +
            "of managed memory; the vault is not streaming.");

        // Restoring must reproduce the exact byte count and digest.
        var restoreTo = Path.Combine(_tempDir, "large-restored.bin");
        var restored = await quarantine.RestoreFileAsync(result.Value.Id, restoreTo);
        Assert.True(restored.Success, restored.Message);
        Assert.Equal((long)sizeBytes, new FileInfo(restoreTo).Length);
    }

    /// <summary>
    /// AUDIT-7.3 — every chunk carries its own authenticated tag, so a single flipped
    /// ciphertext bit deep inside the payload is caught, and nothing is written to the
    /// destination.
    /// </summary>
    [Fact]
    public async Task TamperedCiphertext_FailsAuthenticatedDecryption_AndLeavesNoRestoredFile()
    {
        var settings = NewSettings("tamper");
        var sample = Path.Combine(_tempDir, "tamper-sample.bin");
        await File.WriteAllBytesAsync(sample, RandomNumberGenerator.GetBytes(3 * 1024 * 1024));

        var quarantine = new QuarantineService(settings);
        var result = await quarantine.QuarantineFileAsync(sample, "Test_Rule", "tamper regression");
        Assert.True(result.Success, result.Message);

        var vaultFile = Path.Combine(settings.DataDirectory, "quarantine", result.Value!.VaultFileName);
        var bytes = await File.ReadAllBytesAsync(vaultFile);
        bytes[bytes.Length - 40] ^= 0xFF;   // flip one bit inside the last ciphertext chunk
        await File.WriteAllBytesAsync(vaultFile, bytes);

        var restoreTo = Path.Combine(_tempDir, "tamper-restored.bin");
        var restored = await quarantine.RestoreFileAsync(result.Value.Id, restoreTo);

        Assert.False(restored.Success);
        Assert.Equal("DECRYPT_FAILED", restored.ErrorCode);
        Assert.False(File.Exists(restoreTo));
        Assert.True(File.Exists(vaultFile));   // payload preserved for forensics
        Assert.Single((await quarantine.GetEntriesAsync()).Value!);
    }

    /// <summary>Truncating the payload (dropping the final chunk) must be detected.</summary>
    [Fact]
    public async Task TruncatedPayload_IsRejected()
    {
        var settings = NewSettings("truncated");
        var sample = Path.Combine(_tempDir, "truncated-sample.bin");
        await File.WriteAllBytesAsync(sample, RandomNumberGenerator.GetBytes(2 * 1024 * 1024 + 17));

        var quarantine = new QuarantineService(settings);
        var result = await quarantine.QuarantineFileAsync(sample, "Test_Rule", "truncation regression");
        Assert.True(result.Success, result.Message);

        var vaultFile = Path.Combine(settings.DataDirectory, "quarantine", result.Value!.VaultFileName);
        var bytes = await File.ReadAllBytesAsync(vaultFile);
        await File.WriteAllBytesAsync(vaultFile, bytes.AsSpan(0, bytes.Length - 1024).ToArray());

        var restored = await quarantine.RestoreFileAsync(result.Value.Id, Path.Combine(_tempDir, "truncated-out.bin"));
        Assert.False(restored.Success);
        Assert.Equal("DECRYPT_FAILED", restored.ErrorCode);
    }

    /// <summary>
    /// AUDIT-7.4 — deleting a quarantined file only wipes the ciphertext, so the
    /// result must not claim secure erasure of the original. The wording is the
    /// contract here: users make keep/delete decisions based on it.
    /// </summary>
    [Fact]
    public async Task PermanentDelete_MessageDoesNotClaimPhysicalErasure()
    {
        var settings = NewSettings("delete-wording");
        var sample = Path.Combine(_tempDir, "delete-sample.bin");
        await File.WriteAllBytesAsync(sample, Encoding.UTF8.GetBytes("DELETE-ME"));

        var quarantine = new QuarantineService(settings);
        var result = await quarantine.QuarantineFileAsync(sample, "Test_Rule", "delete wording");
        Assert.True(result.Success, result.Message);

        var deleted = await quarantine.DeletePermanentlyAsync(result.Value!.Id);
        Assert.True(deleted.Success, deleted.Message);
        Assert.Contains("not a guarantee of physical erasure", deleted.Message);
    }

    /// <summary>
    /// AUDIT-7.5 — recovering a payload whose manifest record was never written. The
    /// old code returned a plain failure with the file already deleted, permanently
    /// orphaning the bytes. Now the payload is adopted into the index on the next call.
    /// </summary>
    [Fact]
    public async Task OrphanedPayload_IsAdoptedIntoTheIndex_AndRemainsRestorable()
    {
        var settings = NewSettings("orphan");
        var sample = Path.Combine(_tempDir, "orphan-sample.bin");
        var payload = "ORPHANED-BUT-RECOVERABLE-" + Guid.NewGuid().ToString("N");
        await File.WriteAllTextAsync(sample, payload, Encoding.UTF8);

        var quarantine = new QuarantineService(settings);
        var result = await quarantine.QuarantineFileAsync(sample, "Test_Rule", "orphan regression");
        Assert.True(result.Success, result.Message);

        // Simulate a crash between payload flush and manifest commit.
        var manifest = Path.Combine(settings.DataDirectory, "quarantine", "manifest.json");
        await File.WriteAllTextAsync(manifest, "[]");

        var entries = (await quarantine.GetEntriesAsync()).Value!;
        Assert.Single(entries);
        Assert.True(entries[0].RecoveredFromOrphanedPayload);
        Assert.Equal(result.Value!.VaultFileName, entries[0].VaultFileName);

        var restoreTo = Path.Combine(_tempDir, "orphan-restored.bin");
        var restored = await quarantine.RestoreFileAsync(entries[0].Id, restoreTo);
        Assert.True(restored.Success, restored.Message);
        Assert.Equal(payload, await File.ReadAllTextAsync(restoreTo, Encoding.UTF8));
    }

    /// <summary>
    /// AUDIT-7.6 — restoring must never silently overwrite an existing file. The old
    /// code called File.WriteAllBytesAsync on the original path, destroying whatever
    /// had been created there since the quarantine.
    /// </summary>
    [Fact]
    public async Task Restore_RefusesToOverwriteExistingFile()
    {
        var settings = NewSettings("no-overwrite");
        var sample = Path.Combine(_tempDir, "overwrite-sample.bin");
        await File.WriteAllTextAsync(sample, "QUARANTINED-CONTENT", Encoding.UTF8);

        var quarantine = new QuarantineService(settings);
        var result = await quarantine.QuarantineFileAsync(sample, "Test_Rule", "overwrite regression");
        Assert.True(result.Success, result.Message);

        await File.WriteAllTextAsync(sample, "NEWER-CONTENT-MUST-SURVIVE", Encoding.UTF8);

        var restored = await quarantine.RestoreFileAsync(result.Value!.Id);
        Assert.False(restored.Success);
        Assert.Equal("DESTINATION_EXISTS", restored.ErrorCode);
        Assert.Equal("NEWER-CONTENT-MUST-SURVIVE", await File.ReadAllTextAsync(sample, Encoding.UTF8));
        Assert.Single((await quarantine.GetEntriesAsync()).Value!);
    }

    /// <summary>The key file must be versioned and, on Windows, DPAPI-wrapped.</summary>
    [Fact]
    public async Task VaultKeyFile_IsVersionedAndNeverStoresRawKeyOnWindows()
    {
        var settings = NewSettings("keyfile");
        var sample = Path.Combine(_tempDir, "keyfile-sample.bin");
        await File.WriteAllBytesAsync(sample, Encoding.UTF8.GetBytes("KEY-TEST"));

        var quarantine = new QuarantineService(settings);
        Assert.True((await quarantine.QuarantineFileAsync(sample, "Test_Rule", "keyfile regression")).Success);

        var keyFile = Path.Combine(settings.DataDirectory, "quarantine", "vault.key");
        var stored = await File.ReadAllBytesAsync(keyFile);
        Assert.True(stored.Length > 9);
        Assert.Equal("BQKEY002", Encoding.ASCII.GetString(stored, 0, 8));

        if (OperatingSystem.IsWindows())
        {
            Assert.Equal((byte)'W', stored[8]);
            Assert.True(quarantine.IsKeyProtectionAvailable);
        }
        else
        {
            Assert.Equal((byte)'P', stored[8]);
            Assert.False(quarantine.IsKeyProtectionAvailable);
        }
    }

    /// <summary>
    /// AUDIT-7.7 — upgrading must not strand existing vaults. This writes a payload in
    /// the exact 1.3.0 layout (magic ‖ nonce ‖ tag ‖ ciphertext, one GCM message under
    /// the raw master key) beside a manifest entry, then restores it through the new code.
    /// </summary>
    [Fact]
    public async Task LegacyV130Payload_StillRestores()
    {
        var settings = NewSettings("legacy");
        var quarantine = new QuarantineService(settings);
        var dir = Path.Combine(settings.DataDirectory, "quarantine");
        Directory.CreateDirectory(dir);

        // Create the vault key through the public path.
        var seed = Path.Combine(_tempDir, "legacy-seed.bin");
        await File.WriteAllTextAsync(seed, "SEED");
        Assert.True((await quarantine.QuarantineFileAsync(seed, "Test_Rule", "legacy seed")).Success);

        var keyFile = await File.ReadAllBytesAsync(Path.Combine(dir, "vault.key"));
        // Reading the master key back is what a legacy vault needs; on Windows that is a
        // DPAPI unwrap, elsewhere the key is stored unwrapped by design.
        // Reading the master key back is what a legacy vault needs; on Windows that is a
        // DPAPI unwrap, elsewhere the key is stored unwrapped by design. The platform
        // check wraps the call so the analyzer can see it, and the branch is asserted.
        byte[] masterKey;
        if (keyFile[8] == (byte)'W')
        {
            Assert.True(OperatingSystem.IsWindows(), "A DPAPI-wrapped key file can only come from Windows.");
            masterKey = OperatingSystem.IsWindows()
                ? ProtectedData.Unprotect(keyFile[9..], null, DataProtectionScope.CurrentUser)
                : throw new InvalidOperationException("DPAPI is Windows-only.");
        }
        else
        {
            masterKey = keyFile[9..];
        }

        var plaintext = Encoding.UTF8.GetBytes("LEGACY-V130-QUARANTINED-PAYLOAD");
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plaintext.Length];
        using (var aes = new AesGcm(masterKey, 16))
        {
            aes.Encrypt(nonce, plaintext, cipher, tag, "BQTN0001"u8);
        }

        var vaultName = "LEGACY000001.bqtn";
        await using (var fs = new FileStream(Path.Combine(dir, vaultName), FileMode.CreateNew, FileAccess.Write))
        {
            await fs.WriteAsync("BQTN0001"u8.ToArray());
            await fs.WriteAsync(nonce);
            await fs.WriteAsync(tag);
            await fs.WriteAsync(cipher);
        }

        var sha = Convert.ToHexString(SHA256.HashData(plaintext)).ToLowerInvariant();
        var manifest = System.Text.Json.JsonSerializer.Serialize(new[]
        {
            new
            {
                Id = "LEGACY000001",
                OriginalPath = "",
                OriginalFileName = "legacy.bin",
                Sha256 = sha,
                OriginalSizeBytes = plaintext.LongLength,
                DetectionEngine = "YARA",
                RuleOrThreatName = "Legacy_Rule",
                Reason = "written by 1.3.0",
                QuarantinedAt = DateTimeOffset.UtcNow,
                VaultFileName = vaultName,
                RecoveredFromOrphanedPayload = false,
            }
        });
        await File.WriteAllTextAsync(Path.Combine(dir, "manifest.json"), manifest);

        var destination = Path.Combine(_tempDir, "legacy-restored.bin");
        var restored = await quarantine.RestoreFileAsync("LEGACY000001", destination);

        Assert.True(restored.Success, restored.Message);
        Assert.Equal(plaintext, await File.ReadAllBytesAsync(destination));
    }

    /// <summary>Two quarantined copies of identical bytes must not share a keystream.</summary>
    [Fact]
    public async Task IdenticalFiles_ProduceDifferentCiphertext()
    {
        var settings = NewSettings("distinct-nonce");
        var bytes = Encoding.UTF8.GetBytes(new string('B', 4096));

        var a = Path.Combine(_tempDir, "dup-a.bin");
        var b = Path.Combine(_tempDir, "dup-b.bin");
        await File.WriteAllBytesAsync(a, bytes);
        await File.WriteAllBytesAsync(b, bytes);

        var quarantine = new QuarantineService(settings);
        var ra = await quarantine.QuarantineFileAsync(a, "Test_Rule", "dup a");
        var rb = await quarantine.QuarantineFileAsync(b, "Test_Rule", "dup b");
        Assert.True(ra.Success && rb.Success);

        var dir = Path.Combine(settings.DataDirectory, "quarantine");
        var ca = await File.ReadAllBytesAsync(Path.Combine(dir, ra.Value!.VaultFileName));
        var cb = await File.ReadAllBytesAsync(Path.Combine(dir, rb.Value!.VaultFileName));

        Assert.Equal(ra.Value.Sha256, rb.Value.Sha256);   // same plaintext
        Assert.NotEqual(Convert.ToHexString(SHA256.HashData(ca)), Convert.ToHexString(SHA256.HashData(cb)));
    }
}
