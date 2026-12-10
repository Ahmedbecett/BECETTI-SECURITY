using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;
using Microsoft.Win32;

namespace Becetti.Security.Core.Services;

/// <summary>One protected state item inside a micro-snapshot.</summary>
public sealed class SnapshotEntry
{
    public string Id { get; set; } = string.Empty;
    /// <summary>"file" or "registry".</summary>
    public string Kind { get; set; } = string.Empty;
    /// <summary>File path, or registry key path (relative to the hive).</summary>
    public string Path { get; set; } = string.Empty;
    /// <summary>Hive name for registry entries ("HKCU").</summary>
    public string? Hive { get; set; }
    public string? Sha256 { get; set; }
    public long SizeBytes { get; set; }
}

/// <summary>Manifest describing one micro-snapshot on disk.</summary>
public sealed class SnapshotManifest
{
    public string Id { get; set; } = string.Empty;
    public DateTimeOffset TakenUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Label { get; set; } = string.Empty;
    public List<SnapshotEntry> Entries { get; set; } = new();
}

/// <summary>Raised after a state item was automatically restored.</summary>
public sealed class SelfHealActionEvent
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public string ItemPath { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
}

/// <summary>
/// Micro-snapshot rollback: periodically captures small, security-critical
/// pieces of system state (the hosts file and the per-user Run keys) and can
/// restore them when a guard reports tampering — the "self-healing" layer
/// behind the existing Hosts/DNS guard. Snapshots are plain files under the
/// app data directory; nothing is uploaded anywhere.
/// </summary>
public interface ISelfHealingService
{
    /// <summary>Raised after an automatic restore actually rewrote an item.</summary>
    event EventHandler<SelfHealActionEvent>? SelfHealed;

    Task<OperationResult<SnapshotManifest>> TakeSnapshotAsync(string label, CancellationToken ct = default);
    Task<IReadOnlyList<SnapshotManifest>> GetSnapshotsAsync(CancellationToken ct = default);
    Task<OperationResult<int>> VerifyLatestAsync(CancellationToken ct = default);
    Task<OperationResult<SnapshotManifest>> RestoreLatestAsync(CancellationToken ct = default);
    Task<OperationResult> RestoreHostsAsync(CancellationToken ct = default);
    Task<int> TrimAsync(int keep = 20, CancellationToken ct = default);
}

public sealed class SelfHealingService : ISelfHealingService
{
    public const string RegistryRunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string RegistryRunOnceKey = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _rootDir;
    private readonly string _hostsPath;
    private readonly string[] _registryKeyPaths;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public SelfHealingService(
        string? dataDirectory = null,
        string? hostsPath = null,
        IReadOnlyList<string>? registryKeyPaths = null)
    {
        var baseDir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BECETTI-SECURITY");
        _rootDir = Path.Combine(baseDir, "selfhealing");
        _hostsPath = hostsPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
        _registryKeyPaths = (registryKeyPaths ?? new[] { RegistryRunKey, RegistryRunOnceKey }).ToArray();
    }

    public event EventHandler<SelfHealActionEvent>? SelfHealed;

    public string SnapshotsDir => Path.Combine(_rootDir, "snapshots");

    public async Task<OperationResult<SnapshotManifest>> TakeSnapshotAsync(string label, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var id = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff");
            var dir = Path.Combine(SnapshotsDir, id);
            Directory.CreateDirectory(dir);

            var manifest = new SnapshotManifest { Id = id, Label = label ?? string.Empty };

            // 1) hosts file
            if (File.Exists(_hostsPath))
            {
                var bytes = await File.ReadAllBytesAsync(_hostsPath, ct).ConfigureAwait(false);
                var backup = Path.Combine(dir, "hosts.bak");
                await File.WriteAllBytesAsync(backup, bytes, ct).ConfigureAwait(false);
                manifest.Entries.Add(new SnapshotEntry
                {
                    Id = "hosts",
                    Kind = "file",
                    Path = _hostsPath,
                    Sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
                    SizeBytes = bytes.LongLength
                });
            }

            // 2) registry Run keys (HKCU only — readable/writable without elevation)
            foreach (var keyPath in _registryKeyPaths)
            {
                var dump = DumpRegistryKey(Registry.CurrentUser, keyPath);
                var fileName = "reg-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyPath)))[..12] + ".json";
                await File.WriteAllTextAsync(Path.Combine(dir, fileName), dump, ct).ConfigureAwait(false);
                manifest.Entries.Add(new SnapshotEntry
                {
                    Id = "reg:" + keyPath,
                    Kind = "registry",
                    Path = keyPath,
                    Hive = "HKCU",
                    Sha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dump))).ToLowerInvariant()
                });
            }

            var manifestPath = Path.Combine(dir, "manifest.json");
            await File.WriteAllTextAsync(manifestPath, JsonSerializer.Serialize(manifest, JsonOptions), ct).ConfigureAwait(false);
            return OperationResult<SnapshotManifest>.Ok(manifest, $"Snapshot {id} taken.");
        }
        catch (Exception ex)
        {
            return OperationResult<SnapshotManifest>.Fail($"Snapshot failed: {ex.Message}", "SNAPSHOT_FAILED");
        }
        finally
        {
            _gate.Release();
        }
    }

    public Task<IReadOnlyList<SnapshotManifest>> GetSnapshotsAsync(CancellationToken ct = default)
    {
        var result = new List<SnapshotManifest>();
        if (Directory.Exists(SnapshotsDir))
        {
            foreach (var dir in Directory.EnumerateDirectories(SnapshotsDir).OrderByDescending(d => d, StringComparer.Ordinal))
            {
                ct.ThrowIfCancellationRequested();
                var manifestPath = Path.Combine(dir, "manifest.json");
                if (!File.Exists(manifestPath))
                    continue;
                try
                {
                    var manifest = JsonSerializer.Deserialize<SnapshotManifest>(File.ReadAllText(manifestPath));
                    if (manifest is not null)
                        result.Add(manifest);
                }
                catch
                {
                    // Skip corrupt manifests — the remaining ones stay usable.
                }
            }
        }
        return Task.FromResult<IReadOnlyList<SnapshotManifest>>(result);
    }

    public async Task<OperationResult<int>> VerifyLatestAsync(CancellationToken ct = default)
    {
        var latest = (await GetSnapshotsAsync(ct).ConfigureAwait(false)).FirstOrDefault();
        if (latest is null)
            return OperationResult<int>.Fail("No snapshot to verify.", "NO_SNAPSHOT");

        var drift = 0;
        foreach (var entry in latest.Entries)
        {
            ct.ThrowIfCancellationRequested();
            if (!await EntryIsIntactAsync(latest, entry, ct).ConfigureAwait(false))
                drift++;
        }
        return OperationResult<int>.Ok(drift, drift == 0 ? "All snapshotted state is intact." : $"{drift} item(s) drifted from the last snapshot.");
    }

    public async Task<OperationResult<SnapshotManifest>> RestoreLatestAsync(CancellationToken ct = default)
    {
        var latest = (await GetSnapshotsAsync(ct).ConfigureAwait(false)).FirstOrDefault();
        if (latest is null)
            return OperationResult<SnapshotManifest>.Fail("No snapshot to restore.", "NO_SNAPSHOT");

        var restored = 0;
        var errors = new List<string>();
        foreach (var entry in latest.Entries)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (entry.Kind == "file")
                {
                    var backup = Path.Combine(Path.Combine(SnapshotsDir, latest.Id), "hosts.bak");
                    if (File.Exists(backup))
                    {
                        File.Copy(backup, entry.Path, overwrite: true);
                        restored++;
                        SelfHealed?.Invoke(this, new SelfHealActionEvent { ItemPath = entry.Path, Detail = "Restored from snapshot " + latest.Id });
                    }
                }
                else if (entry.Kind == "registry")
                {
                    var fileName = "reg-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(entry.Path)))[..12] + ".json";
                    var dumpPath = Path.Combine(Path.Combine(SnapshotsDir, latest.Id), fileName);
                    if (File.Exists(dumpPath))
                    {
                        RestoreRegistryKey(Registry.CurrentUser, entry.Path, File.ReadAllText(dumpPath));
                        restored++;
                        SelfHealed?.Invoke(this, new SelfHealActionEvent { ItemPath = entry.Path, Detail = "Restored from snapshot " + latest.Id });
                    }
                }
            }
            catch (Exception ex)
            {
                errors.Add($"{entry.Path}: {ex.Message}");
            }
        }

        return errors.Count == 0
            ? OperationResult<SnapshotManifest>.Ok(latest, $"Restored {restored} item(s).")
            : OperationResult<SnapshotManifest>.Fail(string.Join("; ", errors), "RESTORE_PARTIAL");
    }

    public async Task<OperationResult> RestoreHostsAsync(CancellationToken ct = default)
    {
        var latest = (await GetSnapshotsAsync(ct).ConfigureAwait(false)).FirstOrDefault();
        if (latest is null)
            return OperationResult.Fail("No snapshot to restore.", "NO_SNAPSHOT");

        var entry = latest.Entries.FirstOrDefault(e => e.Id == "hosts");
        if (entry is null)
            return OperationResult.Fail("The latest snapshot has no hosts entry.", "NO_HOSTS_ENTRY");

        try
        {
            var backup = Path.Combine(Path.Combine(SnapshotsDir, latest.Id), "hosts.bak");
            if (!File.Exists(backup))
                return OperationResult.Fail("Hosts backup missing.", "BACKUP_MISSING");

            File.Copy(backup, _hostsPath, overwrite: true);
            SelfHealed?.Invoke(this, new SelfHealActionEvent { ItemPath = _hostsPath, Detail = "Restored from snapshot " + latest.Id });
            return OperationResult.Ok("hosts file restored from snapshot " + latest.Id);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"hosts restore failed: {ex.Message}", "RESTORE_FAILED");
        }
    }

    public async Task<int> TrimAsync(int keep = 20, CancellationToken ct = default)
    {
        if (keep < 1)
            keep = 1;

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!Directory.Exists(SnapshotsDir))
                return 0;

            var dirs = Directory.EnumerateDirectories(SnapshotsDir).OrderByDescending(d => d, StringComparer.Ordinal).ToList();
            var removed = 0;
            foreach (var dir in dirs.Skip(keep))
            {
                try
                {
                    Directory.Delete(dir, recursive: true);
                    removed++;
                }
                catch
                {
                    // A locked snapshot stays; the next trim retries it.
                }
            }
            return removed;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<bool> EntryIsIntactAsync(SnapshotManifest manifest, SnapshotEntry entry, CancellationToken ct)
    {
        if (entry.Kind == "file")
        {
            if (!File.Exists(entry.Path))
                return false;
            var bytes = await File.ReadAllBytesAsync(entry.Path, ct).ConfigureAwait(false);
            var current = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            return string.Equals(current, entry.Sha256, StringComparison.OrdinalIgnoreCase);
        }

        if (entry.Kind == "registry")
        {
            var fileName = "reg-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(entry.Path)))[..12] + ".json";
            var dumpPath = Path.Combine(Path.Combine(SnapshotsDir, manifest.Id), fileName);
            if (!File.Exists(dumpPath))
                return false;
            var currentDump = DumpRegistryKey(Registry.CurrentUser, entry.Path);
            return string.Equals(
                Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(currentDump))),
                entry.Sha256,
                StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    /// <summary>Serializable registry value payload (tuples are not round-tripped by System.Text.Json).</summary>
    public sealed class RegValueDump
    {
        public string Kind { get; set; } = string.Empty;
        public string Value { get; set; } = string.Empty;
    }

    /// <summary>Dumps all values of an HKCU key as deterministic JSON (sorted by name).</summary>
    internal static string DumpRegistryKey(RegistryKey hive, string keyPath)
    {
        using var key = hive.OpenSubKey(keyPath, writable: false);
        var values = new SortedDictionary<string, RegValueDump>(StringComparer.Ordinal);
        if (key is not null)
        {
            foreach (var name in key.GetValueNames())
            {
                var kind = key.GetValueKind(name).ToString();
                var raw = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                values[name] = new RegValueDump { Kind = kind, Value = raw?.ToString() ?? string.Empty };
            }
        }

        return JsonSerializer.Serialize(values, JsonOptions);
    }

    /// <summary>Restores a key's values from a dump; values missing from the dump are deleted.</summary>
    internal static void RestoreRegistryKey(RegistryKey hive, string keyPath, string dumpJson)
    {
        var values = JsonSerializer.Deserialize<SortedDictionary<string, RegValueDump>>(dumpJson)
            ?? new SortedDictionary<string, RegValueDump>(StringComparer.Ordinal);

        using var key = hive.CreateSubKey(keyPath, writable: true);
        if (key is null)
            throw new InvalidOperationException($"Cannot open registry key {keyPath} for writing.");

        foreach (var existing in key.GetValueNames())
        {
            if (!values.ContainsKey(existing))
                key.DeleteValue(existing, throwOnMissingValue: false);
        }

        foreach (var (name, payload) in values)
        {
            if (!Enum.TryParse<RegistryValueKind>(payload.Kind, out var kind))
                kind = RegistryValueKind.String;
            key.SetValue(name, payload.Value, kind);
        }
    }
}
