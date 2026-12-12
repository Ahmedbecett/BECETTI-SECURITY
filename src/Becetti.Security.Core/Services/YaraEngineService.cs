using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Real, local native YARA engine integration for BECETTI SECURITY.
/// Uses VirusTotal's official YARA x64 native binaries (yara64.exe &amp; yarac64.exe)
/// via managed process isolation:
/// - Every .yar / .yara rule file is validated individually with yarac64.exe BEFORE loading.
/// - Invalid, corrupt, or outdated rules (including rules using unsupported modules) are
///   isolated with their exact compiler diagnostics and NEVER break the scanner.
/// - Valid rules are compiled into a binary .yarc bundle with unique per-file namespaces
///   so rule names across different files never collide.
/// - File and directory scans execute yara64.exe locally with -C -m -s -g and return
///   100% real detection verdicts, rule descriptions, metadata, tags, and matched indicators.
/// </summary>
public sealed class YaraEngineService : IYaraEngineService
{
    private const int MaxRuleFileDownloadBytes = 2 * 1024 * 1024; // 2 MB per remote rule file
    private const int MaxRuleArchiveDownloadBytes = 25 * 1024 * 1024; // Bounded community archive download
    private const long MaxRuleArchiveExpandedBytes = 50L * 1024 * 1024;
    private const int MaxRuleArchiveEntries = 2000;
    private const int MaxScanFiles = 20_000;
    private const int MaxNativeStdoutCharacters = 2 * 1024 * 1024;
    private const int MaxNativeStderrCharacters = 256 * 1024;
    private const int MaxScanFileBytes = 100 * 1024 * 1024; // Skip single files > 100 MB with honest warning
    private static readonly TimeSpan VersionTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan CompileTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan SingleFileScanTimeout = TimeSpan.FromSeconds(30);

    private static readonly Regex RuleDeclarationRegex = new(
        @"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)",
        RegexOptions.Multiline | RegexOptions.Compiled);

    private static readonly Regex MatchedStringLineRegex = new(
        @"^(0x[0-9a-fA-F]+):(\$[A-Za-z0-9_]*):\s*(.*)$",
        RegexOptions.Compiled);

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly HttpClient _http;
    private readonly ISettingsService _settings;
    private readonly string? _explicitYaraPath;
    private readonly string? _explicitYaracPath;
    private readonly string? _explicitBundledRulesDir;
    private readonly SemaphoreSlim _rulesLock = new(1, 1);
    private readonly SemaphoreSlim _exclusionsLock = new(1, 1);
    private List<YaraFalsePositiveExclusion> _falsePositiveExclusions = new();

    private string? _cachedVersion;
    private string? _cachedBuildOrigin;
    private DateTimeOffset? _lastCompiledAt;
    private YaraRuleStoreState _storeState = new();

    public YaraEngineService(
        HttpClient http,
        ISettingsService settings,
        string? yaraExecutablePath = null,
        string? yaracExecutablePath = null,
        string? bundledRulesDirectory = null)
    {
        _http = http;
        _settings = settings;
        _explicitYaraPath = yaraExecutablePath;
        _explicitYaracPath = yaracExecutablePath;
        _explicitBundledRulesDir = bundledRulesDirectory;
    }

    public IReadOnlyList<YaraTrustedRepository> TrustedRepositories { get; } = new[]
    {
        new YaraTrustedRepository
        {
            Id = "neo23x0-signature-base",
            Name = "Neo23x0 / signature-base (Nextron Systems)",
            Description = "Trusted open-source YARA detection rules for webshells, ransomware indicators, exploit kits, and suspicious tools.",
            RepositoryUrl = "https://github.com/Neo23x0/signature-base",
            License = "Detection Rule License (DRL) 1.1 / Apache-2.0",
            // 1.2.0 supply-chain hardening: raw URLs are pinned to a specific
            // commit of the default branch instead of the moving "master" ref,
            // so a compromised upstream branch can never silently change what
            // this app downloads. Refresh the pin deliberately when updating.
            RuleFileUrls = new[]
            {
                "https://raw.githubusercontent.com/Neo23x0/signature-base/06a9af77fab17c5492b27f7b921fa4907721a1ca/yara/gen_webshells.yar",
                "https://raw.githubusercontent.com/Neo23x0/signature-base/06a9af77fab17c5492b27f7b921fa4907721a1ca/yara/gen_powershell_susp.yar",
                "https://raw.githubusercontent.com/Neo23x0/signature-base/06a9af77fab17c5492b27f7b921fa4907721a1ca/yara/crime_ransomware_general.yar",
                "https://raw.githubusercontent.com/Neo23x0/signature-base/06a9af77fab17c5492b27f7b921fa4907721a1ca/yara/gen_loaders.yar"
            }
        },
        new YaraTrustedRepository
        {
            Id = "yara-forge-core",
            Name = "YARA Forge — curated Core rules",
            Description = "Curated tiered rules built from vetted community sources by YARA Forge. Each extracted .yar/.yara file is size-bounded and compiled with the local yarac64 before activation.",
            RepositoryUrl = "https://github.com/YARAHQ/yara-forge",
            License = "GPL-3.0 project; review each upstream rule source and license before use",
            RuleArchiveUrl = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
        },
        new YaraTrustedRepository
        {
            Id = "yara-rules-community",
            Name = "Yara-Rules / rules (Community Repository)",
            Description = "Community-maintained open-source YARA rule sets covering webshells, capabilities, and suspicious scripts.",
            RepositoryUrl = "https://github.com/Yara-Rules/rules",
            License = "GPL-2.0 / Community Open Source",
            // 1.2.0: pinned to a specific commit of master (see above).
            RuleFileUrls = new[]
            {
                "https://raw.githubusercontent.com/Yara-Rules/rules/0f93570194a80d2f2032869055808b0ddcdfb360/webshells/WShell_PHP_in_images.yar",
                "https://raw.githubusercontent.com/Yara-Rules/rules/0f93570194a80d2f2032869055808b0ddcdfb360/webshells/WShell_ChinaChopper.yar",
                "https://raw.githubusercontent.com/Yara-Rules/rules/0f93570194a80d2f2032869055808b0ddcdfb360/malware/RANSOM_WannaCry.yar",
                "https://raw.githubusercontent.com/Yara-Rules/rules/0f93570194a80d2f2032869055808b0ddcdfb360/malware/RANSOM_Locky.yar"
            }
        }
    };

    private string YaraRootDir => Path.Combine(_settings.DataDirectory, "yara");
    private string BundledRulesStoreDir => Path.Combine(YaraRootDir, "rules", "bundled");
    private string UserRulesStoreDir => Path.Combine(YaraRootDir, "rules", "user");
    private string RepoRulesStoreDir => Path.Combine(YaraRootDir, "rules", "repository");
    private string CompiledDir => Path.Combine(YaraRootDir, "compiled");
    private string CompiledBundlePath => Path.Combine(CompiledDir, "active_rules.yarc");
    private string StoreStatePath => Path.Combine(YaraRootDir, "rules-state.json");
    private string FalsePositiveExclusionsPath => Path.Combine(YaraRootDir, "false-positive-exclusions.json");

    internal string? FindYaraExecutable() => FindBinary(_explicitYaraPath, "yara64.exe", "yara.exe", "yara");
    internal string? FindYaracExecutable() => FindBinary(_explicitYaracPath, "yarac64.exe", "yarac.exe", "yarac");

    private string? FindBinary(string? explicitPath, params string[] names)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath) && File.Exists(explicitPath))
            return explicitPath;

        var candidateDirs = new List<string>();
        var envNativeDir = Environment.GetEnvironmentVariable("BECETTI_YARA_NATIVE_DIR");
        if (!string.IsNullOrWhiteSpace(envNativeDir))
            candidateDirs.Add(envNativeDir);

        candidateDirs.AddRange(new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Native", "yara", "win-x64"),
            Path.Combine(AppContext.BaseDirectory, "Native", "yara"),
            AppContext.BaseDirectory,
            Path.Combine(YaraRootDir, "bin")
        });

        // Also support running tests directly from repo tree
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 6 && current is not null; i++)
        {
            var repoNative = Path.Combine(current.FullName, "src", "Becetti.Security.App", "Native", "yara", "win-x64");
            if (Directory.Exists(repoNative))
            {
                candidateDirs.Add(repoNative);
                break;
            }
            current = current.Parent;
        }

        foreach (var dir in candidateDirs)
        {
            foreach (var name in names)
            {
                var full = Path.Combine(dir, name);
                if (File.Exists(full))
                    return full;
            }
        }

        // Check PATH as a last resort
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv))
        {
            foreach (var segment in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmed = segment.Trim();
                foreach (var name in names)
                {
                    try
                    {
                        var full = Path.Combine(trimmed, name);
                        if (File.Exists(full))
                            return full;
                    }
                    catch
                    {
                        // Ignore malformed PATH segments
                    }
                }
            }
        }

        return null;
    }

    private string? FindBundledRulesSourceDirectory()
    {
        if (!string.IsNullOrWhiteSpace(_explicitBundledRulesDir) && Directory.Exists(_explicitBundledRulesDir))
            return _explicitBundledRulesDir;

        var direct = Path.Combine(AppContext.BaseDirectory, "Rules", "yara");
        if (Directory.Exists(direct))
            return direct;

        var current = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 6 && current is not null; i++)
        {
            var candidate = Path.Combine(current.FullName, "src", "Becetti.Security.App", "Rules", "yara");
            if (Directory.Exists(candidate))
                return candidate;
            current = current.Parent;
        }

        return null;
    }

    public async Task<OperationResult<YaraEngineInfo>> InitializeAsync(CancellationToken ct = default)
    {
        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();
            SyncBundledRulesUnlocked();
            return await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _rulesLock.Release();
        }
    }

    public async Task<OperationResult<YaraEngineInfo>> GetEngineInfoAsync(CancellationToken ct = default)
    {
        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();
            SyncBundledRulesUnlocked();

            var info = await BuildEngineInfoUnlockedAsync(ct).ConfigureAwait(false);
            return info.IsAvailable
                ? OperationResult<YaraEngineInfo>.Ok(info, $"Native YARA engine {info.Version} is ready.")
                : OperationResult<YaraEngineInfo>.Fail(info.Error ?? "Native YARA binaries were not found.", "YARA_MISSING");
        }
        finally
        {
            _rulesLock.Release();
        }
    }

    public async Task<OperationResult<IReadOnlyList<YaraRuleFileInfo>>> GetRuleFilesAsync(CancellationToken ct = default)
    {
        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();
            SyncBundledRulesUnlocked();
            var list = EnumerateRuleFilesUnlocked();
            return OperationResult<IReadOnlyList<YaraRuleFileInfo>>.Ok(list, $"Found {list.Count} YARA rule file(s).");
        }
        finally
        {
            _rulesLock.Release();
        }
    }

    public async Task<OperationResult<YaraRuleValidationResult>> ValidateRuleFileAsync(string ruleFilePath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(ruleFilePath) || !File.Exists(ruleFilePath))
            return OperationResult<YaraRuleValidationResult>.Fail("Rule file does not exist.", "FILE_NOT_FOUND");

        if (!IsSupportedRuleExtension(ruleFilePath))
            return OperationResult<YaraRuleValidationResult>.Fail("Only .yar and .yara rule files are supported.", "INVALID_EXTENSION");

        var yarac = FindYaracExecutable();
        if (yarac is null)
            return OperationResult<YaraRuleValidationResult>.Fail("Native YARA compiler (yarac64.exe) was not found.", "YARA_MISSING");

        var result = await CompileSingleRuleForValidationAsync(yarac, ruleFilePath, ct).ConfigureAwait(false);
        return result.IsValid
            ? OperationResult<YaraRuleValidationResult>.Ok(result, $"Rule file validated cleanly ({result.RuleCount} rule(s)).")
            : OperationResult<YaraRuleValidationResult>.Fail(result.ErrorMessage ?? "YARA rule compilation failed.", "INVALID_RULE");
    }

    public async Task<OperationResult<YaraRuleFileInfo>> ImportRuleFileAsync(string sourceFilePath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(sourceFilePath) || !File.Exists(sourceFilePath))
            return OperationResult<YaraRuleFileInfo>.Fail("Selected rule file was not found.", "FILE_NOT_FOUND");

        if (!IsSupportedRuleExtension(sourceFilePath))
            return OperationResult<YaraRuleFileInfo>.Fail("Only .yar and .yara files can be imported.", "INVALID_EXTENSION");

        // Validate BEFORE loading into the active rules directory (Req 10 & 11)
        var validation = await ValidateRuleFileAsync(sourceFilePath, ct).ConfigureAwait(false);
        if (!validation.Success || validation.Value is null || !validation.Value.IsValid)
        {
            return OperationResult<YaraRuleFileInfo>.Fail(
                $"Rule rejected before loading — invalid YARA syntax or unsupported module: {validation.Message}",
                "INVALID_RULE");
        }

        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();

            var safeFileName = SanitizeRuleFileName(Path.GetFileName(sourceFilePath));
            var destPath = Path.Combine(UserRulesStoreDir, safeFileName);
            File.Copy(sourceFilePath, destPath, overwrite: true);

            var ruleId = MakeRuleId(YaraRuleSource.User, safeFileName);
            _storeState.DisabledRuleIds.Remove(ruleId);
            _storeState.ValidationCache[ruleId] = new CachedRuleValidation
            {
                Sha256 = ComputeFileSha256(destPath),
                IsValid = true,
                RuleNames = validation.Value.RuleNames.ToList(),
                LastValidatedAt = DateTimeOffset.UtcNow
            };
            SaveStoreStateUnlocked();

            await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);

            var imported = EnumerateRuleFilesUnlocked().FirstOrDefault(r => r.Id == ruleId);
            if (imported is null)
                return OperationResult<YaraRuleFileInfo>.Fail("Rule was copied but could not be indexed.", "IMPORT_ERROR");

            return OperationResult<YaraRuleFileInfo>.Ok(
                imported,
                $"Validated and imported '{imported.FileName}' ({imported.RuleCount} rule(s)).");
        }
        finally
        {
            _rulesLock.Release();
        }
    }

    public async Task<OperationResult<YaraEngineInfo>> SetRuleEnabledAsync(string ruleId, bool enabled, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
            return OperationResult<YaraEngineInfo>.Fail("Rule identifier is required.", "INVALID_ARGUMENT");

        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();

            if (enabled)
                _storeState.DisabledRuleIds.Remove(ruleId);
            else
                _storeState.DisabledRuleIds.Add(ruleId);

            SaveStoreStateUnlocked();
            return await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _rulesLock.Release();
        }
    }

    public async Task<OperationResult<YaraEngineInfo>> RemoveRuleFileAsync(string ruleId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
            return OperationResult<YaraEngineInfo>.Fail("Rule identifier is required.", "INVALID_ARGUMENT");

        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();

            var target = EnumerateRuleFilesUnlocked().FirstOrDefault(r => r.Id == ruleId);
            if (target is null)
                return OperationResult<YaraEngineInfo>.Fail("Rule file was not found.", "FILE_NOT_FOUND");

            if (!target.CanDelete)
                return OperationResult<YaraEngineInfo>.Fail("Bundled baseline rules cannot be deleted; disable them instead.", "BUNDLED_PROTECTED");

            if (File.Exists(target.FullPath))
                File.Delete(target.FullPath);

            _storeState.DisabledRuleIds.Remove(ruleId);
            _storeState.ValidationCache.Remove(ruleId);
            SaveStoreStateUnlocked();

            return await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _rulesLock.Release();
        }
    }

    public async Task<OperationResult<YaraEngineInfo>> RebuildCompiledRulesAsync(CancellationToken ct = default)
    {
        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();
            SyncBundledRulesUnlocked();
            return await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _rulesLock.Release();
        }
    }

    public async Task<OperationResult<IReadOnlyList<YaraFalsePositiveExclusion>>> GetFalsePositiveExclusionsAsync(CancellationToken ct = default)
    {
        await _exclusionsLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            LoadFalsePositiveExclusionsUnlocked();
            return OperationResult<IReadOnlyList<YaraFalsePositiveExclusion>>.Ok(
                _falsePositiveExclusions.ToArray(),
                $"Loaded {_falsePositiveExclusions.Count} exact-file YARA false-positive exception(s).");
        }
        catch (Exception ex)
        {
            return OperationResult<IReadOnlyList<YaraFalsePositiveExclusion>>.Fail(
                $"Could not read YARA false-positive exceptions: {ex.Message}", "EXCLUSION_READ_FAILED");
        }
        finally
        {
            _exclusionsLock.Release();
        }
    }

    public async Task<OperationResult<YaraFalsePositiveExclusion>> AddFalsePositiveExclusionAsync(
        string filePath,
        string reason,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return OperationResult<YaraFalsePositiveExclusion>.Fail("Choose an existing file to mark as a known false positive.", "FILE_NOT_FOUND");
        if (string.IsNullOrWhiteSpace(reason) || reason.Trim().Length > 240)
            return OperationResult<YaraFalsePositiveExclusion>.Fail("Enter a short reason (1–240 characters) for this exception.", "INVALID_REASON");

        try
        {
            var fullPath = Path.GetFullPath(filePath);
            var before = new FileInfo(fullPath);
            var sha256 = await ComputeFileSha256Async(fullPath, ct).ConfigureAwait(false);
            var after = new FileInfo(fullPath);
            if (!after.Exists || before.Length != after.Length || before.LastWriteTimeUtc != after.LastWriteTimeUtc)
                return OperationResult<YaraFalsePositiveExclusion>.Fail("The file changed while its SHA-256 was being calculated. Retry after it is stable.", "FILE_CHANGED");

            var exclusion = new YaraFalsePositiveExclusion
            {
                FilePath = fullPath,
                Sha256 = sha256,
                SizeBytes = after.Length,
                LastWriteTimeUtc = after.LastWriteTimeUtc,
                Reason = reason.Trim(),
                AddedAt = DateTimeOffset.UtcNow
            };

            await _exclusionsLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                LoadFalsePositiveExclusionsUnlocked();
                _falsePositiveExclusions.RemoveAll(item => PathEquals(item.FilePath, fullPath));
                _falsePositiveExclusions.Add(exclusion);
                await SaveFalsePositiveExclusionsUnlockedAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                _exclusionsLock.Release();
            }

            return OperationResult<YaraFalsePositiveExclusion>.Ok(
                exclusion,
                $"Saved an exact-file exception for {Path.GetFileName(fullPath)}. It will be skipped only while its size, timestamp, and SHA-256 still match.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return OperationResult<YaraFalsePositiveExclusion>.Fail("Adding the exact-file exception was cancelled.", "CANCELLED");
        }
        catch (Exception ex)
        {
            return OperationResult<YaraFalsePositiveExclusion>.Fail($"Could not save the exact-file exception: {ex.Message}", "EXCLUSION_WRITE_FAILED");
        }
    }

    public async Task<OperationResult> RemoveFalsePositiveExclusionAsync(string sha256, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(sha256) || sha256.Length != 64 || !sha256.All(Uri.IsHexDigit))
            return OperationResult.Fail("A 64-character SHA-256 value is required.", "INVALID_HASH");

        await _exclusionsLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            LoadFalsePositiveExclusionsUnlocked();
            var removed = _falsePositiveExclusions.RemoveAll(item =>
                string.Equals(item.Sha256, sha256, StringComparison.OrdinalIgnoreCase));
            await SaveFalsePositiveExclusionsUnlockedAsync(ct).ConfigureAwait(false);
            return OperationResult.Ok(removed == 0
                ? "No matching exact-file exception was found."
                : $"Removed {removed} exact-file exception(s). Those files will be scanned on future runs.");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Could not remove the exact-file exception: {ex.Message}", "EXCLUSION_WRITE_FAILED");
        }
        finally
        {
            _exclusionsLock.Release();
        }
    }

    public Task<OperationResult<YaraScanReport>> ScanAsync(
        string targetPath,
        IProgress<YaraScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
            return Task.FromResult(OperationResult<YaraScanReport>.Fail("A file or folder path is required.", "INVALID_TARGET"));

        return ScanTargetsAsync(new[] { targetPath }, targetPath, progress, ct);
    }

    public async Task<OperationResult<YaraScanReport>> ScanTargetsAsync(
        IReadOnlyList<string> targetPaths,
        string displayLabel,
        IProgress<YaraScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        if (targetPaths.Count == 0)
            return OperationResult<YaraScanReport>.Fail("At least one file or folder path is required.", "INVALID_TARGET");

        var yara = FindYaraExecutable();
        if (yara is null)
            return OperationResult<YaraScanReport>.Fail(
                "Native YARA engine (yara64.exe) was not found. Build or install the Windows x64 YARA binaries.",
                "YARA_MISSING");

        // Ensure rules are initialized and compiled
        YaraEngineInfo engineInfo;
        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();
            SyncBundledRulesUnlocked();

            if (!File.Exists(CompiledBundlePath))
            {
                var build = await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
                if (!build.Success || build.Value is null)
                    return OperationResult<YaraScanReport>.Fail(build.Message, build.ErrorCode);
                engineInfo = build.Value;
            }
            else
            {
                engineInfo = await BuildEngineInfoUnlockedAsync(ct).ConfigureAwait(false);
                if (engineInfo.ValidRuleFiles == 0)
                {
                    var build = await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
                    if (!build.Success || build.Value is null)
                        return OperationResult<YaraScanReport>.Fail(build.Message, build.ErrorCode);
                    engineInfo = build.Value;
                }
            }
        }
        finally
        {
            _rulesLock.Release();
        }

        if (!engineInfo.CompiledBundleReady || engineInfo.ActiveRuleCount == 0)
        {
            return OperationResult<YaraScanReport>.Fail(
                "No valid compiled YARA rules are active. Enable or import at least one valid .yar/.yara rule file.",
                "NO_ACTIVE_RULES");
        }

        var startedAt = DateTimeOffset.UtcNow;
        var stopwatch = Stopwatch.StartNew();
        var errors = new List<YaraScanError>();
        var falsePositiveExclusions = Array.Empty<YaraFalsePositiveExclusion>();
        try
        {
            await _exclusionsLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                LoadFalsePositiveExclusionsUnlocked();
                falsePositiveExclusions = _falsePositiveExclusions.ToArray();
            }
            finally
            {
                _exclusionsLock.Release();
            }
        }
        catch (Exception ex)
        {
            // Fail open for exclusions (scan the files), but expose the problem in the report.
            falsePositiveExclusions = Array.Empty<YaraFalsePositiveExclusion>();
            errors.Add(new YaraScanError
            {
                FilePath = FalsePositiveExclusionsPath,
                Code = "EXCLUSIONS_UNREADABLE",
                Message = $"Exact-file exclusions were ignored and scanning continued: {ex.Message}"
            });
        }

        var filesToScan = new List<string>();
        var filesSkipped = 0;

        foreach (var rawTarget in targetPaths)
        {
            if (filesToScan.Count >= MaxScanFiles)
            {
                errors.Add(new YaraScanError
                {
                    FilePath = displayLabel,
                    Code = "FILE_COUNT_LIMIT",
                    Message = $"Scan targets reached the safety limit of {MaxScanFiles:N0} files. Scan a narrower set of targets."
                });
                break;
            }
            if (string.IsNullOrWhiteSpace(rawTarget))
                continue;

            var target = rawTarget.Trim();
            if (File.Exists(target))
            {
                filesToScan.Add(target);
            }
            else if (Directory.Exists(target))
            {
                EnumerateFilesSafely(target, filesToScan, errors, ref filesSkipped, ct);
            }
            else
            {
                errors.Add(new YaraScanError
                {
                    FilePath = target,
                    Code = "NOT_FOUND",
                    Message = "Target path does not exist."
                });
            }
        }

        if (filesToScan.Count == 0 && errors.Count > 0)
        {
            return OperationResult<YaraScanReport>.Fail(
                $"No scannable files were found at '{displayLabel}'. {errors[0].Message}",
                "NO_SCANNABLE_FILES");
        }

        var matches = new List<YaraRuleMatch>();
        var filesScanned = 0;
        var filesExcluded = 0;
        var wasCancelled = false;

        progress?.Report(new YaraScanProgress
        {
            FilesScanned = 0,
            TotalFiles = filesToScan.Count,
            MatchesFound = 0,
            ErrorsCount = errors.Count,
            CurrentFile = filesToScan.FirstOrDefault() ?? string.Empty,
            Elapsed = stopwatch.Elapsed
        });

        foreach (var file in filesToScan)
        {
            if (ct.IsCancellationRequested)
            {
                wasCancelled = true;
                break;
            }

            try
            {
                var fi = new FileInfo(file);
                if (fi.Length > MaxScanFileBytes)
                {
                    filesSkipped++;
                    errors.Add(new YaraScanError
                    {
                        FilePath = file,
                        Code = "FILE_TOO_LARGE",
                        Message = $"Skipped file larger than {MaxScanFileBytes / (1024 * 1024)} MB ({fi.Length / (1024 * 1024)} MB)."
                    });
                    filesScanned++;
                    progress?.Report(new YaraScanProgress
                    {
                        FilesScanned = filesScanned,
                        TotalFiles = filesToScan.Count,
                        MatchesFound = matches.Count,
                        ErrorsCount = errors.Count,
                        FilesExcluded = filesExcluded,
                        CurrentFile = file,
                        Elapsed = stopwatch.Elapsed
                    });
                    continue;
                }
            }
            catch (Exception ex)
            {
                filesSkipped++;
                errors.Add(new YaraScanError
                {
                    FilePath = file,
                    Code = "ACCESS_ERROR",
                    Message = ex.Message
                });
                filesScanned++;
                continue;
            }

            bool isExcluded;
            try
            {
                isExcluded = await IsExactFalsePositiveExclusionAsync(file, falsePositiveExclusions, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                wasCancelled = true;
                break;
            }

            if (isExcluded)
            {
                filesExcluded++;
                filesSkipped++;
                filesScanned++;
                progress?.Report(new YaraScanProgress
                {
                    FilesScanned = filesScanned,
                    TotalFiles = filesToScan.Count,
                    MatchesFound = matches.Count,
                    ErrorsCount = errors.Count,
                    FilesExcluded = filesExcluded,
                    CurrentFile = file,
                    Elapsed = stopwatch.Elapsed
                });
                continue;
            }

            progress?.Report(new YaraScanProgress
            {
                FilesScanned = filesScanned,
                TotalFiles = filesToScan.Count,
                MatchesFound = matches.Count,
                ErrorsCount = errors.Count,
                FilesExcluded = filesExcluded,
                CurrentFile = file,
                Elapsed = stopwatch.Elapsed
            });

            var run = await RunProcessAsync(
                yara,
                new[] { "-C", "-m", "-s", "-g", "-w", "-a", "25", CompiledBundlePath, file },
                SingleFileScanTimeout,
                ct).ConfigureAwait(false);

            if (ct.IsCancellationRequested)
            {
                wasCancelled = true;
                break;
            }

            filesScanned++;

            if (!run.Success || run.Value is null)
            {
                errors.Add(new YaraScanError
                {
                    FilePath = file,
                    Code = run.ErrorCode ?? "SCAN_ERROR",
                    Message = run.Message
                });
            }
            else if (run.Value.ExitCode != 0)
            {
                var errDetail = string.IsNullOrWhiteSpace(run.Value.Error)
                    ? $"yara64 exited with code {run.Value.ExitCode}"
                    : run.Value.Error.Trim();
                errors.Add(new YaraScanError
                {
                    FilePath = file,
                    Code = "YARA_EXIT_" + run.Value.ExitCode,
                    Message = errDetail
                });
            }
            else if (!string.IsNullOrWhiteSpace(run.Value.Output))
            {
                var parsed = ParseYaraScanOutput(run.Value.Output, file);
                matches.AddRange(parsed);
            }

            progress?.Report(new YaraScanProgress
            {
                FilesScanned = filesScanned,
                TotalFiles = filesToScan.Count,
                MatchesFound = matches.Count,
                ErrorsCount = errors.Count,
                FilesExcluded = filesExcluded,
                CurrentFile = file,
                Elapsed = stopwatch.Elapsed
            });
        }

        var report = new YaraScanReport
        {
            TargetPath = displayLabel,
            StartedAt = startedAt,
            EndedAt = DateTimeOffset.UtcNow,
            EngineVersion = engineInfo.Version ?? "unknown",
            ActiveRuleFilesCount = engineInfo.ValidRuleFiles,
            TotalRulesLoaded = engineInfo.ActiveRuleCount,
            FilesScanned = filesScanned,
            FilesSkipped = filesSkipped,
            FilesExcluded = filesExcluded,
            WasCancelled = wasCancelled,
            Matches = matches,
            Errors = errors
        };

        var exclusionNote = report.FilesExcluded > 0
            ? $" {report.FilesExcluded} exact-file false-positive exception(s) were honored."
            : string.Empty;
        var summary = (wasCancelled
            ? $"YARA scan cancelled after {report.FilesScanned} file(s); {report.Matches.Count} match(es) found."
            : report.ThreatFound
                ? $"YARA detected {report.Matches.Count} rule match(es) across {report.FilesScanned} processed file(s)."
                : $"YARA scan completed cleanly: 0 matches across {report.FilesScanned} processed file(s) ({report.TotalRulesLoaded} rules).")
            + exclusionNote;

        return OperationResult<YaraScanReport>.Ok(report, summary);
    }

    public async Task<OperationResult<YaraRuleUpdateResult>> UpdateRulesFromRepositoryAsync(
        string repositoryId,
        CancellationToken ct = default)
    {
        var repo = TrustedRepositories.FirstOrDefault(r =>
            string.Equals(r.Id, repositoryId, StringComparison.OrdinalIgnoreCase));
        if (repo is null)
            return OperationResult<YaraRuleUpdateResult>.Fail($"Unknown trusted repository '{repositoryId}'.", "UNKNOWN_REPO");

        if (!string.IsNullOrWhiteSpace(repo.RuleArchiveUrl))
            return await DownloadAndValidateArchiveAsync(repo, ct).ConfigureAwait(false);

        return await DownloadAndValidateRulesAsync(repo.Name, repo.Id, repo.RuleFileUrls, ct).ConfigureAwait(false);
    }

    public async Task<OperationResult<YaraRuleUpdateResult>> UpdateRuleFromHttpsUrlAsync(
        string ruleUrl,
        CancellationToken ct = default)
    {
        if (!Uri.TryCreate(ruleUrl?.Trim(), UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return OperationResult<YaraRuleUpdateResult>.Fail(
                "Only HTTPS URLs are allowed when downloading remote YARA rules.",
                "INVALID_URL");
        }

        if (!IsSupportedRuleExtension(uri.AbsolutePath))
        {
            return OperationResult<YaraRuleUpdateResult>.Fail(
                "Remote rule URL must point directly to a .yar or .yara file.",
                "INVALID_EXTENSION");
        }

        return await DownloadAndValidateRulesAsync(uri.Host, "custom", new[] { uri.ToString() }, ct).ConfigureAwait(false);
    }

    private async Task<OperationResult<YaraRuleUpdateResult>> DownloadAndValidateArchiveAsync(
        YaraTrustedRepository repository,
        CancellationToken ct)
    {
        var yarac = FindYaracExecutable();
        if (yarac is null)
            return OperationResult<YaraRuleUpdateResult>.Fail("Native YARA compiler (yarac64.exe) was not found.", "YARA_MISSING");

        var stagingDir = Path.Combine(Path.GetTempPath(), "becetti-yara-archive-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stagingDir);
        var importedFiles = new List<string>();
        var rejectedFiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var candidateFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stagedValid = new List<(string FileName, string StagingPath, YaraRuleValidationResult Validation)>();
        var preserveRecoveryFiles = false;

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, repository.RuleArchiveUrl);
            request.Headers.UserAgent.ParseAdd("BECETTI-SECURITY/1.0");
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return OperationResult<YaraRuleUpdateResult>.Fail(
                    $"Could not download {repository.Name}: HTTP {(int)response.StatusCode} {response.StatusCode}.",
                    "ARCHIVE_DOWNLOAD_FAILED");

            if (response.Content.Headers.ContentLength is > MaxRuleArchiveDownloadBytes)
                return OperationResult<YaraRuleUpdateResult>.Fail("The YARA Forge archive exceeds the 25 MB download limit.", "ARCHIVE_TOO_LARGE");

            await using var responseStream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var archiveBytes = new MemoryStream();
            var downloadBuffer = new byte[32 * 1024];
            int read;
            while ((read = await responseStream.ReadAsync(downloadBuffer, ct).ConfigureAwait(false)) > 0)
            {
                archiveBytes.Write(downloadBuffer, 0, read);
                if (archiveBytes.Length > MaxRuleArchiveDownloadBytes)
                    return OperationResult<YaraRuleUpdateResult>.Fail("The YARA Forge archive exceeded the 25 MB download limit.", "ARCHIVE_TOO_LARGE");
            }

            archiveBytes.Position = 0;
            using var archive = new System.IO.Compression.ZipArchive(archiveBytes, System.IO.Compression.ZipArchiveMode.Read, leaveOpen: false);
            if (archive.Entries.Count > MaxRuleArchiveEntries)
                return OperationResult<YaraRuleUpdateResult>.Fail($"The YARA Forge archive contains more than {MaxRuleArchiveEntries} entries.", "ARCHIVE_ENTRY_LIMIT");

            long expandedBytes = 0;
            foreach (var entry in archive.Entries)
            {
                ct.ThrowIfCancellationRequested();
                var normalizedEntryPath = entry.FullName.Replace((char)92, '/');
                var entryName = normalizedEntryPath.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
                if (string.IsNullOrWhiteSpace(entryName) || !IsSupportedRuleExtension(entryName))
                    continue;

                var entryHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedEntryPath)))[..16].ToLowerInvariant();
                var fileName = SanitizeRuleFileName($"YaraForge_{entryHash}_{entryName}");
                candidateFiles.Add(fileName);

                if (entry.Length > MaxRuleFileDownloadBytes)
                {
                    rejectedFiles[fileName] = "Rejected: rule file exceeds the 2 MB per-file safety limit.";
                    continue;
                }

                expandedBytes += entry.Length;
                if (expandedBytes > MaxRuleArchiveExpandedBytes)
                    return OperationResult<YaraRuleUpdateResult>.Fail("The YARA Forge archive expands beyond the 50 MB safety limit.", "ARCHIVE_EXPANSION_LIMIT");

                var stagedPath = Path.Combine(stagingDir, fileName);
                try
                {
                    await using var entryStream = entry.Open();
                    await using var stagedStream = new FileStream(stagedPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    var fileBuffer = new byte[16 * 1024];
                    long fileBytes = 0;
                    while ((read = await entryStream.ReadAsync(fileBuffer, ct).ConfigureAwait(false)) > 0)
                    {
                        fileBytes += read;
                        if (fileBytes > MaxRuleFileDownloadBytes || expandedBytes - entry.Length + fileBytes > MaxRuleArchiveExpandedBytes)
                            throw new InvalidOperationException("Expanded YARA Forge archive exceeded its safety limit.");
                        await stagedStream.WriteAsync(fileBuffer.AsMemory(0, read), ct).ConfigureAwait(false);
                    }
                }
                catch (Exception ex)
                {
                    rejectedFiles[fileName] = $"Could not safely extract rule file: {ex.Message}";
                    continue;
                }

                var validation = await CompileSingleRuleForValidationAsync(yarac, stagedPath, ct).ConfigureAwait(false);
                if (!validation.IsValid)
                {
                    rejectedFiles[fileName] = validation.ErrorMessage ?? "Failed yarac64 compilation.";
                    continue;
                }

                stagedValid.Add((fileName, stagedPath, validation));
            }

            if (stagedValid.Count == 0)
            {
                var detail = rejectedFiles.Count > 0 ? $" {rejectedFiles.Count} candidate rule file(s) were rejected." : " No .yar/.yara files were found.";
                return OperationResult<YaraRuleUpdateResult>.Fail(
                    $"No YARA Forge rules passed validation.{detail} Existing active rules were left untouched.",
                    "UPDATE_REJECTED");
            }

            await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                EnsureDirectories();
                LoadStoreStateUnlocked();

                var backupDir = Path.Combine(stagingDir, "rollback");
                Directory.CreateDirectory(backupDir);
                var previousFiles = Directory.EnumerateFiles(RepoRulesStoreDir)
                    .Where(path => Path.GetFileName(path).StartsWith("YaraForge_", StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                foreach (var oldFile in previousFiles)
                    File.Copy(oldFile, Path.Combine(backupDir, Path.GetFileName(oldFile)), overwrite: true);

                var oldStoreStateBytes = File.Exists(StoreStatePath) ? File.ReadAllBytes(StoreStatePath) : null;
                var oldStoreState = CloneStoreState(_storeState);
                var hadCompiledBundle = File.Exists(CompiledBundlePath);
                var compiledBundleBackup = Path.Combine(backupDir, "active_rules_backup.yarc");
                if (hadCompiledBundle)
                    File.Copy(CompiledBundlePath, compiledBundleBackup, overwrite: true);

                try
                {
                    // Remove only rules previously imported from this repository whose archive paths vanished.
                    // Invalid files still present in the new archive retain their last known-good compiled copy.
                    foreach (var oldFile in previousFiles)
                    {
                        var oldName = Path.GetFileName(oldFile);
                        if (candidateFiles.Contains(oldName))
                            continue;

                        File.Delete(oldFile);
                        var oldId = MakeRuleId(YaraRuleSource.Repository, oldName);
                        _storeState.DisabledRuleIds.Remove(oldId);
                        _storeState.ValidationCache.Remove(oldId);
                    }

                    foreach (var (fileName, stagedPath, validation) in stagedValid)
                    {
                        var destination = Path.Combine(RepoRulesStoreDir, fileName);
                        File.Copy(stagedPath, destination, overwrite: true);
                        var ruleId = MakeRuleId(YaraRuleSource.Repository, fileName);
                        _storeState.DisabledRuleIds.Remove(ruleId);
                        _storeState.ValidationCache[ruleId] = new CachedRuleValidation
                        {
                            Sha256 = ComputeFileSha256(destination),
                            IsValid = true,
                            RuleNames = validation.RuleNames.ToList(),
                            LastValidatedAt = DateTimeOffset.UtcNow
                        };
                        importedFiles.Add(fileName);
                    }

                    var rebuild = await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
                    if (!rebuild.Success || rebuild.Value is null || !rebuild.Value.CompiledBundleReady)
                        throw new InvalidOperationException($"The staged YARA Forge rules could not be activated: {rebuild.Message}");

                    await SaveStoreStateAtomicallyAsync(ct).ConfigureAwait(false);
                }
                catch (Exception updateError)
                {
                    var rollbackErrors = new List<string>();
                    _storeState = oldStoreState;

                    try
                    {
                        foreach (var currentFile in Directory.EnumerateFiles(RepoRulesStoreDir)
                                     .Where(path => Path.GetFileName(path).StartsWith("YaraForge_", StringComparison.OrdinalIgnoreCase)))
                            File.Delete(currentFile);
                    }
                    catch (Exception ex)
                    {
                        rollbackErrors.Add($"could not remove newly staged repository rules: {ex.Message}");
                    }

                    try
                    {
                        foreach (var backupFile in Directory.EnumerateFiles(backupDir)
                                     .Where(path => !string.Equals(Path.GetFileName(path), Path.GetFileName(compiledBundleBackup), StringComparison.OrdinalIgnoreCase)))
                            File.Copy(backupFile, Path.Combine(RepoRulesStoreDir, Path.GetFileName(backupFile)), overwrite: true);
                    }
                    catch (Exception ex)
                    {
                        rollbackErrors.Add($"could not restore prior repository rule files: {ex.Message}");
                    }

                    try
                    {
                        if (oldStoreStateBytes is null)
                        {
                            if (File.Exists(StoreStatePath))
                                File.Delete(StoreStatePath);
                        }
                        else
                        {
                            File.WriteAllBytes(StoreStatePath, oldStoreStateBytes);
                        }
                    }
                    catch (Exception ex)
                    {
                        rollbackErrors.Add($"could not restore the previous rule-state file: {ex.Message}");
                    }

                    try
                    {
                        if (hadCompiledBundle)
                            File.Copy(compiledBundleBackup, CompiledBundlePath, overwrite: true);
                        else if (File.Exists(CompiledBundlePath))
                            File.Delete(CompiledBundlePath);
                    }
                    catch (Exception ex)
                    {
                        rollbackErrors.Add($"could not restore the previous compiled bundle: {ex.Message}");
                    }

                    if (rollbackErrors.Count > 0)
                    {
                        preserveRecoveryFiles = true;
                        throw new InvalidOperationException(
                            $"YARA Forge update failed ({updateError.Message}); rollback was incomplete ({string.Join("; ", rollbackErrors)}). Recovery backups were retained at {stagingDir}.",
                            updateError);
                    }

                    throw;
                }
            }
            finally
            {
                _rulesLock.Release();
            }

            var update = new YaraRuleUpdateResult
            {
                SourceName = repository.Name,
                AttemptedCount = candidateFiles.Count,
                ValidatedAndImportedCount = importedFiles.Count,
                RejectedCount = rejectedFiles.Count,
                ImportedFiles = importedFiles,
                RejectedFiles = rejectedFiles,
                CompletedAt = DateTimeOffset.UtcNow
            };

            return OperationResult<YaraRuleUpdateResult>.Ok(
                update,
                $"Updated rules from {repository.Name}: {importedFiles.Count} validated & active, {rejectedFiles.Count} rejected safely.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return OperationResult<YaraRuleUpdateResult>.Fail("YARA Forge update was cancelled; existing active rules were preserved.", "CANCELLED");
        }
        catch (Exception ex)
        {
            return OperationResult<YaraRuleUpdateResult>.Fail($"YARA Forge update failed: {ex.Message}", "ARCHIVE_UPDATE_FAILED");
        }
        finally
        {
            if (!preserveRecoveryFiles)
            {
                try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, recursive: true); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("YaraEngineService", ex); }
            }
        }
    }

    private async Task<OperationResult<YaraRuleUpdateResult>> DownloadAndValidateRulesAsync(
        string sourceName,
        string prefix,
        IReadOnlyList<string> urls,
        CancellationToken ct)
    {
        var yarac = FindYaracExecutable();
        if (yarac is null)
            return OperationResult<YaraRuleUpdateResult>.Fail("Native YARA compiler (yarac64.exe) was not found.", "YARA_MISSING");

        var importedFiles = new List<string>();
        var rejectedFiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var stagingDir = Path.Combine(Path.GetTempPath(), "becetti-yara-update-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stagingDir);

        try
        {
            var stagedValid = new List<(string FileName, string StagingPath, YaraRuleValidationResult Validation)>();

            foreach (var url in urls)
            {
                ct.ThrowIfCancellationRequested();
                var rawName = Path.GetFileName(new Uri(url).AbsolutePath);
                var safeName = SanitizeRuleFileName($"{prefix}_{rawName}");
                var stagingPath = Path.Combine(stagingDir, safeName);

                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, url);
                    req.Headers.UserAgent.ParseAdd("BECETTI-SECURITY/1.0");
                    using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

                    if (!resp.IsSuccessStatusCode)
                    {
                        rejectedFiles[safeName] = $"Download failed: HTTP {(int)resp.StatusCode} {resp.StatusCode}";
                        continue;
                    }

                    if (resp.Content.Headers.ContentLength is > MaxRuleFileDownloadBytes)
                    {
                        rejectedFiles[safeName] = $"Rejected: file exceeds {MaxRuleFileDownloadBytes / (1024 * 1024)} MB safety limit.";
                        continue;
                    }

                    await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                    using var ms = new MemoryStream();
                    var buffer = new byte[16384];
                    int read;
                    while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                    {
                        ms.Write(buffer, 0, read);
                        if (ms.Length > MaxRuleFileDownloadBytes)
                            throw new InvalidOperationException("Rule file exceeded maximum allowed download size.");
                    }

                    await File.WriteAllBytesAsync(stagingPath, ms.ToArray(), ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    rejectedFiles[safeName] = $"Download error: {ex.Message}";
                    continue;
                }

                // Validate EVERY downloaded rule individually with yarac64.exe BEFORE touching active rules
                var validation = await CompileSingleRuleForValidationAsync(yarac, stagingPath, ct).ConfigureAwait(false);
                if (!validation.IsValid)
                {
                    rejectedFiles[safeName] = validation.ErrorMessage ?? "Failed yarac64 compilation.";
                    continue;
                }

                stagedValid.Add((safeName, stagingPath, validation));
            }

            if (stagedValid.Count > 0)
            {
                await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    EnsureDirectories();
                    LoadStoreStateUnlocked();

                    foreach (var (fileName, stagingPath, validation) in stagedValid)
                    {
                        var destPath = Path.Combine(RepoRulesStoreDir, fileName);
                        File.Copy(stagingPath, destPath, overwrite: true);
                        var ruleId = MakeRuleId(YaraRuleSource.Repository, fileName);
                        _storeState.DisabledRuleIds.Remove(ruleId);
                        _storeState.ValidationCache[ruleId] = new CachedRuleValidation
                        {
                            Sha256 = ComputeFileSha256(destPath),
                            IsValid = true,
                            RuleNames = validation.RuleNames.ToList(),
                            LastValidatedAt = DateTimeOffset.UtcNow
                        };
                        importedFiles.Add(fileName);
                    }

                    SaveStoreStateUnlocked();
                    await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
                }
                finally
                {
                    _rulesLock.Release();
                }
            }

            var updateResult = new YaraRuleUpdateResult
            {
                SourceName = sourceName,
                AttemptedCount = urls.Count,
                ValidatedAndImportedCount = importedFiles.Count,
                RejectedCount = rejectedFiles.Count,
                ImportedFiles = importedFiles,
                RejectedFiles = rejectedFiles,
                CompletedAt = DateTimeOffset.UtcNow
            };

            if (importedFiles.Count == 0 && rejectedFiles.Count > 0)
            {
                var firstErr = rejectedFiles.First();
                return OperationResult<YaraRuleUpdateResult>.Fail(
                    $"No rules from {sourceName} passed validation ({rejectedFiles.Count} rejected; e.g. {firstErr.Key}: {firstErr.Value}). Existing active rules were left untouched.",
                    "UPDATE_REJECTED");
            }

            return OperationResult<YaraRuleUpdateResult>.Ok(
                updateResult,
                $"Updated rules from {sourceName}: {importedFiles.Count} validated & active, {rejectedFiles.Count} rejected safely.");
        }
        finally
        {
            try
            {
                if (Directory.Exists(stagingDir))
                    Directory.Delete(stagingDir, recursive: true);
            }
            catch
            {
                // Cleanup is best-effort
            }
        }
    }

    private async Task<OperationResult<string>> EnsureReadyForScanAsync(CancellationToken ct)
    {
        var yara = FindYaraExecutable();
        if (yara is null)
            return OperationResult<string>.Fail(
                "Native YARA engine (yara64.exe) was not found. Build or install the Windows x64 YARA binaries.",
                "YARA_MISSING");

        YaraEngineInfo engineInfo;
        await _rulesLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            EnsureDirectories();
            LoadStoreStateUnlocked();
            SyncBundledRulesUnlocked();

            if (!File.Exists(CompiledBundlePath))
            {
                var build = await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
                if (!build.Success || build.Value is null)
                    return OperationResult<string>.Fail(build.Message, build.ErrorCode);
                engineInfo = build.Value;
            }
            else
            {
                engineInfo = await BuildEngineInfoUnlockedAsync(ct).ConfigureAwait(false);
                if (engineInfo.ValidRuleFiles == 0)
                {
                    var build = await RebuildCompiledRulesUnlockedAsync(ct).ConfigureAwait(false);
                    if (!build.Success || build.Value is null)
                        return OperationResult<string>.Fail(build.Message, build.ErrorCode);
                    engineInfo = build.Value;
                }
            }
        }
        finally
        {
            _rulesLock.Release();
        }

        if (!engineInfo.CompiledBundleReady || engineInfo.ActiveRuleCount == 0)
        {
            return OperationResult<string>.Fail(
                "No valid compiled YARA rules are active. Enable or import at least one valid .yar/.yara rule file.",
                "NO_ACTIVE_RULES");
        }

        return OperationResult<string>.Ok(yara);
    }

    private static string FormatProcessFailure(OperationResult<NativeProcessRun> run)
    {
        if (!run.Success || run.Value is null)
            return string.IsNullOrWhiteSpace(run.Message) ? "Process scan failed." : run.Message;

        var err = run.Value.Error?.Trim();
        if (!string.IsNullOrWhiteSpace(err))
            return err;

        return $"yara64 exited with code {run.Value.ExitCode}.";
    }

    public async Task<OperationResult<YaraProcessScanReport>> ScanProcessAsync(int processId, CancellationToken ct = default)
    {
        if (processId <= 4)
            return OperationResult<YaraProcessScanReport>.Fail("Cannot scan kernel/idle system PID.", "INVALID_PID");

        var startedAt = DateTimeOffset.UtcNow;
        var init = await EnsureReadyForScanAsync(ct).ConfigureAwait(false);
        if (!init.Success || string.IsNullOrWhiteSpace(init.Value))
            return OperationResult<YaraProcessScanReport>.Fail(init.Message, init.ErrorCode);

        var yaraExe = init.Value;
        string procName = $"PID-{processId}";
        string? exePath = null;
        try
        {
            using var proc = Process.GetProcessById(processId);
            procName = proc.ProcessName;
            try { exePath = proc.MainModule?.FileName; } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("YaraEngineService", ex); }
        }
        catch (Exception ex)
        {
            return OperationResult<YaraProcessScanReport>.Fail($"Process {processId} is not running or inaccessible: {ex.Message}", "PROCESS_NOT_FOUND");
        }

        var args = new[] { "-C", "-g", "-m", "-s", "-w", "-a", "25", CompiledBundlePath, processId.ToString() };
        var exec = await RunProcessAsync(yaraExe, args, TimeSpan.FromSeconds(35), ct).ConfigureAwait(false);

        var matches = new List<YaraProcessMatch>();
        var notes = new List<string>();
        int scanned = 0;
        int skippedDenied = 0;

        if (exec.Success && exec.Value is not null && exec.Value.ExitCode == 0)
        {
            scanned = 1;
            var parsed = ParseYaraScanOutput(exec.Value.Output, processId.ToString());
            foreach (var m in parsed)
            {
                matches.Add(new YaraProcessMatch
                {
                    ProcessId = processId,
                    ProcessName = procName,
                    ExecutablePath = exePath,
                    RuleName = m.RuleName,
                    Description = m.Description,
                    Severity = m.Severity,
                    Tags = m.Tags
                });
            }
        }
        else
        {
            skippedDenied = 1;
            notes.Add($"PID {processId} ({procName}): {FormatProcessFailure(exec)}");
        }

        var report = new YaraProcessScanReport
        {
            StartedAt = startedAt,
            EndedAt = DateTimeOffset.UtcNow,
            ProcessesEnumerated = 1,
            ProcessesScanned = scanned,
            ProcessesSkippedAccessDenied = skippedDenied,
            Matches = matches,
            Notes = notes
        };

        return OperationResult<YaraProcessScanReport>.Ok(
            report,
            matches.Count > 0
                ? $"Memory scan detected {matches.Count} YARA match(es) in {procName} (PID {processId})."
                : scanned == 1
                    ? $"Process {procName} (PID {processId}) scanned cleanly in memory."
                    : $"Process {procName} (PID {processId}) could not be opened for memory reading (protected/elevated).");
    }

    public async Task<OperationResult<YaraProcessScanReport>> ScanRunningProcessesAsync(
        IProgress<YaraScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var init = await EnsureReadyForScanAsync(ct).ConfigureAwait(false);
        if (!init.Success || string.IsNullOrWhiteSpace(init.Value))
            return OperationResult<YaraProcessScanReport>.Fail(init.Message, init.ErrorCode);

        var yaraExe = init.Value;
        var selfPid = Environment.ProcessId;
        var allProcs = Process.GetProcesses()
            .Where(p => p.Id > 4 && p.Id != selfPid)
            .OrderBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var matches = new List<YaraProcessMatch>();
        var notes = new List<string>();
        int scanned = 0;
        int skipped = 0;
        bool cancelled = false;
        int total = allProcs.Count;

        try
        {
            for (int i = 0; i < allProcs.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    cancelled = true;
                    break;
                }

                var proc = allProcs[i];
                int pid = proc.Id;
                string name = proc.ProcessName;
                string? exePath = null;
                try { exePath = proc.MainModule?.FileName; } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("YaraEngineService", ex); }

                progress?.Report(new YaraScanProgress
                {
                    FilesScanned = i,
                    TotalFiles = total,
                    MatchesFound = matches.Count,
                    ErrorsCount = skipped,
                    CurrentFile = $"PID {pid} ({name})",
                    Elapsed = DateTimeOffset.UtcNow - startedAt
                });

                var args = new[] { "-C", "-g", "-m", "-s", "-w", "-a", "15", CompiledBundlePath, pid.ToString() };
                var exec = await RunProcessAsync(yaraExe, args, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);

                if (exec.Success && exec.Value is not null && exec.Value.ExitCode == 0)
                {
                    scanned++;
                    var parsed = ParseYaraScanOutput(exec.Value.Output, pid.ToString());
                    foreach (var m in parsed)
                    {
                        matches.Add(new YaraProcessMatch
                        {
                            ProcessId = pid,
                            ProcessName = name,
                            ExecutablePath = exePath,
                            RuleName = m.RuleName,
                            Description = m.Description,
                            Severity = m.Severity,
                            Tags = m.Tags
                        });
                    }
                }
                else
                {
                    skipped++;
                    if (notes.Count < 40)
                        notes.Add($"Skipped PID {pid} ({name}): {FormatProcessFailure(exec)}");
                }
            }
        }
        finally
        {
            foreach (var p in allProcs)
            {
                try { p.Dispose(); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("YaraEngineService", ex); }
            }
        }

        progress?.Report(new YaraScanProgress
        {
            FilesScanned = total,
            TotalFiles = total,
            MatchesFound = matches.Count,
            ErrorsCount = skipped,
            CurrentFile = cancelled ? "Cancelled" : "Complete",
            Elapsed = DateTimeOffset.UtcNow - startedAt
        });

        var report = new YaraProcessScanReport
        {
            StartedAt = startedAt,
            EndedAt = DateTimeOffset.UtcNow,
            ProcessesEnumerated = total,
            ProcessesScanned = scanned,
            ProcessesSkippedAccessDenied = skipped,
            WasCancelled = cancelled,
            Matches = matches,
            Notes = notes
        };

        return OperationResult<YaraProcessScanReport>.Ok(
            report,
            matches.Count > 0
                ? $"Memory scan found {matches.Count} YARA match(es) across {scanned} scanned process(es)."
                : $"Scanned {scanned} process(es) in memory — no YARA matches ({skipped} protected/inaccessible skipped).");
    }

    public string FormatReportAsText(YaraScanReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("========================================================================");
        sb.AppendLine("BECETTI SECURITY — Native YARA Engine Scan Report");
        sb.AppendLine("========================================================================");
        sb.AppendLine($"Scan ID:             {report.ScanId}");
        sb.AppendLine($"Target:              {report.TargetPath}");
        sb.AppendLine($"Engine:              YARA {report.EngineVersion} (Local Native Engine)");
        sb.AppendLine($"Started (UTC):       {report.StartedAt:u}");
        sb.AppendLine($"Ended (UTC):         {report.EndedAt:u}");
        sb.AppendLine($"Duration:            {report.Duration.TotalSeconds:F2}s");
        sb.AppendLine($"Active Rule Files:   {report.ActiveRuleFilesCount}");
        sb.AppendLine($"Loaded Rules:        {report.TotalRulesLoaded}");
        sb.AppendLine($"Files Scanned:       {report.FilesScanned}");
        sb.AppendLine($"Files Skipped:       {report.FilesSkipped}");
        sb.AppendLine($"Cancelled:           {(report.WasCancelled ? "Yes" : "No")}");
        sb.AppendLine($"Verdict:             {(report.ThreatFound ? $"DETECTIONS FOUND ({report.Matches.Count})" : "CLEAN (0 matches)")}");
        sb.AppendLine();

        if (report.Matches.Count > 0)
        {
            sb.AppendLine("--- MATCHED YARA RULES ---");
            foreach (var match in report.Matches)
            {
                sb.AppendLine($"Rule:        {match.RuleName}");
                sb.AppendLine($"File:        {match.FilePath}");
                sb.AppendLine($"Severity:    {match.Severity} | Category: {match.Category}");
                if (!string.IsNullOrWhiteSpace(match.Description))
                    sb.AppendLine($"Description: {match.Description}");
                if (!string.IsNullOrWhiteSpace(match.Author))
                    sb.AppendLine($"Author:      {match.Author}");
                if (!string.IsNullOrWhiteSpace(match.Reference))
                    sb.AppendLine($"Reference:   {match.Reference}");
                if (match.Tags.Count > 0)
                    sb.AppendLine($"Tags:        {match.TagsText}");
                if (match.MatchedStrings.Count > 0)
                {
                    sb.AppendLine("Indicators:");
                    foreach (var s in match.MatchedStrings.Take(12))
                        sb.AppendLine($"  - {s.DisplayLine}");
                }
                sb.AppendLine();
            }
        }
        else
        {
            sb.AppendLine("No YARA rules matched any scanned files.");
            sb.AppendLine();
        }

        if (report.Errors.Count > 0)
        {
            sb.AppendLine("--- SCAN ERRORS / SKIPPED FILES ---");
            foreach (var err in report.Errors)
                sb.AppendLine($"  * {err.DisplayLine}");
            sb.AppendLine();
        }

        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine("YARA License Notice: Copyright (c) 2007-2016 The YARA Authors.");
        sb.AppendLine("Official source: https://github.com/VirusTotal/yara (BSD 3-Clause).");
        return sb.ToString();
    }

    public string FormatReportAsJson(YaraScanReport report) =>
        JsonSerializer.Serialize(report, JsonOptions);

    public byte[] FormatReportAsPdf(YaraScanReport report)
    {
        var text = FormatReportAsText(report);
        var lines = new List<string>();
        foreach (var rawLine in text.Replace("\r\n", "\n").Split('\n'))
        {
            if (rawLine.Length <= 88)
            {
                lines.Add(rawLine);
                continue;
            }
            for (var i = 0; i < rawLine.Length; i += 88)
                lines.Add(rawLine.Substring(i, Math.Min(88, rawLine.Length - i)));
        }

        return SimplePdfWriter.Write("BECETTI SECURITY — Native YARA Scan Report", lines);
    }

    // ---------- Internal compilation, validation & parsing ----------

    private async Task<OperationResult<YaraEngineInfo>> RebuildCompiledRulesUnlockedAsync(CancellationToken ct)
    {
        var yarac = FindYaracExecutable();
        if (yarac is null)
        {
            var missingInfo = await BuildEngineInfoUnlockedAsync(ct).ConfigureAwait(false);
            return OperationResult<YaraEngineInfo>.Fail(
                missingInfo.Error ?? "Native YARA compiler (yarac64.exe) was not found.",
                "YARA_MISSING");
        }

        var files = EnumerateRuleFilesUnlocked();
        var validEnabled = new List<YaraRuleFileInfo>();

        // Step 1: Validate every enabled rule file individually so one bad/outdated rule NEVER breaks the scanner
        foreach (var rf in files)
        {
            if (!rf.IsEnabled)
                continue;

            var cached = _storeState.ValidationCache.TryGetValue(rf.Id, out var c) ? c : null;
            if (cached is not null && string.Equals(cached.Sha256, rf.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                if (cached.IsValid)
                    validEnabled.Add(rf);
                continue;
            }

            var v = await CompileSingleRuleForValidationAsync(yarac, rf.FullPath, ct).ConfigureAwait(false);
            _storeState.ValidationCache[rf.Id] = new CachedRuleValidation
            {
                Sha256 = rf.Sha256,
                IsValid = v.IsValid,
                RuleNames = v.RuleNames.ToList(),
                ErrorMessage = v.ErrorMessage,
                LastValidatedAt = DateTimeOffset.UtcNow
            };

            if (v.IsValid)
                validEnabled.Add(rf);
        }

        SaveStoreStateUnlocked();

        // Step 2: Compile all valid enabled files together with unique namespaces into active_rules.yarc
        if (validEnabled.Count == 0)
        {
            if (File.Exists(CompiledBundlePath))
                File.Delete(CompiledBundlePath);

            var emptyInfo = await BuildEngineInfoUnlockedAsync(ct).ConfigureAwait(false);
            return OperationResult<YaraEngineInfo>.Ok(emptyInfo, "No enabled valid YARA rule files to compile.");
        }

        var tempOut = Path.Combine(CompiledDir, $"active_rules_{Guid.NewGuid():N}.yarc");
        try
        {
            var args = new List<string>();
            for (var i = 0; i < validEnabled.Count; i++)
            {
                var ns = $"ns_{i:D4}";
                args.Add($"{ns}:{validEnabled[i].FullPath}");
            }
            args.Add(tempOut);

            var run = await RunProcessAsync(yarac, args, CompileTimeout, ct).ConfigureAwait(false);
            if (!run.Success || run.Value is null || run.Value.ExitCode != 0 || !File.Exists(tempOut))
            {
                var err = !run.Success ? run.Message : (run.Value?.Error ?? run.Value?.Output ?? "yarac64 failed");
                return OperationResult<YaraEngineInfo>.Fail($"Failed to compile active YARA rules bundle: {err.Trim()}", "COMPILE_FAILED");
            }

            File.Move(tempOut, CompiledBundlePath, overwrite: true);
            _lastCompiledAt = DateTimeOffset.UtcNow;
        }
        finally
        {
            try
            {
                if (File.Exists(tempOut))
                    File.Delete(tempOut);
            }
            catch
            {
                // Best-effort cleanup
            }
        }

        var info = await BuildEngineInfoUnlockedAsync(ct).ConfigureAwait(false);
        return OperationResult<YaraEngineInfo>.Ok(
            info,
            $"Compiled {info.ValidRuleFiles} valid YARA rule file(s) ({info.ActiveRuleCount} rule(s)); {info.InvalidRuleFiles} invalid file(s) isolated.");
    }

    private async Task<YaraRuleValidationResult> CompileSingleRuleForValidationAsync(
        string yaracPath,
        string ruleFilePath,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var ruleNames = ExtractRuleNamesFromSource(ruleFilePath);
        var tempYarc = Path.Combine(Path.GetTempPath(), $"becetti-validate-{Guid.NewGuid():N}.yarc");

        try
        {
            var run = await RunProcessAsync(yaracPath, new[] { ruleFilePath, tempYarc }, CompileTimeout, ct).ConfigureAwait(false);
            sw.Stop();

            if (!run.Success || run.Value is null)
            {
                return new YaraRuleValidationResult
                {
                    FilePath = ruleFilePath,
                    IsValid = false,
                    RuleCount = ruleNames.Count,
                    RuleNames = ruleNames,
                    ErrorMessage = run.Message,
                    Duration = sw.Elapsed
                };
            }

            var warnings = SplitNonEmptyLines(run.Value.Error)
                .Where(l => l.Contains("warning:", StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (run.Value.ExitCode != 0)
            {
                var err = string.IsNullOrWhiteSpace(run.Value.Error)
                    ? (string.IsNullOrWhiteSpace(run.Value.Output) ? $"yarac64 exited with code {run.Value.ExitCode}" : run.Value.Output.Trim())
                    : run.Value.Error.Trim();

                return new YaraRuleValidationResult
                {
                    FilePath = ruleFilePath,
                    IsValid = false,
                    RuleCount = ruleNames.Count,
                    RuleNames = ruleNames,
                    Warnings = warnings,
                    ErrorMessage = err,
                    Duration = sw.Elapsed
                };
            }

            if (ruleNames.Count == 0)
            {
                return new YaraRuleValidationResult
                {
                    FilePath = ruleFilePath,
                    IsValid = false,
                    RuleCount = 0,
                    RuleNames = Array.Empty<string>(),
                    Warnings = warnings,
                    ErrorMessage = "File contains no YARA rule declarations.",
                    Duration = sw.Elapsed
                };
            }

            return new YaraRuleValidationResult
            {
                FilePath = ruleFilePath,
                IsValid = true,
                RuleCount = ruleNames.Count,
                RuleNames = ruleNames,
                Warnings = warnings,
                Duration = sw.Elapsed
            };
        }
        finally
        {
            try
            {
                if (File.Exists(tempYarc))
                    File.Delete(tempYarc);
            }
            catch
            {
                // Ignore temp cleanup failure
            }
        }
    }

    private async Task<YaraEngineInfo> BuildEngineInfoUnlockedAsync(CancellationToken ct)
    {
        var yara = FindYaraExecutable();
        var yarac = FindYaracExecutable();
        var files = EnumerateRuleFilesUnlocked();

        var validFiles = files.Where(f => f.IsEnabled && f.Status == YaraRuleValidationStatus.Valid).ToList();
        var invalidFiles = files.Where(f => f.IsEnabled && f.Status == YaraRuleValidationStatus.Invalid).ToList();
        var disabledFiles = files.Where(f => !f.IsEnabled).ToList();

        if (yara is null || yarac is null)
        {
            return new YaraEngineInfo
            {
                IsAvailable = false,
                YaraExecutablePath = yara,
                YaracExecutablePath = yarac,
                Error = "Official YARA Windows x64 binaries (yara64.exe / yarac64.exe) were not found in Native\\yara\\win-x64. Run scripts/build-yara-win64.ps1 to build them.",
                TotalRuleFiles = files.Count,
                ValidRuleFiles = validFiles.Count,
                InvalidRuleFiles = invalidFiles.Count,
                DisabledRuleFiles = disabledFiles.Count,
                ActiveRuleCount = validFiles.Sum(f => f.RuleCount),
                CompiledBundleReady = File.Exists(CompiledBundlePath),
                LastCompiledAt = _lastCompiledAt
            };
        }

        if (_cachedVersion is null)
        {
            var verRun = await RunProcessAsync(yara, new[] { "--version" }, VersionTimeout, ct).ConfigureAwait(false);
            if (!verRun.Success || verRun.Value is null || verRun.Value.ExitCode != 0)
            {
                return new YaraEngineInfo
                {
                    IsAvailable = false,
                    YaraExecutablePath = yara,
                    YaracExecutablePath = yarac,
                    Error = $"yara64.exe failed to run: {(verRun.Success ? verRun.Value?.Error : verRun.Message)}",
                    TotalRuleFiles = files.Count
                };
            }

            _cachedVersion = verRun.Value.Output.Trim();
            _cachedBuildOrigin = TryReadBuildOrigin(yara);
        }

        return new YaraEngineInfo
        {
            IsAvailable = true,
            YaraExecutablePath = yara,
            YaracExecutablePath = yarac,
            Version = _cachedVersion,
            BuildOrigin = _cachedBuildOrigin,
            TotalRuleFiles = files.Count,
            ValidRuleFiles = validFiles.Count,
            InvalidRuleFiles = invalidFiles.Count,
            DisabledRuleFiles = disabledFiles.Count,
            ActiveRuleCount = validFiles.Sum(f => f.RuleCount),
            CompiledBundleReady = File.Exists(CompiledBundlePath),
            LastCompiledAt = _lastCompiledAt ?? (File.Exists(CompiledBundlePath) ? new DateTimeOffset(File.GetLastWriteTimeUtc(CompiledBundlePath), TimeSpan.Zero) : null)
        };
    }

    private static string? TryReadBuildOrigin(string yaraPath)
    {
        try
        {
            var metaPath = Path.Combine(Path.GetDirectoryName(yaraPath) ?? string.Empty, "yara-build-info.json");
            if (!File.Exists(metaPath))
                return null;

            using var doc = JsonDocument.Parse(File.ReadAllText(metaPath));
            if (doc.RootElement.TryGetProperty("origin", out var origin) && origin.ValueKind == JsonValueKind.String)
                return origin.GetString();
        }
        catch
        {
            // Optional metadata file
        }
        return null;
    }

    private void EnsureDirectories()
    {
        Directory.CreateDirectory(BundledRulesStoreDir);
        Directory.CreateDirectory(UserRulesStoreDir);
        Directory.CreateDirectory(RepoRulesStoreDir);
        Directory.CreateDirectory(CompiledDir);
    }

    private void SyncBundledRulesUnlocked()
    {
        var sourceDir = FindBundledRulesSourceDirectory();
        if (sourceDir is null)
            return;

        foreach (var srcFile in Directory.EnumerateFiles(sourceDir, "*.*", SearchOption.TopDirectoryOnly)
                     .Where(IsSupportedRuleExtension))
        {
            var destPath = Path.Combine(BundledRulesStoreDir, Path.GetFileName(srcFile));
            if (!File.Exists(destPath) || !string.Equals(ComputeFileSha256(srcFile), ComputeFileSha256(destPath), StringComparison.OrdinalIgnoreCase))
            {
                File.Copy(srcFile, destPath, overwrite: true);
            }
        }
    }

    private List<YaraRuleFileInfo> EnumerateRuleFilesUnlocked()
    {
        var results = new List<YaraRuleFileInfo>();
        AddRuleFilesFromDir(BundledRulesStoreDir, YaraRuleSource.Bundled, "Bundled (BECETTI)", results);
        AddRuleFilesFromDir(UserRulesStoreDir, YaraRuleSource.User, "User Imported", results);
        AddRuleFilesFromDir(RepoRulesStoreDir, YaraRuleSource.Repository, "Trusted Repository", results);
        return results.OrderBy(r => r.Source).ThenBy(r => r.FileName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private void AddRuleFilesFromDir(string dir, YaraRuleSource source, string sourceName, List<YaraRuleFileInfo> results)
    {
        if (!Directory.Exists(dir))
            return;

        foreach (var path in Directory.EnumerateFiles(dir, "*.*", SearchOption.TopDirectoryOnly)
                     .Where(IsSupportedRuleExtension))
        {
            var fileName = Path.GetFileName(path);
            var id = MakeRuleId(source, fileName);
            var sha = ComputeFileSha256(path);
            var fi = new FileInfo(path);
            var isEnabled = !_storeState.DisabledRuleIds.Contains(id);

            var status = isEnabled ? YaraRuleValidationStatus.Unknown : YaraRuleValidationStatus.Disabled;
            IReadOnlyList<string> ruleNames = Array.Empty<string>();
            string? validationError = null;
            DateTimeOffset? lastValidated = null;

            if (_storeState.ValidationCache.TryGetValue(id, out var cached) &&
                string.Equals(cached.Sha256, sha, StringComparison.OrdinalIgnoreCase))
            {
                ruleNames = cached.RuleNames;
                validationError = cached.ErrorMessage;
                lastValidated = cached.LastValidatedAt;
                if (isEnabled)
                    status = cached.IsValid ? YaraRuleValidationStatus.Valid : YaraRuleValidationStatus.Invalid;
            }
            else
            {
                ruleNames = ExtractRuleNamesFromSource(path);
            }

            results.Add(new YaraRuleFileInfo
            {
                Id = id,
                FileName = fileName,
                FullPath = path,
                Source = source,
                SourceName = sourceName,
                IsEnabled = isEnabled,
                Status = status,
                RuleCount = ruleNames.Count,
                RuleNames = ruleNames,
                ValidationError = validationError,
                LastValidatedAt = lastValidated,
                FileSizeBytes = fi.Length,
                Sha256 = sha
            });
        }
    }

    private static YaraRuleStoreState CloneStoreState(YaraRuleStoreState source)
    {
        var clone = new YaraRuleStoreState
        {
            DisabledRuleIds = new HashSet<string>(source.DisabledRuleIds ?? new HashSet<string>(), StringComparer.OrdinalIgnoreCase),
            ValidationCache = new Dictionary<string, CachedRuleValidation>(StringComparer.OrdinalIgnoreCase)
        };

        foreach (var (key, cached) in source.ValidationCache ?? new Dictionary<string, CachedRuleValidation>())
        {
            if (cached is null)
                continue;
            clone.ValidationCache[key] = new CachedRuleValidation
            {
                Sha256 = cached.Sha256,
                IsValid = cached.IsValid,
                RuleNames = cached.RuleNames?.ToList() ?? new List<string>(),
                ErrorMessage = cached.ErrorMessage,
                LastValidatedAt = cached.LastValidatedAt
            };
        }

        return clone;
    }

    private async Task SaveStoreStateAtomicallyAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(YaraRootDir);
        var tempPath = StoreStatePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var json = JsonSerializer.Serialize(_storeState, JsonOptions);
            await File.WriteAllTextAsync(tempPath, json, ct).ConfigureAwait(false);
            File.Move(tempPath, StoreStatePath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("YaraEngineService", ex); }
        }
    }

    private void LoadStoreStateUnlocked()
    {
        try
        {
            if (File.Exists(StoreStatePath))
            {
                var loaded = JsonSerializer.Deserialize<YaraRuleStoreState>(File.ReadAllText(StoreStatePath), JsonOptions);
                if (loaded is not null)
                {
                    loaded.DisabledRuleIds ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    loaded.ValidationCache ??= new Dictionary<string, CachedRuleValidation>(StringComparer.OrdinalIgnoreCase);
                    _storeState = loaded;
                    return;
                }
            }
        }
        catch
        {
            // Recover cleanly from corrupt state cache
        }
        _storeState = new YaraRuleStoreState();
    }

    private void SaveStoreStateUnlocked()
    {
        try
        {
            Directory.CreateDirectory(YaraRootDir);
            File.WriteAllText(StoreStatePath, JsonSerializer.Serialize(_storeState, JsonOptions));
        }
        catch
        {
            // Non-fatal
        }
    }

    private static void EnumerateFilesSafely(
        string rootDir,
        List<string> files,
        List<YaraScanError> errors,
        ref int filesSkipped,
        CancellationToken ct)
    {
        var pendingDirs = new Stack<string>();
        pendingDirs.Push(rootDir);

        while (pendingDirs.Count > 0)
        {
            if (ct.IsCancellationRequested)
                break;
            if (files.Count >= MaxScanFiles)
            {
                errors.Add(new YaraScanError
                {
                    FilePath = rootDir,
                    Code = "FILE_COUNT_LIMIT",
                    Message = $"Enumeration stopped at the safety limit of {MaxScanFiles:N0} files. Scan a narrower folder to inspect the remaining files."
                });
                return;
            }

            var dir = pendingDirs.Pop();
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    if (files.Count >= MaxScanFiles)
                    {
                        errors.Add(new YaraScanError
                        {
                            FilePath = rootDir,
                            Code = "FILE_COUNT_LIMIT",
                            Message = $"Enumeration stopped at the safety limit of {MaxScanFiles:N0} files. Scan a narrower folder to inspect the remaining files."
                        });
                        return;
                    }
                    files.Add(file);
                }

                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var attr = File.GetAttributes(sub);
                    // Avoid reparse-point / symlink loops
                    if ((attr & FileAttributes.ReparsePoint) != 0)
                        continue;
                    pendingDirs.Push(sub);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                filesSkipped++;
                errors.Add(new YaraScanError
                {
                    FilePath = dir,
                    Code = "DIR_ACCESS_ERROR",
                    Message = ex.Message
                });
            }
        }
    }

    // ---------- Pure static parsers (unit-tested) ----------

    /// <summary>
    /// Parses genuine yara64.exe stdout produced with flags <c>-m -s -g</c>.
    /// Header line format:
    /// <c>RuleName [tag1,tag2] [key1="val1",key2=42] C:\path\to\file</c>
    /// Matched string lines:
    /// <c>0x0:$id: matched text</c>
    /// </summary>
    internal static IReadOnlyList<YaraRuleMatch> ParseYaraScanOutput(string stdout, string fallbackFilePath)
    {
        var matches = new List<YaraRuleMatch>();
        if (string.IsNullOrWhiteSpace(stdout))
            return matches;

        YaraRuleMatchBuilder? current = null;
        var lines = stdout.Replace("\r\n", "\n").Split('\n');

        foreach (var rawLine in lines)
        {
            if (string.IsNullOrWhiteSpace(rawLine))
                continue;

            var strMatch = MatchedStringLineRegex.Match(rawLine);
            if (strMatch.Success && current is not null)
            {
                current.MatchedStrings.Add(new YaraMatchedString
                {
                    Offset = strMatch.Groups[1].Value,
                    Identifier = strMatch.Groups[2].Value,
                    Preview = strMatch.Groups[3].Value.Trim()
                });
                continue;
            }

            if (current is not null)
            {
                matches.Add(current.Build());
                current = null;
            }

            var parsedHeader = ParseMatchHeaderLine(rawLine, fallbackFilePath);
            if (parsedHeader is not null)
                current = parsedHeader;
        }

        if (current is not null)
            matches.Add(current.Build());

        return matches;
    }

    private static YaraRuleMatchBuilder? ParseMatchHeaderLine(string line, string fallbackFilePath)
    {
        var pos = 0;
        SkipSpaces(line, ref pos);
        var nameStart = pos;
        while (pos < line.Length && !char.IsWhiteSpace(line[pos]))
            pos++;

        if (pos == nameStart)
            return null;

        var ruleName = line[nameStart..pos];
        var tags = new List<string>();
        var metadata = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // Parse up to two bracket blocks: [tags] then [metadata] (produced by -g -m)
        var blocks = new List<string>();
        for (var b = 0; b < 2; b++)
        {
            SkipSpaces(line, ref pos);
            if (pos < line.Length && line[pos] == '[')
            {
                var block = ReadBracketBlock(line, ref pos);
                if (block is not null)
                    blocks.Add(block);
            }
            else
            {
                break;
            }
        }

        if (blocks.Count == 2)
        {
            tags.AddRange(ParseTagsBlock(blocks[0]));
            ParseMetadataBlock(blocks[1], metadata);
        }
        else if (blocks.Count == 1)
        {
            if (blocks[0].Contains('='))
                ParseMetadataBlock(blocks[0], metadata);
            else
                tags.AddRange(ParseTagsBlock(blocks[0]));
        }

        SkipSpaces(line, ref pos);
        var filePath = pos < line.Length ? line[pos..].Trim() : fallbackFilePath;
        if (string.IsNullOrWhiteSpace(filePath))
            filePath = fallbackFilePath;

        return new YaraRuleMatchBuilder
        {
            RuleName = ruleName,
            FilePath = filePath,
            Tags = tags,
            Metadata = metadata
        };
    }

    private static string? ReadBracketBlock(string line, ref int pos)
    {
        if (pos >= line.Length || line[pos] != '[')
            return null;

        pos++; // consume '['
        var start = pos;
        var inQuotes = false;
        while (pos < line.Length)
        {
            var c = line[pos];
            if (inQuotes)
            {
                if (c == '\\' && pos + 1 < line.Length)
                {
                    pos += 2;
                    continue;
                }
                if (c == '"')
                    inQuotes = false;
            }
            else
            {
                if (c == '"')
                    inQuotes = true;
                else if (c == ']')
                {
                    var content = line[start..pos];
                    pos++; // consume ']'
                    return content;
                }
            }
            pos++;
        }

        return null;
    }

    private static IEnumerable<string> ParseTagsBlock(string block) =>
        block.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    internal static void ParseMetadataBlock(string block, Dictionary<string, string> target)
    {
        var i = 0;
        while (i < block.Length)
        {
            while (i < block.Length && (block[i] == ',' || char.IsWhiteSpace(block[i])))
                i++;
            if (i >= block.Length)
                break;

            var keyStart = i;
            while (i < block.Length && block[i] != '=' && block[i] != ',')
                i++;
            var key = block[keyStart..i].Trim();
            if (i >= block.Length || block[i] != '=')
                break;

            i++; // consume '='
            string val;
            if (i < block.Length && block[i] == '"')
            {
                i++; // consume opening '"'
                var sb = new StringBuilder();
                while (i < block.Length)
                {
                    var c = block[i];
                    if (c == '\\' && i + 1 < block.Length)
                    {
                        var next = block[i + 1];
                        sb.Append(next switch
                        {
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            '"' => '"',
                            '\\' => '\\',
                            _ => next
                        });
                        i += 2;
                        continue;
                    }
                    if (c == '"')
                    {
                        i++; // consume closing '"'
                        break;
                    }
                    sb.Append(c);
                    i++;
                }
                val = sb.ToString();
            }
            else
            {
                var valStart = i;
                while (i < block.Length && block[i] != ',')
                    i++;
                val = block[valStart..i].Trim();
            }

            if (!string.IsNullOrWhiteSpace(key))
                target[key] = val;
        }
    }

    internal static IReadOnlyList<string> ExtractRuleNamesFromSource(string filePath)
    {
        try
        {
            var text = File.ReadAllText(filePath);
            // Strip /* ... */ block comments and // line comments before extracting rule declarations
            var stripped = Regex.Replace(text, @"/\*[\s\S]*?\*/|//[^\r\n]*", string.Empty);
            return RuleDeclarationRegex.Matches(stripped)
                .Select(m => m.Groups[1].Value)
                .Distinct(StringComparer.Ordinal)
                .ToList();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    internal static bool IsSupportedRuleExtension(string path)
    {
        var ext = Path.GetExtension(path);
        return string.Equals(ext, ".yar", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(ext, ".yara", StringComparison.OrdinalIgnoreCase);
    }

    private void LoadFalsePositiveExclusionsUnlocked()
    {
        if (!File.Exists(FalsePositiveExclusionsPath))
        {
            _falsePositiveExclusions = new List<YaraFalsePositiveExclusion>();
            return;
        }

        var json = File.ReadAllText(FalsePositiveExclusionsPath);
        var loaded = JsonSerializer.Deserialize<List<YaraFalsePositiveExclusion>>(json) ?? new List<YaraFalsePositiveExclusion>();
        var valid = new List<YaraFalsePositiveExclusion>();
        foreach (var item in loaded)
        {
            if (item is null || string.IsNullOrWhiteSpace(item.FilePath) ||
                string.IsNullOrWhiteSpace(item.Sha256) || item.Sha256.Length != 64 ||
                !item.Sha256.All(Uri.IsHexDigit))
                continue;

            try
            {
                valid.Add(new YaraFalsePositiveExclusion
                {
                    FilePath = Path.GetFullPath(item.FilePath),
                    Sha256 = item.Sha256,
                    SizeBytes = item.SizeBytes,
                    LastWriteTimeUtc = item.LastWriteTimeUtc,
                    Reason = item.Reason ?? string.Empty,
                    AddedAt = item.AddedAt
                });
            }
            catch
            {
                // Ignore malformed paths in the persisted list; never let them suppress scans.
            }
        }

        _falsePositiveExclusions = valid
            .GroupBy(item => item.FilePath, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.Last())
            .ToList();
    }

    private async Task SaveFalsePositiveExclusionsUnlockedAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(YaraRootDir);
        var tempPath = FalsePositiveExclusionsPath + ".tmp";
        try
        {
            var json = JsonSerializer.Serialize(_falsePositiveExclusions, JsonOptions);
            await File.WriteAllTextAsync(tempPath, json, ct).ConfigureAwait(false);
            File.Move(tempPath, FalsePositiveExclusionsPath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("YaraEngineService", ex); }
        }
    }

    private static bool PathEquals(string left, string right)
    {
        try
        {
            return string.Equals(Path.GetFullPath(left), Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static async Task<string> ComputeFileSha256Async(string path, CancellationToken ct)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 128 * 1024, useAsync: true);
        var hash = await SHA256.HashDataAsync(stream, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash);
    }

    internal static async Task<bool> IsExactFalsePositiveExclusionAsync(
        string filePath,
        IReadOnlyList<YaraFalsePositiveExclusion> exclusions,
        CancellationToken ct)
    {
        var exclusion = exclusions.FirstOrDefault(item => PathEquals(item.FilePath, filePath));
        if (exclusion is null)
            return false;

        try
        {
            var file = new FileInfo(filePath);
            if (!file.Exists || file.Length != exclusion.SizeBytes || file.LastWriteTimeUtc != exclusion.LastWriteTimeUtc)
                return false;

            var sha256 = await ComputeFileSha256Async(filePath, ct).ConfigureAwait(false);
            return string.Equals(sha256, exclusion.Sha256, StringComparison.OrdinalIgnoreCase);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // An unreadable or changed file is not excluded; the normal scanner reports its real error.
            return false;
        }
    }

    private static string SanitizeRuleFileName(string name)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var clean = new string(name.Select(c => invalid.Contains(c) ? '_' : c).ToArray());
        if (!IsSupportedRuleExtension(clean))
            clean += ".yar";
        return clean;
    }

    private static string MakeRuleId(YaraRuleSource source, string fileName) =>
        $"{source.ToString().ToLowerInvariant()}:{fileName.ToLowerInvariant()}";

    private static string ComputeFileSha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static void SkipSpaces(string s, ref int pos)
    {
        while (pos < s.Length && char.IsWhiteSpace(s[pos]))
            pos++;
    }

    private static IEnumerable<string> SplitNonEmptyLines(string text) =>
        string.IsNullOrWhiteSpace(text)
            ? Array.Empty<string>()
            : text.Replace("\r\n", "\n").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    // ---------- Managed process execution ----------

    private sealed record NativeProcessRun(int ExitCode, string Output, string Error);

    private static async Task<OperationResult<NativeProcessRun>> RunProcessAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct)
    {
        Process? process = null;
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = fileName,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            foreach (var arg in arguments)
                startInfo.ArgumentList.Add(arg);

            process = new Process { StartInfo = startInfo };
            process.Start();

            using var timeoutCts = new CancellationTokenSource(timeout);
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

            var outTask = ReadCappedAsync(process.StandardOutput, MaxNativeStdoutCharacters, linkedCts.Token);
            var errTask = ReadCappedAsync(process.StandardError, MaxNativeStderrCharacters, linkedCts.Token);

            await process.WaitForExitAsync(linkedCts.Token).ConfigureAwait(false);
            var output = await outTask.ConfigureAwait(false);
            var error = await errTask.ConfigureAwait(false);
            if (output.WasTruncated || error.WasTruncated)
            {
                var streams = string.Join(" and ", new[]
                {
                    output.WasTruncated ? "standard output" : string.Empty,
                    error.WasTruncated ? "standard error" : string.Empty
                }.Where(value => value.Length > 0));
                return OperationResult<NativeProcessRun>.Fail(
                    $"Native YARA process output exceeded its safe capture limit ({streams}); the scan/compile result was not accepted.",
                    "OUTPUT_LIMIT_EXCEEDED");
            }

            return OperationResult<NativeProcessRun>.Ok(new NativeProcessRun(process.ExitCode, output.Text, error.Text));
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            return OperationResult<NativeProcessRun>.Fail(
                ct.IsCancellationRequested ? "Scan cancelled by user." : $"Native YARA process timed out after {timeout.TotalSeconds:F0}s.",
                ct.IsCancellationRequested ? "CANCELLED" : "TIMEOUT");
        }
        catch (Exception ex)
        {
            TryKill(process);
            return OperationResult<NativeProcessRun>.Fail($"Failed to execute '{Path.GetFileName(fileName)}': {ex.Message}", "PROCESS_FAILED");
        }
        finally
        {
            process?.Dispose();
        }
    }

    private sealed record CappedProcessOutput(string Text, bool WasTruncated);

    private static async Task<CappedProcessOutput> ReadCappedAsync(StreamReader reader, int maxCharacters, CancellationToken ct)
    {
        var builder = new StringBuilder(Math.Min(maxCharacters, 64 * 1024));
        var buffer = new char[8192];
        var truncated = false;
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) > 0)
        {
            var remaining = maxCharacters - builder.Length;
            if (remaining > 0)
                builder.Append(buffer, 0, Math.Min(read, remaining));
            if (read > remaining)
                truncated = true;
        }

        return new CappedProcessOutput(builder.ToString(), truncated);
    }

    private static void TryKill(Process? process)
    {
        try
        {
            if (process is not null && !process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch
        {
            // Ignore race on exit
        }
    }

    private sealed class YaraRuleMatchBuilder
    {
        public string RuleName { get; init; } = string.Empty;
        public string FilePath { get; init; } = string.Empty;
        public List<string> Tags { get; init; } = new();
        public Dictionary<string, string> Metadata { get; init; } = new(StringComparer.OrdinalIgnoreCase);
        public List<YaraMatchedString> MatchedStrings { get; init; } = new();

        public YaraRuleMatch Build()
        {
            Metadata.TryGetValue("description", out var desc);
            Metadata.TryGetValue("author", out var author);
            Metadata.TryGetValue("severity", out var severity);
            Metadata.TryGetValue("category", out var category);
            Metadata.TryGetValue("reference", out var reference);

            return new YaraRuleMatch
            {
                RuleName = RuleName,
                FilePath = FilePath,
                Description = desc ?? string.Empty,
                Author = author ?? string.Empty,
                Severity = string.IsNullOrWhiteSpace(severity) ? "Medium" : severity,
                Category = string.IsNullOrWhiteSpace(category) ? "Suspicious" : category,
                Reference = reference ?? string.Empty,
                Tags = Tags,
                Metadata = Metadata,
                MatchedStrings = MatchedStrings
            };
        }
    }

    private sealed class YaraRuleStoreState
    {
        public HashSet<string> DisabledRuleIds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, CachedRuleValidation> ValidationCache { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private sealed class CachedRuleValidation
    {
        public string Sha256 { get; set; } = string.Empty;
        public bool IsValid { get; set; }
        public List<string> RuleNames { get; set; } = new();
        public string? ErrorMessage { get; set; }
        public DateTimeOffset LastValidatedAt { get; set; }
    }
}
