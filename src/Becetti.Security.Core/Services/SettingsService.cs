using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Settings stored as JSON under %LocalAppData%\BecettiSecurity.
/// Tokens are stored separately and protected with DPAPI (CurrentUser scope)
/// on Windows. On non-Windows hosts protection is unavailable and the store
/// reports ProtectionActive = false instead of pretending otherwise.
/// </summary>
public sealed class SettingsService : ISettingsService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public SettingsService(string? dataDirectory = null)
    {
        DataDirectory = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BecettiSecurity");
    }

    public AppSettings Current { get; private set; } = new();
    public string DataDirectory { get; }

    private string SettingsPath => Path.Combine(DataDirectory, "settings.json");

    public async Task LoadAsync(CancellationToken ct = default)
    {
        try
        {
            if (!File.Exists(SettingsPath))
            {
                // First run: no saved preference yet. Default the UI language to the
                // real OS display language (Arabic devices get Arabic, everything else
                // gets English) instead of hardcoding English. This is only a starting
                // point — the user can change it any time in Settings, and that choice
                // is what gets persisted and respected afterward.
                var osLanguage = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
                var initialLanguage = osLanguage.ToLowerInvariant() switch
                {
                    "ar" => "ar",
                    "fr" => "fr",
                    "es" => "es",
                    "de" => "de",
                    "tr" => "tr",
                    _ => "en"
                };
                Current = new AppSettings
                {
                    Language = initialLanguage
                };
                return;
            }

            var json = await File.ReadAllTextAsync(SettingsPath, ct).ConfigureAwait(false);
            Current = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions) ?? new AppSettings();
        }
        catch
        {
            // Corrupt settings must never crash the app; fall back to defaults.
            Current = new AppSettings();
        }
    }

    public async Task SaveAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(DataDirectory);
        var json = JsonSerializer.Serialize(Current, JsonOptions);
        await File.WriteAllTextAsync(SettingsPath, json, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Synchronous save for background workers. Writes through a temporary file
    /// and swaps it in, so a crash mid-write cannot leave a truncated settings
    /// file that resets the user's configuration on next launch.
    /// </summary>
    public void Save()
    {
        try
        {
            Directory.CreateDirectory(DataDirectory);
            var json = JsonSerializer.Serialize(Current, JsonOptions);
            var temp = SettingsPath + ".tmp";
            File.WriteAllText(temp, json);
            if (File.Exists(SettingsPath)) File.Replace(temp, SettingsPath, null);
            else File.Move(temp, SettingsPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Losing a settings write is recoverable; crashing the agent is not.
        }
    }
}

/// <summary>
/// DPAPI-protected secret storage for long-lived credentials such as the
/// platform agent key. Values live in <c>secrets.dat</c> next to the settings
/// file, encrypted with the current Windows user's key.
/// </summary>
public sealed class SecretStore : ISecretStore
{
    private readonly string _filePath;
    private readonly string _entropy = "BECETTI-SECURITY-secrets-v1";
    private readonly object _gate = new();

    public SecretStore(string? dataDirectory = null)
    {
        var dir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BecettiSecurity");
        Directory.CreateDirectory(dir);
        _filePath = Path.Combine(dir, "secrets.dat");
    }

    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    public bool ProtectionActive => OperatingSystem.IsWindows();

    public string? Get(string name)
    {
        var all = ReadAll();
        return all.TryGetValue(name, out var value) ? value : null;
    }

    public void Set(string name, string value)
    {
        lock (_gate)
        {
            var all = ReadAll();
            all[name] = value;
            WriteAll(all);
        }
    }

    public void Delete(string name)
    {
        lock (_gate)
        {
            var all = ReadAll();
            if (all.Remove(name)) WriteAll(all);
        }
    }

    private Dictionary<string, string> ReadAll()
    {
        try
        {
            if (!File.Exists(_filePath)) return new Dictionary<string, string>();

            var bytes = File.ReadAllBytes(_filePath);
            if (ProtectionActive)
            {
                var entropy = Encoding.UTF8.GetBytes(_entropy);
                bytes = ProtectedData.Unprotect(bytes, entropy, DataProtectionScope.CurrentUser);
            }
            var json = Encoding.UTF8.GetString(bytes);
            return JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new Dictionary<string, string>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            // A corrupt or undecryptable secret file means "not enrolled"; the
            // agent reports that honestly rather than pretending to have a key.
            return new Dictionary<string, string>();
        }
    }

    private void WriteAll(Dictionary<string, string> all)
    {
        var json = JsonSerializer.Serialize(all);
        var bytes = Encoding.UTF8.GetBytes(json);
        if (ProtectionActive)
        {
            var entropy = Encoding.UTF8.GetBytes(_entropy);
            bytes = ProtectedData.Protect(bytes, entropy, DataProtectionScope.CurrentUser);
        }
        var temp = _filePath + ".tmp";
        File.WriteAllBytes(temp, bytes);
        if (File.Exists(_filePath)) File.Replace(temp, _filePath, null);
        else File.Move(temp, _filePath);
    }
}

/// <summary>DPAPI-protected token storage.</summary>
public sealed class TokenStore : ITokenStore
{
    private readonly string _filePath;
    private readonly string _entropy = "BECETTI-SECURITY-v1";

    public TokenStore(string? dataDirectory = null)
    {
        var dir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BecettiSecurity");
        _filePath = Path.Combine(dir, "tokens.dat");
    }

    // Tells the platform-compatibility analyzer that this property is a valid
    // "are we on Windows" guard, so the DPAPI calls below that are only reachable
    // when it is true are not flagged as CA1416 (unsupported on all platforms).
    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    public bool ProtectionActive => OperatingSystem.IsWindows();

    public async Task SaveAsync(AuthTokens tokens, CancellationToken ct = default)
    {
        var json = JsonSerializer.Serialize(tokens);
        var bytes = Encoding.UTF8.GetBytes(json);

        if (ProtectionActive)
        {
            var entropy = Encoding.UTF8.GetBytes(_entropy);
            bytes = ProtectedData.Protect(bytes, entropy, DataProtectionScope.CurrentUser);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(_filePath)!);
        await File.WriteAllBytesAsync(_filePath, bytes, ct).ConfigureAwait(false);
    }

    public async Task<AuthTokens?> LoadAsync(CancellationToken ct = default)
    {
        if (!File.Exists(_filePath))
            return null;

        var bytes = await File.ReadAllBytesAsync(_filePath, ct).ConfigureAwait(false);

        if (ProtectionActive)
        {
            var entropy = Encoding.UTF8.GetBytes(_entropy);
            bytes = ProtectedData.Unprotect(bytes, entropy, DataProtectionScope.CurrentUser);
        }

        var json = Encoding.UTF8.GetString(bytes);
        return JsonSerializer.Deserialize<AuthTokens>(json);
    }

    public Task ClearAsync(CancellationToken ct = default)
    {
        if (File.Exists(_filePath))
            File.Delete(_filePath);
        return Task.CompletedTask;
    }
}

/// <summary>
/// Stores user-provided third-party API credentials only in a DPAPI-protected
/// file under the current user's local app-data directory. Plaintext secrets
/// are never written to settings.json or exposed through a display property.
/// </summary>
public sealed class DpapiUserSecretStore : IUserSecretStore
{
    private readonly string _filePath;
    private readonly byte[] _entropy = Encoding.UTF8.GetBytes("BECETTI-SECURITY-user-secrets-v1");
    private readonly SemaphoreSlim _gate = new(1, 1);
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public DpapiUserSecretStore(ISettingsService settings)
    {
        _filePath = Path.Combine(settings.DataDirectory, "secrets.dat");
    }

    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    public bool ProtectionActive => OperatingSystem.IsWindows();

    public async Task<string?> GetSecretAsync(string name, CancellationToken ct = default)
    {
        ValidateName(name);
        if (!ProtectionActive)
        {
            if (!File.Exists(_filePath))
                return null;
            throw new PlatformNotSupportedException("Existing user API keys can only be decrypted on the Windows user account that protected them.");
        }
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var values = await ReadSecretsUnlockedAsync(ct).ConfigureAwait(false);
            return values.TryGetValue(name, out var secret) ? secret : null;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveSecretAsync(string name, string secret, CancellationToken ct = default)
    {
        ValidateName(name);
        if (string.IsNullOrWhiteSpace(secret) || secret.Length > 1024)
            throw new ArgumentException("Secret must contain between 1 and 1,024 characters.", nameof(secret));
        EnsureProtectionAvailable();

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var values = await ReadSecretsUnlockedAsync(ct).ConfigureAwait(false);
            values[name] = secret;
            await WriteSecretsUnlockedAsync(values, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task DeleteSecretAsync(string name, CancellationToken ct = default)
    {
        ValidateName(name);
        if (!ProtectionActive && !File.Exists(_filePath))
            return;
        EnsureProtectionAvailable();
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var values = await ReadSecretsUnlockedAsync(ct).ConfigureAwait(false);
            if (!values.Remove(name))
                return;
            if (values.Count == 0)
            {
                if (File.Exists(_filePath))
                    File.Delete(_filePath);
            }
            else
            {
                await WriteSecretsUnlockedAsync(values, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private void EnsureProtectionAvailable()
    {
        if (!ProtectionActive)
            throw new PlatformNotSupportedException("User API keys are stored only with Windows DPAPI protection; plaintext fallback is disabled.");
    }

    private static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 64 ||
            name.Any(character => !(char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.')))
            throw new ArgumentException("Secret name contains invalid characters.", nameof(name));
    }

    private async Task<Dictionary<string, string>> ReadSecretsUnlockedAsync(CancellationToken ct)
    {
        if (!File.Exists(_filePath))
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var protectedBytes = await File.ReadAllBytesAsync(_filePath, ct).ConfigureAwait(false);
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("DPAPI decryption requires Windows.");
        var plainBytes = ProtectedData.Unprotect(protectedBytes, _entropy, DataProtectionScope.CurrentUser);
        var loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(Encoding.UTF8.GetString(plainBytes));
        return loaded is null
            ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(loaded, StringComparer.OrdinalIgnoreCase);
    }

    private async Task WriteSecretsUnlockedAsync(Dictionary<string, string> values, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("DPAPI encryption requires Windows.");
        Directory.CreateDirectory(Path.GetDirectoryName(_filePath)!);
        var tempPath = _filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var plainBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(values, JsonOptions));
            var protectedBytes = ProtectedData.Protect(plainBytes, _entropy, DataProtectionScope.CurrentUser);
            await File.WriteAllBytesAsync(tempPath, protectedBytes, ct).ConfigureAwait(false);
            File.Move(tempPath, _filePath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch (Exception ex) { Becetti.Security.Core.Diagnostics.CoreLog.Warn("SettingsService", ex); }
        }
    }
}
