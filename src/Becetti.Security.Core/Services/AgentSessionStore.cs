using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Becetti.Security.Core.Services;

/// <summary>Stores the device credential issued at enrollment.</summary>
public interface IAgentSessionStore
{
    /// <summary>True when the credential is encrypted at rest (DPAPI).</summary>
    bool ProtectionActive { get; }

    Task<AgentSession?> LoadAsync(CancellationToken ct = default);
    Task SaveAsync(AgentSession session, CancellationToken ct = default);
    Task ClearAsync(CancellationToken ct = default);
}

/// <summary>
/// DPAPI-protected file (machine scope, so the background agent and the signed-in desktop
/// session see the same credential). On a non-Windows host - which only happens in tests -
/// the file is written unencrypted and <see cref="ProtectionActive"/> reports false.
///
/// The credential belongs to the machine, not to a user profile: it lives in
/// %ProgramData%\BecettiSecurity, so an enrollment run as SYSTEM by the silent installer is the
/// same device for every user who signs in. A credential written to the old per-user location
/// (before this was machine-wide) is still read when no machine-wide file exists.
/// </summary>
public sealed class DpapiAgentSessionStore : IAgentSessionStore
{
    private readonly string _filePath;
    private readonly string? _legacyFilePath;
    private readonly byte[] _entropy = Encoding.UTF8.GetBytes("BECETTI-SECURITY-AGENT-v1");

    public DpapiAgentSessionStore(string? dataDirectory = null)
    {
        var directory = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "BecettiSecurity");
        _filePath = Path.Combine(directory, "agent-session.dat");
        _legacyFilePath = dataDirectory is null
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "BecettiSecurity",
                "agent-session.dat")
            : null;
    }

    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    public bool ProtectionActive => OperatingSystem.IsWindows();

    public async Task<AgentSession?> LoadAsync(CancellationToken ct = default)
    {
        var bytes = await ReadAsync(_filePath, ct).ConfigureAwait(false);
        if (bytes is null && _legacyFilePath is not null)
            bytes = await ReadAsync(_legacyFilePath, ct).ConfigureAwait(false);
        if (bytes is null)
            return null;

        try
        {
            if (ProtectionActive)
                bytes = ProtectedData.Unprotect(bytes, _entropy, DataProtectionScope.LocalMachine);
            return JsonSerializer.Deserialize<AgentSession>(Encoding.UTF8.GetString(bytes));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            // A credential that cannot be read is treated as "not enrolled" so the endpoint re-enrolls.
            return null;
        }
    }

    public async Task SaveAsync(AgentSession session, CancellationToken ct = default)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(session));
        if (ProtectionActive)
            bytes = ProtectedData.Protect(bytes, _entropy, DataProtectionScope.LocalMachine);

        Directory.CreateDirectory(Path.GetDirectoryName(_filePath)!);
        await File.WriteAllBytesAsync(_filePath, bytes, ct).ConfigureAwait(false);
    }

    public Task ClearAsync(CancellationToken ct = default)
    {
        foreach (var path in new[] { _filePath, _legacyFilePath })
        {
            if (path is null || !File.Exists(path))
                continue;
            try
            {
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The server has already revoked the credential; a file this process may not
                // remove (it was written by the installer as SYSTEM) is left behind.
            }
        }
        return Task.CompletedTask;
    }

    private static async Task<byte[]?> ReadAsync(string path, CancellationToken ct)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            return await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

/// <summary>In-memory store for tests and for a session that must not touch the disk.</summary>
public sealed class InMemoryAgentSessionStore : IAgentSessionStore
{
    private AgentSession? _session;

    public bool ProtectionActive => false;

    public Task<AgentSession?> LoadAsync(CancellationToken ct = default) => Task.FromResult(_session);

    public Task SaveAsync(AgentSession session, CancellationToken ct = default)
    {
        _session = session;
        return Task.CompletedTask;
    }

    public Task ClearAsync(CancellationToken ct = default)
    {
        _session = null;
        return Task.CompletedTask;
    }
}
