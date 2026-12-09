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
/// </summary>
public sealed class DpapiAgentSessionStore : IAgentSessionStore
{
    private readonly string _filePath;
    private readonly byte[] _entropy = Encoding.UTF8.GetBytes("BECETTI-SECURITY-AGENT-v1");

    public DpapiAgentSessionStore(string? dataDirectory = null)
    {
        var directory = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BecettiSecurity");
        _filePath = Path.Combine(directory, "agent-session.dat");
    }

    [System.Runtime.Versioning.SupportedOSPlatformGuard("windows")]
    public bool ProtectionActive => OperatingSystem.IsWindows();

    public async Task<AgentSession?> LoadAsync(CancellationToken ct = default)
    {
        if (!File.Exists(_filePath))
            return null;

        try
        {
            var bytes = await File.ReadAllBytesAsync(_filePath, ct).ConfigureAwait(false);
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
        if (File.Exists(_filePath))
            File.Delete(_filePath);
        return Task.CompletedTask;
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
