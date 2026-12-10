using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Net;
using System.Net.Sockets;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>An IoC received from a peer on the local mesh.</summary>
public sealed class MeshIoC
{
    public string Sha256 { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public DateTimeOffset ReceivedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string SourcePeer { get; set; } = string.Empty;
    public string MessageId { get; set; } = string.Empty;
}

/// <summary>A signed gossip envelope exchanged over UDP.</summary>
public sealed class GossipMessage
{
    public int V { get; set; } = 1;
    public string Id { get; set; } = string.Empty;
    public string Type { get; set; } = "ioc";
    public string Sha256 { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public long Ts { get; set; }
    /// <summary>Base64 SPKI of the sender's ECDSA-P256 public key.</summary>
    public string Pub { get; set; } = string.Empty;
    /// <summary>Base64 signature over the canonical payload.</summary>
    public string Sig { get; set; } = string.Empty;
}

/// <summary>
/// Pure codec for the P2P threat mesh: canonical payload building, signing
/// and verification with ECDSA-P256. No sockets here — everything is
/// unit-testable.
/// </summary>
public static class GossipCodec
{
    public static string BuildPayload(GossipMessage msg) =>
        $"{msg.V}|{msg.Id}|{msg.Type}|{msg.Sha256}|{msg.RuleId}|{msg.Severity}|{msg.Ts}";

    public static bool IsAcceptableSha256(string? sha256) =>
        sha256 is { Length: 64 } && sha256.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    public static bool IsExpired(GossipMessage msg, DateTimeOffset now, TimeSpan maxAge) =>
        Math.Abs((now - DateTimeOffset.FromUnixTimeSeconds(msg.Ts)).TotalSeconds) > maxAge.TotalSeconds;

    public static GossipMessage Create(ECDsa key, string sha256, string ruleId, string severity, DateTimeOffset now)
    {
        var msg = new GossipMessage
        {
            Id = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant(),
            Sha256 = sha256.ToLowerInvariant(),
            RuleId = ruleId,
            Severity = severity,
            Ts = now.ToUnixTimeSeconds(),
            Pub = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())
        };
        msg.Sig = Convert.ToBase64String(key.SignData(Encoding.UTF8.GetBytes(BuildPayload(msg)), HashAlgorithmName.SHA256));
        return msg;
    }

    /// <summary>True when the signature matches the embedded public key and the payload rebuilds exactly.</summary>
    public static bool Verify(GossipMessage msg)
    {
        if (msg is null || string.IsNullOrEmpty(msg.Sig) || string.IsNullOrEmpty(msg.Pub))
            return false;
        if (!IsAcceptableSha256(msg.Sha256))
            return false;

        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(msg.Pub), out _);
            return key.VerifyData(
                Encoding.UTF8.GetBytes(BuildPayload(msg)),
                Convert.FromBase64String(msg.Sig),
                HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Short, display-safe peer identifier derived from the public key.</summary>
    public static string PeerId(string pubBase64)
    {
        try
        {
            var hash = SHA256.HashData(Convert.FromBase64String(pubBase64));
            return Convert.ToHexString(hash.AsSpan(0, 4)).ToLowerInvariant();
        }
        catch
        {
            return "unknown";
        }
    }
}

/// <summary>
/// Decentralised threat mesh: signed IoC alerts gossip between app instances
/// on the local network over UDP broadcast — no central server, so a takedown
/// or DDoS of the backend cannot silence it. Received IoCs are persisted,
/// surfaced to the UI, and compiled into a local YARA rule file imported
/// through the audited rule pipeline so every subsequent scan enforces them.
/// </summary>
public interface IThreatGossipService
{
    bool IsRunning { get; }
    string LocalPeerId { get; }
    IReadOnlyList<MeshIoC> Received { get; }

    event EventHandler<MeshIoC>? IoCReceived;

    OperationResult Start();
    void Stop();

    /// <summary>Broadcasts a locally detected threat (file SHA-256) to the mesh.</summary>
    Task<OperationResult> BroadcastThreatAsync(string sha256, string ruleId, string severity, CancellationToken ct = default);
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class ThreatGossipService : IThreatGossipService, IDisposable
{
    public const int Port = 47820;
    public static readonly TimeSpan MaxMessageAge = TimeSpan.FromDays(7);
    private const int MaxAcceptedPerMinute = 30;
    private const int MaxStoredIoCs = 500;
    private const int MaxSeenIds = 1000;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly IYaraEngineService _yara;
    private readonly string _rootDir;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<MeshIoC> _received = new();
    private readonly HashSet<string> _seenIds = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<long>> _rateBuckets = new(StringComparer.Ordinal);
    private readonly object _sync = new();

    private ECDsa? _identity;
    private UdpClient? _listener;
    private CancellationTokenSource? _cts;
    private Task? _receiveLoop;

    public ThreatGossipService(IYaraEngineService yara, string? dataDirectory = null)
    {
        _yara = yara;
        var baseDir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BECETTI-SECURITY");
        _rootDir = Path.Combine(baseDir, "threat-mesh");
    }

    public bool IsRunning { get; private set; }
    public string LocalPeerId { get; private set; } = string.Empty;
    public IReadOnlyList<MeshIoC> Received { get { lock (_sync) return _received.ToList(); } }

    public event EventHandler<MeshIoC>? IoCReceived;

    public OperationResult Start()
    {
        if (IsRunning)
            return OperationResult.Ok("Mesh already running.");

        try
        {
            Directory.CreateDirectory(_rootDir);
            LoadIdentity();
            LoadReceived();

            _listener = new UdpClient();
            _listener.EnableBroadcast = true;
            _listener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _listener.Client.Bind(new IPEndPoint(IPAddress.Any, Port));

            _cts = new CancellationTokenSource();
            _receiveLoop = Task.Run(() => ReceiveLoopAsync(_cts.Token));
            IsRunning = true;
            return OperationResult.Ok($"Mesh listening on UDP {Port} as peer {LocalPeerId}.");
        }
        catch (Exception ex)
        {
            Stop();
            return OperationResult.Fail($"Mesh start failed: {ex.Message}", "MESH_START_FAILED");
        }
    }

    public void Stop()
    {
        _cts?.Cancel();
        try { _listener?.Close(); } catch { /* already closed */ }
        _listener = null;
        try { _receiveLoop?.Wait(TimeSpan.FromSeconds(2)); } catch { /* loop exiting */ }
        _receiveLoop = null;
        _cts?.Dispose();
        _cts = null;
        IsRunning = false;
    }

    public async Task<OperationResult> BroadcastThreatAsync(string sha256, string ruleId, string severity, CancellationToken ct = default)
    {
        if (!GossipCodec.IsAcceptableSha256(sha256))
            return OperationResult.Fail("Invalid SHA-256 for broadcast.", "BAD_HASH");
        if (_identity is null)
            return OperationResult.Fail("Mesh identity missing.", "NO_IDENTITY");
        if (_listener is null)
            return OperationResult.Fail("Mesh is not running.", "NOT_RUNNING");

        var msg = GossipCodec.Create(_identity, sha256, ruleId ?? "local", severity ?? "high", DateTimeOffset.UtcNow);
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(msg));

        try
        {
            await _listener.SendAsync(bytes, bytes.Length, new IPEndPoint(IPAddress.Broadcast, Port)).ConfigureAwait(false);
            return OperationResult.Ok("Threat broadcast to mesh peers.");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Broadcast failed: {ex.Message}", "BROADCAST_FAILED");
        }
    }

    // ------------------------------------------------------------------
    // Pure policy helpers (unit-tested)
    // ------------------------------------------------------------------

    /// <summary>Per-peer rate gate: true = accept this message.</summary>
    public static bool AcceptUnderRateLimit(Dictionary<string, Queue<long>> buckets, string peerId, long nowUnixSeconds, int maxPerMinute = MaxAcceptedPerMinute)
    {
        if (!buckets.TryGetValue(peerId, out var queue))
        {
            queue = new Queue<long>();
            buckets[peerId] = queue;
        }

        while (queue.Count > 0 && nowUnixSeconds - queue.Peek() > 60)
            queue.Dequeue();

        if (queue.Count >= maxPerMinute)
            return false;

        queue.Enqueue(nowUnixSeconds);
        return true;
    }

    /// <summary>Adds an IoC with dedupe + cap; returns true when it is new.</summary>
    public static bool TryAddIoC(List<MeshIoC> store, MeshIoC ioc, int max = MaxStoredIoCs)
    {
        if (store.Any(x => string.Equals(x.Sha256, ioc.Sha256, StringComparison.OrdinalIgnoreCase) &&
                           string.Equals(x.RuleId, ioc.RuleId, StringComparison.Ordinal)))
            return false;

        store.Add(ioc);
        if (store.Count > max)
            store.RemoveRange(0, store.Count - max);
        return true;
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    private void LoadIdentity()
    {
        var path = Path.Combine(_rootDir, "identity.json");
        if (File.Exists(path))
        {
            try
            {
                var protectedBytes = Convert.FromBase64String(File.ReadAllText(path).Trim());
                var raw = System.Security.Cryptography.ProtectedData.Unprotect(
                    protectedBytes, Encoding.UTF8.GetBytes("becetti-mesh"), DataProtectionScope.CurrentUser);
                _identity = ECDsa.Create();
                _identity.ImportPkcs8PrivateKey(raw, out _);
                LocalPeerId = GossipCodec.PeerId(Convert.ToBase64String(_identity.ExportSubjectPublicKeyInfo()));
                return;
            }
            catch
            {
                // Corrupt identity — fall through to regeneration.
            }
        }

        _identity = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8 = _identity.ExportPkcs8PrivateKey();
        var sealedBytes = System.Security.Cryptography.ProtectedData.Protect(
            pkcs8, Encoding.UTF8.GetBytes("becetti-mesh"), DataProtectionScope.CurrentUser);
        File.WriteAllText(path, Convert.ToBase64String(sealedBytes));
        LocalPeerId = GossipCodec.PeerId(Convert.ToBase64String(_identity.ExportSubjectPublicKeyInfo()));
    }

    private void LoadReceived()
    {
        var path = Path.Combine(_rootDir, "received.jsonl");
        if (!File.Exists(path))
            return;
        foreach (var line in File.ReadAllLines(path))
        {
            try
            {
                var ioc = JsonSerializer.Deserialize<MeshIoC>(line);
                if (ioc is not null)
                    TryAddIoC(_received, ioc);
            }
            catch
            {
                // Skip corrupt lines.
            }
        }
    }

    private void PersistIoC(MeshIoC ioc)
    {
        try
        {
            Directory.CreateDirectory(_rootDir);
            File.AppendAllText(
                Path.Combine(_rootDir, "received.jsonl"),
                JsonSerializer.Serialize(ioc) + Environment.NewLine);
        }
        catch
        {
            // Best-effort persistence; in-memory list stays authoritative.
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpClient? listener;
            lock (_sync)
            {
                listener = _listener;
            }
            if (listener is null)
                break;

            try
            {
                var result = await listener.ReceiveAsync().ConfigureAwait(false);
                _ = HandleDatagramAsync(result.Buffer);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                // Transient socket error — keep listening.
            }
        }
    }

    private async Task HandleDatagramAsync(byte[] buffer)
    {
        try
        {
            if (buffer.Length > 16 * 1024)
                return;

            var msg = JsonSerializer.Deserialize<GossipMessage>(Encoding.UTF8.GetString(buffer));
            if (msg is null || msg.Type != "ioc")
                return;

            var now = DateTimeOffset.UtcNow;
            if (GossipCodec.IsExpired(msg, now, MaxMessageAge))
                return;
            if (!GossipCodec.Verify(msg))
                return;

            var peerId = GossipCodec.PeerId(msg.Pub);

            lock (_sync)
            {
                if (_seenIds.Contains(msg.Id))
                    return;
                _seenIds.Add(msg.Id);
                while (_seenIds.Count > MaxSeenIds)
                    _seenIds.Remove(_seenIds.First());

                if (!AcceptUnderRateLimit(_rateBuckets, peerId, now.ToUnixTimeSeconds()))
                    return;
            }

            var ioc = new MeshIoC
            {
                Sha256 = msg.Sha256,
                RuleId = msg.RuleId,
                Severity = msg.Severity,
                ReceivedUtc = now,
                SourcePeer = peerId,
                MessageId = msg.Id
            };

            bool isNew;
            lock (_sync)
            {
                isNew = TryAddIoC(_received, ioc);
            }
            if (!isNew)
                return;

            PersistIoC(ioc);
            IoCReceived?.Invoke(this, ioc);

            // Compile every accepted IoC into one rule file and import it via
            // the audited YARA pipeline — subsequent scans enforce it.
            await RefreshMeshRulesAsync().ConfigureAwait(false);
        }
        catch
        {
            // A malformed packet must never take the listener down.
        }
    }

    private async Task RefreshMeshRulesAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            List<MeshIoC> snapshot;
            lock (_sync)
            {
                snapshot = _received.ToList();
            }

            var sb = new StringBuilder();
            sb.AppendLine("import \"hash\"");
            sb.AppendLine("// Auto-generated by BECETTI SECURITY threat mesh — do not edit.");
            var index = 0;
            foreach (var ioc in snapshot)
            {
                if (!GossipCodec.IsAcceptableSha256(ioc.Sha256))
                    continue;
                index++;
                sb.AppendLine($"rule mesh_ioc_{index} {{");
                sb.AppendLine($"    meta:");
                sb.AppendLine($"        severity = \"{SanitizeMeta(ioc.Severity)}\"");
                sb.AppendLine($"        source_peer = \"{SanitizeMeta(ioc.SourcePeer)}\"");
                sb.AppendLine("    condition:");
                sb.AppendLine($"        hash.sha256(0, filesize) == \"{ioc.Sha256.ToLowerInvariant()}\"");
                sb.AppendLine("}");
            }

            if (index == 0)
                return;

            var rulePath = Path.Combine(_rootDir, "mesh-iocs.yar");
            await File.WriteAllTextAsync(rulePath, sb.ToString()).ConfigureAwait(false);
            await _yara.ImportRuleFileAsync(rulePath).ConfigureAwait(false);
        }
        catch
        {
            // Rule import is retried on the next accepted IoC.
        }
        finally
        {
            _gate.Release();
        }
    }

    private static string SanitizeMeta(string value)
    {
        var sb = new StringBuilder();
        foreach (var c in value ?? string.Empty)
        {
            if (char.IsLetterOrDigit(c) || c is '-' or '_' or ' ')
                sb.Append(c);
        }
        var result = sb.ToString();
        return result.Length > 64 ? result[..64] : result;
    }

    public void Dispose()
    {
        Stop();
        _identity?.Dispose();
        _gate.Dispose();
    }
}
