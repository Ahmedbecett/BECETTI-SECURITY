using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Signed, versioned catalog of detection-content packs (YARA rules). A version is immutable;
/// the server signs it when it is published and the endpoint verifies that signature and the
/// content hash before the native YARA compiler is allowed to see the file. Content that the
/// server cannot sign is never published.
/// </summary>
public sealed class PluginCatalogService
{
    public const string PayloadVersion = "BECETTI-PLUGIN-V1";
    public const int MaxContentBytes = 512 * 1024;

    private static readonly Regex RulePattern =
        new(@"^\s*(?:global\s+|private\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex IncludePattern = new(@"^\s*include\b", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex ImportPattern =
        new(@"^\s*import\s+""([A-Za-z0-9_]+)""", RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly HashSet<string> AllowedImports =
        new(StringComparer.OrdinalIgnoreCase) { "pe", "math", "hash", "elf", "cuckoo", "magic", "dotnet", "time" };

    private readonly AppDbContext _db;
    private readonly CommandSigner _signer;

    public PluginCatalogService(AppDbContext db, CommandSigner signer)
    {
        _db = db;
        _signer = signer;
    }

    public bool SigningConfigured => _signer.IsConfigured;

    /// <summary>Normalizes line endings so the hash is the same on the server and on the endpoint.</summary>
    public static string Normalize(string content) => content.Replace("\r\n", "\n").Replace('\r', '\n');

    public static string Hash(string content) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant();

    /// <summary>Returns null when the content can be published, otherwise the reason it cannot.</summary>
    public static string? ValidateContent(string content)
    {
        var normalized = Normalize(content);
        var bytes = Encoding.UTF8.GetByteCount(normalized);
        if (bytes == 0)
            return "The content is empty.";
        if (bytes > MaxContentBytes)
            return $"The content is {bytes} bytes; the limit is {MaxContentBytes} bytes.";
        if (normalized.Contains('\0'))
            return "The content must be text.";
        if (IncludePattern.IsMatch(normalized))
            return "An include directive is not allowed: a plugin must be self-contained.";
        if (!RulePattern.IsMatch(normalized))
            return "The content does not declare a YARA rule.";
        foreach (Match match in ImportPattern.Matches(normalized))
        {
            if (!AllowedImports.Contains(match.Groups[1].Value))
                return $"The YARA module '{match.Groups[1].Value}' is not allowed in a plugin.";
        }

        return null;
    }

    /// <summary>The exact string the endpoint rebuilds from what it receives before verifying.</summary>
    public static string CanonicalPayload(Guid pluginId, int version, string sha256, int sizeBytes) =>
        string.Join("\n", PayloadVersion, pluginId.ToString("D"), version.ToString(System.Globalization.CultureInfo.InvariantCulture),
            sha256, sizeBytes.ToString(System.Globalization.CultureInfo.InvariantCulture));

    public async Task<PluginVersion> PublishAsync(Plugin plugin, string content, string? notes, Guid? userId, CancellationToken ct)
    {
        if (!_signer.IsConfigured)
            throw new InvalidOperationException("The server signing key is not configured.");

        var normalized = Normalize(content);
        var next = await _db.PluginVersions
            .Where(v => v.PluginId == plugin.Id)
            .Select(v => (int?)v.Version)
            .MaxAsync(ct) ?? 0;

        var version = new PluginVersion
        {
            PluginId = plugin.Id,
            Version = next + 1,
            Sha256 = Hash(normalized),
            Content = normalized,
            SizeBytes = Encoding.UTF8.GetByteCount(normalized),
            Notes = string.IsNullOrWhiteSpace(notes) ? null : notes.Trim(),
            PublishedByUserId = userId,
            PublishedAt = DateTimeOffset.UtcNow
        };
        version.Signature = _signer.Sign(CanonicalPayload(plugin.Id, version.Version, version.Sha256, version.SizeBytes));
        version.KeyId = _signer.KeyId!;

        _db.PluginVersions.Add(version);
        plugin.UpdatedAt = version.PublishedAt;
        await _db.SaveChangesAsync(ct);
        return version;
    }

    public static PluginResponse ToResponse(Plugin plugin, IEnumerable<PluginVersion> versions)
    {
        var ordered = versions.OrderBy(v => v.Version).ToList();
        return new PluginResponse
        {
            Id = plugin.Id,
            Name = plugin.Name,
            Description = plugin.Description,
            Category = plugin.Category,
            EnabledVersionId = plugin.EnabledVersionId,
            EnabledVersion = ordered.FirstOrDefault(v => v.Id == plugin.EnabledVersionId)?.Version,
            EnabledByUserId = plugin.EnabledByUserId,
            EnabledAt = plugin.EnabledAt,
            CreatedByUserId = plugin.CreatedByUserId,
            CreatedAt = plugin.CreatedAt,
            UpdatedAt = plugin.UpdatedAt,
            Versions = ordered.Select(v => new PluginVersionResponse
            {
                Id = v.Id,
                Version = v.Version,
                Sha256 = v.Sha256,
                KeyId = v.KeyId,
                SizeBytes = v.SizeBytes,
                Notes = v.Notes,
                PublishedByUserId = v.PublishedByUserId,
                PublishedAt = v.PublishedAt
            }).ToList()
        };
    }

    public static AgentPluginDto ToAgentDto(Plugin plugin, PluginVersion version) => new()
    {
        PluginId = plugin.Id,
        Name = plugin.Name,
        Category = plugin.Category,
        Version = version.Version,
        Sha256 = version.Sha256,
        Signature = version.Signature,
        KeyId = version.KeyId,
        SizeBytes = version.SizeBytes,
        Content = version.Content
    };
}
