namespace Becetti.Security.Core.Models;

/// <summary>
/// A user-confirmed, exact-file YARA false-positive exception. A file is skipped
/// only when its normalized path, byte length, last-write time, AND freshly
/// computed SHA-256 all still match this record. Any file change restores scanning.
/// </summary>
public sealed class YaraFalsePositiveExclusion
{
    public string FilePath { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastWriteTimeUtc { get; init; }
    public string Reason { get; init; } = string.Empty;
    public DateTimeOffset AddedAt { get; init; } = DateTimeOffset.UtcNow;

    public string DisplayLine => $"{Path.GetFileName(FilePath)} · SHA-256 {Sha256[..Math.Min(Sha256.Length, 12)]}… · {Reason}";
}
