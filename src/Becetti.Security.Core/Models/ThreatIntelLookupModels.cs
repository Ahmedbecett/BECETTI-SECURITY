namespace Becetti.Security.Core.Models;

public sealed class VirusTotalLookupResult
{
    public string Query { get; init; } = string.Empty;
    public string QueryType { get; init; } = string.Empty; // hash, url, ip, domain
    public bool Found { get; init; }
    public int Malicious { get; init; }
    public int Suspicious { get; init; }
    public int Harmless { get; init; }
    public int Undetected { get; init; }
    public int TotalEngines => Malicious + Suspicious + Harmless + Undetected;
    public string Verdict { get; init; } = "Unknown";
    public string? ThreatLabel { get; init; }
    public IReadOnlyList<string> DetectionNames { get; init; } = Array.Empty<string>();
    public string? Permalink { get; init; }
    public string RawSummary { get; init; } = string.Empty;
}

public sealed class MalwareBazaarLookupResult
{
    public string Sha256 { get; init; } = string.Empty;
    public bool Found { get; init; }
    public string? Signature { get; init; }
    public string? FileType { get; init; }
    public string? FileName { get; init; }
    public string? FirstSeen { get; init; }
    public string? Reporter { get; init; }
    public string? Tags { get; init; }
    public string RawSummary { get; init; } = string.Empty;
}

public sealed class ThreatIntelLookupReport
{
    public DateTimeOffset LookedUpAt { get; init; } = DateTimeOffset.UtcNow;
    public string Query { get; init; } = string.Empty;
    public VirusTotalLookupResult? VirusTotal { get; init; }
    public MalwareBazaarLookupResult? MalwareBazaar { get; init; }
    public string? ErrorMessage { get; init; }
}
