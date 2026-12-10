namespace Becetti.Security.Core.Models;

public sealed class IncidentEvidence
{
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
    public string TimestampText => Timestamp.ToLocalTime().ToString("HH:mm:ss");
    public string Source { get; init; } = string.Empty;      // EventLog, ProcessWatch, AntiInfostealer
    public string Kind { get; init; } = string.Empty;        // Process, Network, Persistence, YARA, AMSI, Infostealer, File
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string Severity { get; init; } = "Medium";
    public string? ProcessName { get; init; }
    public int? ProcessId { get; init; }
    public string? FilePath { get; init; }
    public string? RemoteIp { get; init; }
    public string? MitreTechniqueId { get; init; }
}

public sealed class AttackStory
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string Title { get; init; } = string.Empty;
    public string Severity { get; init; } = "Medium"; // Low/Medium/High/Critical
    public int Score { get; init; }
    public string ScoreText => Score.ToString();
    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset EndedAt { get; init; }
    public string Summary { get; init; } = string.Empty;
    public IReadOnlyList<IncidentEvidence> Evidence { get; init; } = Array.Empty<IncidentEvidence>();
    public string EvidenceCountText => Evidence.Count.ToString();
    public IReadOnlyList<string> RecommendedActions { get; init; } = Array.Empty<string>();
    public string Status { get; init; } = "Open";
}

public sealed class ContainmentRequest
{
    public bool KillProcess { get; init; }
    public bool QuarantineFile { get; init; }
    public bool BlockIp { get; init; }
    public bool ExportEvidence { get; init; }
}

public sealed class ContainmentActionResult
{
    public string Action { get; init; } = string.Empty;
    public bool Success { get; init; }
    public string SuccessText => Success ? "Success" : "Failed";
    public string Message { get; init; } = string.Empty;
}

public sealed class ContainmentReport
{
    public string StoryId { get; init; } = string.Empty;
    public DateTimeOffset ExecutedAt { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<ContainmentActionResult> Results { get; init; } = Array.Empty<ContainmentActionResult>();
    public string? EvidenceExportPath { get; init; }
}
