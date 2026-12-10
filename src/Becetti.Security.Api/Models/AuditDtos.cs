namespace Becetti.Security.Api.Models;

public sealed class AuditLogResponse
{
    public Guid Id { get; set; }
    public DateTimeOffset Timestamp { get; set; }
    public string Action { get; set; } = string.Empty;
    public string? Detail { get; set; }
    public Guid? UserId { get; set; }

    /// <summary>E-mail of the account that performed the action; null for endpoint or system events.</summary>
    public string? UserEmail { get; set; }

    public string? IpAddress { get; set; }
}

public sealed class AuditLogPageResponse
{
    public List<AuditLogResponse> Items { get; set; } = new();

    /// <summary>Pass as "cursor" to read the next (older) page; null when the page is the last one.</summary>
    public string? NextCursor { get; set; }

    public int Count { get; set; }
}
