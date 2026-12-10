namespace Becetti.Security.App.ViewModels;

/// <summary>One bubble in the Support &amp; Assistant chat transcript.</summary>
public sealed class SupportChatMessage
{
    public required bool IsFromUser { get; init; }
    public required string Text { get; init; }
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.Now;

    /// <summary>True for a message still awaiting the AI reply (typing indicator).</summary>
    public bool IsPending { get; init; }

    /// <summary>True when this bubble reports a real transport/server error.</summary>
    public bool IsError { get; init; }

    /// <summary>Only completed assistant replies carry the resolution/escalation actions.</summary>
    public bool ShowActions => !IsFromUser && !IsPending;
}
