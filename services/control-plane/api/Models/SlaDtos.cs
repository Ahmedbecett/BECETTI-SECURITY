namespace Becetti.Security.Api.Models;

/// <summary>
/// The service levels promised for a plan. The plan decides the defaults; any value can be
/// overridden for the whole server with the matching <c>Sla:*</c> configuration key.
/// </summary>
public sealed class SlaObjectives
{
    /// <summary>Share of API requests that must not end in a server error.</summary>
    public double ApiAvailabilityPercent { get; set; } = 99.9;

    /// <summary>How long a critical alert may wait for a first response (acknowledge or resolve).</summary>
    public int CriticalResponseMinutes { get; set; } = 15;

    /// <summary>The same for a high-severity alert.</summary>
    public int HighResponseMinutes { get; set; } = 60;

    /// <summary>How long a critical alert may stay open.</summary>
    public int CriticalResolutionHours { get; set; } = 8;

    /// <summary>Share of the alerts and commands above that must meet their time limit.</summary>
    public double ResponsePercent { get; set; } = 99;

    /// <summary>Share of enrolled endpoints that must have checked in recently.</summary>
    public double EndpointReportingPercent { get; set; } = 99;

    /// <summary>How recently "recently" is: an endpoint that has not checked in for this long is not reporting.</summary>
    public int HeartbeatMinutes { get; set; } = 15;

    /// <summary>How long a remote command may take to complete.</summary>
    public int CommandCompletionMinutes { get; set; } = 30;
}

/// <summary>One objective and what was measured for it.</summary>
public sealed class SlaObjectiveResult
{
    public string Key { get; set; } = string.Empty;

    public string Title { get; set; } = string.Empty;

    /// <summary>percent</summary>
    public string Unit { get; set; } = "percent";

    public double Target { get; set; }

    /// <summary>Null when there was nothing to measure in the period.</summary>
    public double? Measured { get; set; }

    /// <summary>Null when there was nothing to measure; otherwise true when the target was met.</summary>
    public bool? Met { get; set; }

    /// <summary>How many alerts, endpoints or commands the measurement is based on.</summary>
    public int SampleSize { get; set; }

    public string Detail { get; set; } = string.Empty;
}

/// <summary>One alert, endpoint or command that missed its objective.</summary>
public sealed class SlaBreach
{
    /// <summary>alert_response | alert_resolution | endpoint_offline | command_completion</summary>
    public string Kind { get; set; } = string.Empty;

    public string Subject { get; set; } = string.Empty;

    public Guid? AlertId { get; set; }

    public Guid? DeviceRecordId { get; set; }

    public string Severity { get; set; } = string.Empty;

    /// <summary>When the clock started (alert created, last heartbeat, command issued).</summary>
    public DateTimeOffset Since { get; set; }

    public double AgeMinutes { get; set; }

    public double AllowedMinutes { get; set; }

    /// <summary>True while the item is still past its objective.</summary>
    public bool Open { get; set; }

    public string? Detail { get; set; }
}

public sealed class SlaReportResponse
{
    public DateTimeOffset From { get; set; }

    public DateTimeOffset To { get; set; }

    /// <summary>Free | Pro | Business | Enterprise.</summary>
    public string Plan { get; set; } = "Free";

    public SlaObjectives Objectives { get; set; } = new();

    public List<SlaObjectiveResult> Results { get; set; } = new();

    /// <summary>At most 200 entries; BreachCount is the total.</summary>
    public List<SlaBreach> Breaches { get; set; } = new();

    public int BreachCount { get; set; }

    /// <summary>True when every objective that could be measured was met.</summary>
    public bool Compliant { get; set; }

    /// <summary>Where the availability figure comes from: this API process, since it started.</summary>
    public string AvailabilitySource { get; set; } = "process";
}
