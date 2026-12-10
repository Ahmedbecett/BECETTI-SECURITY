using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Client for the BECETTI SOC Platform (<c>platform/</c>).
///
/// This is deliberately separate from <see cref="ICloudService"/>: that service
/// talks to the licensing API, which owns accounts and updates. The platform
/// owns telemetry, detections and response, and authenticates devices with an
/// agent key rather than a user session.
///
/// Every method is safe to call when unconfigured or offline: telemetry that
/// cannot be delivered is spooled, never silently dropped, and nothing here
/// throws on a network failure.
/// </summary>
public interface IPlatformAgentService
{
    /// <summary>True when a platform base URL and agent key are both present.</summary>
    bool IsEnrolled { get; }

    /// <summary>True when the user has consented to telemetry leaving this machine.</summary>
    bool IsReportingEnabled { get; }

    /// <summary>Number of events queued locally and not yet delivered.</summary>
    int SpoolDepth { get; }

    /// <summary>When this agent last delivered a batch successfully, if ever.</summary>
    DateTimeOffset? LastDeliveryUtc { get; }

    /// <summary>
    /// Enrol this installation with the platform. Requires a signed-in user
    /// session on the licensing API; the returned agent key is stored encrypted
    /// and shown to the caller once.
    /// </summary>
        /// <summary>
    /// Enrol this device using an enrolment code issued by a SOC administrator.
    /// Works with no prior state and no user session, because the token is the
    /// credential. The resulting agent key is stored in the secret store.
    /// </summary>
    Task<OperationResult<PlatformEnrollment>> EnrollAsync(string enrollmentToken, CancellationToken ct = default);

    /// <summary>Remove the stored credentials and stop reporting.</summary>
    Task<OperationResult> UnenrollAsync(CancellationToken ct = default);

    /// <summary>Queue one normalized event for delivery. Never throws.</summary>
    void Capture(PlatformEvent evt);

    /// <summary>Deliver everything in the spool, in bounded batches.</summary>
    Task<OperationResult<PlatformIngestResult>> FlushAsync(CancellationToken ct = default);

    /// <summary>Send a heartbeat and collect any response actions the SOC queued.</summary>
    Task<OperationResult<PlatformCheckinResult>> CheckinAsync(CancellationToken ct = default);
}
