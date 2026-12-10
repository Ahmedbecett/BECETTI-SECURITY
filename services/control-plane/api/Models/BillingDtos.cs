using System.ComponentModel.DataAnnotations;

namespace Becetti.Security.Api.Models;

public sealed class BillingSummaryResponse
{
    /// <summary>True when the server has the Stripe keys needed to start a checkout and verify webhooks.</summary>
    public bool Configured { get; set; }

    /// <summary>
    /// False when the organization has no subscription record: nothing is enforced and endpoints may
    /// enroll without a seat limit (the state of every organization created before billing existed).
    /// </summary>
    public bool Enforced { get; set; }

    public string Plan { get; set; } = "Free";

    /// <summary>Trialing | Active | PastDue | Canceled | Unmanaged.</summary>
    public string Status { get; set; } = "Unmanaged";

    /// <summary>False while the subscription is PastDue or Canceled: endpoints are suspended.</summary>
    public bool Active { get; set; } = true;

    public int Seats { get; set; }
    public int SeatsUsed { get; set; }
    public DateTimeOffset? CurrentPeriodEndsAt { get; set; }
    public DateTimeOffset? TrialEndsAt { get; set; }
    public bool HasCustomer { get; set; }
}

public sealed class StartCheckoutRequest
{
    [Range(1, 100000)]
    public int Seats { get; set; } = 1;
}

/// <summary>
/// Sets a subscription without Stripe (invoiced customers). The server must be started with
/// Billing:AllowManualSubscription=true; otherwise the endpoint does not exist.
/// </summary>
public sealed class SetSubscriptionRequest
{
    [Required, RegularExpression("^(Free|Pro|Business|Enterprise)$")]
    public string Plan { get; set; } = "Free";

    [Range(1, 100000)]
    public int Seats { get; set; } = 1;

    [Required, RegularExpression("^(Trialing|Active|PastDue|Canceled)$")]
    public string Status { get; set; } = "Active";
}

public sealed class BillingUrlResponse
{
    public string Url { get; set; } = string.Empty;
}
