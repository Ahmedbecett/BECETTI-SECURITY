using System.Text;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace Becetti.Security.Api.Controllers;

/// <summary>
/// Seat billing. Reading the subscription needs the Viewer role; starting a checkout or opening
/// the billing portal needs the Owner role. The webhook is the only anonymous route and is
/// authenticated by its Stripe signature.
/// </summary>
[ApiController]
[Route("api/v1/billing")]
[Authorize(AuthenticationSchemes = "Bearer,ApiKey")]
[EnableRateLimiting("api")]
public sealed class BillingController : TenantControllerBase
{
    private readonly BillingService _billing;

    public BillingController(AppDbContext db, TenantAccessService access, BillingService billing)
        : base(db, access)
    {
        _billing = billing;
    }

    [HttpGet]
    public async Task<ActionResult<BillingSummaryResponse>> Summary(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Viewer", ct);
        if (denied is not null)
            return denied;

        return Ok(await _billing.GetSummaryAsync(Tenant.OrganizationId, ct));
    }

    /// <summary>Creates a Stripe Checkout session for a per-seat subscription and returns its URL.</summary>
    [HttpPost("checkout")]
    public async Task<IActionResult> Checkout([FromBody] StartCheckoutRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Owner", ct);
        if (denied is not null)
            return denied;

        var result = await _billing.StartCheckoutAsync(Tenant.OrganizationId, Tenant.UserId, request.Seats, ct);
        if (!result.Ok)
            return StatusCode(result.StatusCode, new { error = result.Error });

        await AuditAsync("billing.checkout", $"{request.Seats} seats", ct);
        return Ok(new BillingUrlResponse { Url = result.Url! });
    }

    /// <summary>Creates a Stripe Billing Portal session so the owner can manage payment and seats.</summary>
    [HttpPost("portal")]
    public async Task<IActionResult> Portal(CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Owner", ct);
        if (denied is not null)
            return denied;

        var result = await _billing.CreatePortalAsync(Tenant.OrganizationId, ct);
        return result.Ok
            ? Ok(new BillingUrlResponse { Url = result.Url! })
            : StatusCode(result.StatusCode, new { error = result.Error });
    }

    /// <summary>
    /// Sets the subscription without Stripe, for invoiced customers. Only available when the
    /// server is started with Billing:AllowManualSubscription=true.
    /// </summary>
    [HttpPut("subscription")]
    public async Task<IActionResult> SetSubscription([FromBody] SetSubscriptionRequest request, CancellationToken ct)
    {
        var denied = await RequireTenantAsync("Owner", ct);
        if (denied is not null)
            return denied;

        var result = await _billing.SetManualAsync(Tenant.OrganizationId, request, ct);
        if (!result.Ok)
            return StatusCode(result.StatusCode, new { error = result.Error });

        await AuditAsync("billing.subscription.set", $"{request.Plan} {request.Seats} seats {request.Status}", ct);
        return Ok(await _billing.GetSummaryAsync(Tenant.OrganizationId, ct));
    }

    /// <summary>
    /// Stripe webhook. The raw body is verified against Stripe-Signature before anything is read
    /// from it; an event that was already applied is acknowledged without being applied again.
    /// </summary>
    [HttpPost("webhook")]
    [AllowAnonymous]
    [RequestSizeLimit(262144)]
    public async Task<IActionResult> Webhook(CancellationToken ct)
    {
        using var reader = new StreamReader(Request.Body, Encoding.UTF8);
        var payload = await reader.ReadToEndAsync(ct);

        if (!_billing.VerifySignature(payload, Request.Headers["Stripe-Signature"].ToString(), out var error))
            return BadRequest(new { error });

        var result = await _billing.HandleWebhookAsync(payload, ct);
        return result.Ok
            ? Ok(new { received = true })
            : StatusCode(result.StatusCode, new { error = result.Error });
    }
}
