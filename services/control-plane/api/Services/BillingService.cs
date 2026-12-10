using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

public sealed record BillingResult(bool Ok, string? Error, int StatusCode, string? Url = null);

/// <summary>
/// Seat billing through Stripe. The control plane never stores a card: it creates a Checkout
/// session (or a Billing Portal session) and learns the state of the subscription from signed
/// webhooks. Every webhook is stored before it is applied, so a redelivery changes nothing twice.
///
/// A subscription that is PastDue or Canceled suspends the organization's endpoints: their device
/// credentials stop working (403) and no new endpoint can enroll (402). Paying reactivates them
/// with no action needed on the endpoint - the agent keeps its credential and retries.
/// </summary>
public sealed class BillingService
{
    public const string ClientName = "stripe";
    private const int MaxWebhookBytes = 256 * 1024;
    private const int MaxStoredPayloadBytes = 64 * 1024;
    private const long SignatureToleranceSeconds = 300;

    private readonly AppDbContext _db;
    private readonly IHttpClientFactory _http;
    private readonly IConfiguration _configuration;
    private readonly ILogger<BillingService> _logger;

    public BillingService(
        AppDbContext db,
        IHttpClientFactory http,
        IConfiguration configuration,
        ILogger<BillingService> logger)
    {
        _db = db;
        _http = http;
        _configuration = configuration;
        _logger = logger;
    }

    private string? SecretKey => _configuration["Stripe:SecretKey"];
    private string? WebhookSecret => _configuration["Stripe:WebhookSecret"];
    private string? PriceId => _configuration["Stripe:PriceId"];

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(SecretKey) &&
        !string.IsNullOrWhiteSpace(WebhookSecret) &&
        !string.IsNullOrWhiteSpace(PriceId);

    public bool ManualSubscriptionsAllowed =>
        string.Equals(_configuration["Billing:AllowManualSubscription"], "true", StringComparison.OrdinalIgnoreCase);

    public static bool IsSuspended(string? status) => status is "PastDue" or "Canceled";

    /// <summary>Stripe subscription status -> the status stored for the tenant.</summary>
    public static string NormalizeStatus(string? stripeStatus) => stripeStatus switch
    {
        "trialing" => "Trialing",
        "active" => "Active",
        "past_due" or "incomplete" => "PastDue",
        // canceled, unpaid, incomplete_expired, paused and anything unknown: no service.
        _ => "Canceled"
    };

    // ------------------------------- summary -------------------------------

    public async Task<BillingSummaryResponse> GetSummaryAsync(Guid organizationId, CancellationToken ct)
    {
        var subscription = await _db.Subscriptions.AsNoTracking()
            .FirstOrDefaultAsync(s => s.OrganizationId == organizationId, ct);
        var used = await _db.Devices.AsNoTracking()
            .CountAsync(d => d.OrganizationId == organizationId && d.Enrolled, ct);

        return new BillingSummaryResponse
        {
            Configured = IsConfigured,
            Enforced = subscription is not null,
            Plan = subscription?.Plan ?? "Free",
            Status = subscription?.Status ?? "Unmanaged",
            Active = subscription is null || !IsSuspended(subscription.Status),
            Seats = subscription?.Seats ?? 0,
            SeatsUsed = used,
            CurrentPeriodEndsAt = subscription?.CurrentPeriodEndsAt,
            TrialEndsAt = subscription?.TrialEndsAt,
            HasCustomer = !string.IsNullOrWhiteSpace(subscription?.StripeCustomerId)
        };
    }

    // ------------------------------- Stripe calls -------------------------------

    public async Task<BillingResult> StartCheckoutAsync(Guid organizationId, Guid? userId, int seats, CancellationToken ct)
    {
        if (!IsConfigured)
            return new BillingResult(false, "Billing is not configured on this server.", StatusCodes.Status503ServiceUnavailable);
        if (seats is < 1 or > 100000)
            return new BillingResult(false, "Seats must be between 1 and 100000.", StatusCodes.Status400BadRequest);

        var subscription = await _db.Subscriptions.AsNoTracking()
            .FirstOrDefaultAsync(s => s.OrganizationId == organizationId, ct);
        var (successUrl, cancelUrl) = ReturnUrls("Stripe:SuccessUrl", "billing=success", "Stripe:CancelUrl", "billing=cancelled");
        if (successUrl is null || cancelUrl is null)
            return new BillingResult(false, "Public:BaseUrl is not configured, so the checkout cannot return to the console.",
                StatusCodes.Status503ServiceUnavailable);

        var organization = organizationId.ToString("D");
        var form = new List<KeyValuePair<string, string>>
        {
            new("mode", "subscription"),
            new("line_items[0][price]", PriceId!),
            new("line_items[0][quantity]", seats.ToString(CultureInfo.InvariantCulture)),
            new("client_reference_id", organization),
            new("metadata[organizationId]", organization),
            new("subscription_data[metadata][organizationId]", organization),
            new("success_url", successUrl),
            new("cancel_url", cancelUrl)
        };

        if (subscription?.StripeCustomerId is { Length: > 0 } customer)
        {
            form.Add(new KeyValuePair<string, string>("customer", customer));
        }
        else if (userId is Guid user)
        {
            var email = await _db.Users.AsNoTracking().Where(u => u.Id == user).Select(u => u.Email).FirstOrDefaultAsync(ct);
            if (!string.IsNullOrWhiteSpace(email))
                form.Add(new KeyValuePair<string, string>("customer_email", email));
        }

        return await PostAsync("/v1/checkout/sessions", form, ct);
    }

    public async Task<BillingResult> CreatePortalAsync(Guid organizationId, CancellationToken ct)
    {
        if (!IsConfigured)
            return new BillingResult(false, "Billing is not configured on this server.", StatusCodes.Status503ServiceUnavailable);

        var subscription = await _db.Subscriptions.AsNoTracking()
            .FirstOrDefaultAsync(s => s.OrganizationId == organizationId, ct);
        if (subscription?.StripeCustomerId is not { Length: > 0 } customer)
            return new BillingResult(false, "This organization has no billing account yet.", StatusCodes.Status409Conflict);

        var (returnUrl, _) = ReturnUrls("Stripe:PortalReturnUrl", "billing=portal", null, null);
        if (returnUrl is null)
            return new BillingResult(false, "Public:BaseUrl is not configured, so the portal cannot return to the console.",
                StatusCodes.Status503ServiceUnavailable);

        return await PostAsync("/v1/billing_portal/sessions", new List<KeyValuePair<string, string>>
        {
            new("customer", customer),
            new("return_url", returnUrl)
        }, ct);
    }

    private (string? First, string? Second) ReturnUrls(string firstKey, string firstQuery, string? secondKey, string? secondQuery)
    {
        var baseUrl = (_configuration["Public:BaseUrl"] ?? string.Empty).TrimEnd('/');
        string? Resolve(string? configured, string? query) =>
            !string.IsNullOrWhiteSpace(configured) ? configured :
            baseUrl.Length > 0 && query is not null ? $"{baseUrl}/?{query}" : null;

        return (Resolve(_configuration[firstKey], firstQuery),
            secondKey is null ? null : Resolve(_configuration[secondKey], secondQuery));
    }

    private async Task<BillingResult> PostAsync(string path, List<KeyValuePair<string, string>> form, CancellationToken ct)
    {
        var client = _http.CreateClient(ClientName);
        using var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(form)
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", SecretKey);
        request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D"));

        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _logger.LogWarning(ex, "The billing provider could not be reached.");
            return new BillingResult(false, "The billing provider could not be reached.", StatusCodes.Status502BadGateway);
        }

        using (response)
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("The billing provider rejected {Path} with {Status}: {Body}",
                    path, (int)response.StatusCode, body.Length > 500 ? body[..500] : body);
                return new BillingResult(false, "The billing provider rejected the request.", StatusCodes.Status502BadGateway);
            }

            try
            {
                using var document = JsonDocument.Parse(body);
                var url = document.RootElement.ValueKind == JsonValueKind.Object &&
                          document.RootElement.TryGetProperty("url", out var urlElement) &&
                          urlElement.ValueKind == JsonValueKind.String
                    ? urlElement.GetString()
                    : null;
                return url is null
                    ? new BillingResult(false, "The billing provider returned no URL.", StatusCodes.Status502BadGateway)
                    : new BillingResult(true, null, StatusCodes.Status200OK, url);
            }
            catch (JsonException)
            {
                return new BillingResult(false, "The billing provider returned an unexpected response.", StatusCodes.Status502BadGateway);
            }
        }
    }

    // ------------------------------- webhooks -------------------------------

    /// <summary>
    /// Verifies the Stripe-Signature header: HMAC-SHA256 over "{timestamp}.{payload}" with the
    /// webhook secret, within a five-minute tolerance, compared in constant time.
    /// </summary>
    public bool VerifySignature(string payload, string? header, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(WebhookSecret))
        {
            error = "Billing webhooks are not configured on this server.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(header))
        {
            error = "The Stripe-Signature header is missing.";
            return false;
        }

        long timestamp = 0;
        var signatures = new List<string>();
        foreach (var part in header.Split(','))
        {
            var pair = part.Trim().Split('=', 2);
            if (pair.Length != 2)
                continue;
            if (pair[0] == "t" && long.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
                timestamp = parsed;
            else if (pair[0] == "v1")
                signatures.Add(pair[1]);
        }

        if (timestamp == 0 || signatures.Count == 0)
        {
            error = "The Stripe-Signature header is malformed.";
            return false;
        }

        var age = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - timestamp;
        if (Math.Abs(age) > SignatureToleranceSeconds)
        {
            error = "The signature timestamp is outside the tolerance.";
            return false;
        }

        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(WebhookSecret));
        var signed = timestamp.ToString(CultureInfo.InvariantCulture) + "." + payload;
        var expected = Encoding.UTF8.GetBytes(Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(signed))).ToLowerInvariant());
        foreach (var signature in signatures)
        {
            var provided = Encoding.UTF8.GetBytes(signature.ToLowerInvariant());
            if (provided.Length == expected.Length && CryptographicOperations.FixedTimeEquals(provided, expected))
                return true;
        }

        error = "The signature does not match.";
        return false;
    }

    public async Task<BillingResult> HandleWebhookAsync(string payload, CancellationToken ct)
    {
        if (payload.Length > MaxWebhookBytes)
            return new BillingResult(false, "The event is too large.", StatusCodes.Status413PayloadTooLarge);

        string eventId;
        string type;
        JsonElement data;
        try
        {
            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            eventId = root.GetProperty("id").GetString() ?? string.Empty;
            type = root.GetProperty("type").GetString() ?? string.Empty;
            data = root.GetProperty("data").GetProperty("object").Clone();
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new BillingResult(false, "The event payload is not valid.", StatusCodes.Status400BadRequest);
        }

        if (eventId.Length is 0 or > 128 || type.Length is 0 or > 64)
            return new BillingResult(false, "The event payload is not valid.", StatusCodes.Status400BadRequest);

        // Redelivery: an event that was already applied changes nothing. One that was stored but
        // whose application failed is applied again (Stripe retries a delivery that got a 5xx).
        var record = await _db.BillingEvents.FirstOrDefaultAsync(e => e.Provider == "Stripe" && e.ExternalId == eventId, ct);
        if (record is { ProcessedAt: not null })
            return new BillingResult(true, null, StatusCodes.Status200OK);

        if (record is null)
        {
            record = new BillingEvent
            {
                Provider = "Stripe",
                ExternalId = eventId,
                Type = type,
                PayloadJson = Encoding.UTF8.GetByteCount(payload) <= MaxStoredPayloadBytes
                    ? payload
                    : JsonSerializer.Serialize(new { truncated = true, type }),
                ReceivedAt = DateTimeOffset.UtcNow
            };
            _db.BillingEvents.Add(record);
            try
            {
                await _db.SaveChangesAsync(ct);
            }
            catch (DbUpdateException)
            {
                // Stored concurrently by another delivery of the same event; that delivery applies it.
                return new BillingResult(true, null, StatusCodes.Status200OK);
            }
        }

        await ApplyAsync(type, data, ct);
        record.ProcessedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
        return new BillingResult(true, null, StatusCodes.Status200OK);
    }

    private async Task ApplyAsync(string type, JsonElement data, CancellationToken ct)
    {
        switch (type)
        {
            case "checkout.session.completed":
                await ApplyCheckoutAsync(data, ct);
                break;
            case "customer.subscription.created":
            case "customer.subscription.updated":
                await ApplySubscriptionAsync(data, ct);
                break;
            case "customer.subscription.deleted":
                await ApplySubscriptionDeletedAsync(data, ct);
                break;
            case "invoice.paid":
            case "invoice.payment_succeeded":
                await ApplyInvoiceAsync(data, succeeded: true, ct);
                break;
            case "invoice.payment_failed":
                await ApplyInvoiceAsync(data, succeeded: false, ct);
                break;
        }
    }

    private async Task ApplyCheckoutAsync(JsonElement data, CancellationToken ct)
    {
        var organizationId = ParseGuid(Text(data, "client_reference_id")) ?? ParseGuid(Metadata(data, "organizationId"));
        if (organizationId is not Guid organization ||
            !await _db.Organizations.AsNoTracking().AnyAsync(o => o.Id == organization, ct))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var subscription = await _db.Subscriptions.FirstOrDefaultAsync(s => s.OrganizationId == organization, ct);
        var created = subscription is null;
        if (subscription is null)
        {
            subscription = new Subscription
            {
                OrganizationId = organization,
                Plan = string.IsNullOrWhiteSpace(_configuration["Stripe:PlanName"]) ? "Pro" : _configuration["Stripe:PlanName"]!,
                Seats = 1,
                Status = "Active",
                CreatedAt = now
            };
            _db.Subscriptions.Add(subscription);
        }

        subscription.StripeCustomerId = Short(Text(data, "customer")) ?? subscription.StripeCustomerId;
        subscription.StripeSubscriptionId = Short(Text(data, "subscription")) ?? subscription.StripeSubscriptionId;
        subscription.UpdatedAt = now;
        if (created)
            _db.AuditLogs.Add(new AuditLog
            {
                OrganizationId = organization,
                Action = "billing.subscription.created",
                Detail = "Stripe checkout completed",
                Timestamp = now
            });
    }

    private async Task ApplySubscriptionAsync(JsonElement data, CancellationToken ct)
    {
        var stripeSubscriptionId = Short(Text(data, "id"));
        if (string.IsNullOrWhiteSpace(stripeSubscriptionId))
            return;

        var subscription = await FindAsync(stripeSubscriptionId, data, ct);
        if (subscription is null)
            return;

        var previous = subscription.Status;
        var status = NormalizeStatus(Text(data, "status"));
        subscription.StripeSubscriptionId = stripeSubscriptionId;
        subscription.StripeCustomerId = Short(Text(data, "customer")) ?? subscription.StripeCustomerId;
        subscription.Status = status;
        if (FirstItemQuantity(data) is int seats)
            subscription.Seats = seats;
        if ((FirstItemNumber(data, "current_period_end") ?? Number(data, "current_period_end")) is long periodEnd)
            subscription.CurrentPeriodEndsAt = DateTimeOffset.FromUnixTimeSeconds(periodEnd);
        if (Number(data, "trial_end") is long trialEnd)
            subscription.TrialEndsAt = DateTimeOffset.FromUnixTimeSeconds(trialEnd);
        subscription.UpdatedAt = DateTimeOffset.UtcNow;
        RecordTransition(subscription, previous, status);
    }

    private async Task ApplySubscriptionDeletedAsync(JsonElement data, CancellationToken ct)
    {
        var stripeSubscriptionId = Short(Text(data, "id"));
        if (string.IsNullOrWhiteSpace(stripeSubscriptionId))
            return;

        var subscription = await FindAsync(stripeSubscriptionId, data, ct);
        if (subscription is null)
            return;

        var previous = subscription.Status;
        subscription.Status = "Canceled";
        subscription.CurrentPeriodEndsAt = DateTimeOffset.UtcNow;
        subscription.UpdatedAt = DateTimeOffset.UtcNow;
        RecordTransition(subscription, previous, "Canceled");
    }

    private async Task ApplyInvoiceAsync(JsonElement data, bool succeeded, CancellationToken ct)
    {
        var customer = Short(Text(data, "customer"));
        if (string.IsNullOrWhiteSpace(customer))
            return;

        var subscription = await _db.Subscriptions.FirstOrDefaultAsync(s => s.StripeCustomerId == customer, ct);
        if (subscription is null)
            return;

        var previous = subscription.Status;
        string? next = succeeded
            ? previous == "PastDue" ? "Active" : null            // a payment never undoes a cancellation
            : previous == "Canceled" ? null : "PastDue";
        if (next is null)
            return;

        subscription.Status = next;
        subscription.UpdatedAt = DateTimeOffset.UtcNow;
        RecordTransition(subscription, previous, next);
    }

    private async Task<Subscription?> FindAsync(string stripeSubscriptionId, JsonElement data, CancellationToken ct)
    {
        var subscription = await _db.Subscriptions
            .FirstOrDefaultAsync(s => s.StripeSubscriptionId == stripeSubscriptionId, ct);
        if (subscription is not null)
            return subscription;

        if (ParseGuid(Metadata(data, "organizationId")) is Guid organization)
        {
            subscription = await _db.Subscriptions.FirstOrDefaultAsync(s => s.OrganizationId == organization, ct);
            if (subscription is not null)
                return subscription;
        }

        var customer = Text(data, "customer");
        return string.IsNullOrWhiteSpace(customer)
            ? null
            : await _db.Subscriptions.FirstOrDefaultAsync(s => s.StripeCustomerId == customer, ct);
    }

    private void RecordTransition(Subscription subscription, string? previous, string next)
    {
        if (IsSuspended(previous) == IsSuspended(next))
            return;

        var action = IsSuspended(next) ? "billing.suspend" : "billing.activate";
        _db.AuditLogs.Add(new AuditLog
        {
            OrganizationId = subscription.OrganizationId,
            Action = action,
            Detail = $"subscription {previous ?? "none"} -> {next}",
            Timestamp = DateTimeOffset.UtcNow
        });
        _logger.LogInformation("Organization {OrganizationId}: {Action} ({Previous} -> {Next})",
            subscription.OrganizationId, action, previous ?? "none", next);
    }

    // ------------------------------- manual subscription -------------------------------

    public async Task<BillingResult> SetManualAsync(Guid organizationId, SetSubscriptionRequest request, CancellationToken ct)
    {
        if (!ManualSubscriptionsAllowed)
            return new BillingResult(false, "Manual subscription management is disabled on this server.", StatusCodes.Status404NotFound);

        var now = DateTimeOffset.UtcNow;
        var subscription = await _db.Subscriptions.FirstOrDefaultAsync(s => s.OrganizationId == organizationId, ct);
        var previous = subscription?.Status;
        if (subscription is null)
        {
            subscription = new Subscription { OrganizationId = organizationId, CreatedAt = now };
            _db.Subscriptions.Add(subscription);
        }

        subscription.Plan = request.Plan;
        subscription.Seats = request.Seats;
        subscription.Status = request.Status;
        subscription.UpdatedAt = now;
        RecordTransition(subscription, previous, request.Status);
        await _db.SaveChangesAsync(ct);
        return new BillingResult(true, null, StatusCodes.Status200OK);
    }

    // ------------------------------- JSON helpers -------------------------------

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object &&
        element.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static long? Number(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object &&
        element.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.Number &&
        value.TryGetInt64(out var number)
            ? number
            : null;

    private static string? Metadata(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object &&
        element.TryGetProperty("metadata", out var metadata) &&
        metadata.ValueKind == JsonValueKind.Object &&
        metadata.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static JsonElement? FirstItem(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object ||
            !element.TryGetProperty("items", out var items) ||
            items.ValueKind != JsonValueKind.Object ||
            !items.TryGetProperty("data", out var list) ||
            list.ValueKind != JsonValueKind.Array ||
            list.GetArrayLength() == 0)
        {
            return null;
        }

        var first = list[0];
        return first.ValueKind == JsonValueKind.Object ? first : null;
    }

    private static int? FirstItemQuantity(JsonElement element)
    {
        if (FirstItem(element) is not { } item || Number(item, "quantity") is not long quantity)
            return null;
        return quantity is >= 1 and <= 100000 ? (int)quantity : null;
    }

    private static long? FirstItemNumber(JsonElement element, string name) =>
        FirstItem(element) is { } item ? Number(item, name) : null;

    private static Guid? ParseGuid(string? value) => Guid.TryParse(value, out var parsed) ? parsed : null;

    /// <summary>External identifiers are stored in 128-character columns.</summary>
    private static string? Short(string? value) => value is null || value.Length <= 128 ? value : value[..128];
}
