using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Outbound integrations. An alert is queued once per matching connector and delivered by the
/// background dispatcher with exponential backoff; after six failed attempts it is moved to the
/// dead-letter state instead of being retried forever.
///
/// Supported connector types:
///   WebhookJson      - POST the alert as JSON (optional auth header)
///   WebhookTemplate  - POST a JSON body rendered from a template ({{title}}, {{detail}}, ...)
///   ConnectWise / HaloPsa / NinjaOne - WebhookTemplate with a built-in starting template
///   Slack / Teams    - incoming-webhook message cards
///   SplunkHec        - Splunk HTTP Event Collector
///   Sentinel         - Azure Monitor Log Analytics Data Collector API (HMAC-signed)
///   SyslogCef        - RFC 5424 syslog over UDP or TCP carrying a CEF:0 message
/// </summary>
public sealed class ConnectorService
{
    public static readonly string[] Types =
    {
        "WebhookJson", "WebhookTemplate", "ConnectWise", "HaloPsa", "NinjaOne",
        "Slack", "Teams", "SplunkHec", "Sentinel", "SyslogCef"
    };

    public const int MaxAttempts = 6;
    private static readonly int[] BackoffSeconds = { 30, 120, 600, 1800, 7200, 21600 };
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private readonly AppDbContext _db;
    private readonly HttpClient _http;
    private readonly SecretProtector _protector;
    private readonly bool _allowInsecure;
    private readonly bool _allowPrivate;

    public ConnectorService(AppDbContext db, HttpClient http, SecretProtector protector, IConfiguration configuration)
    {
        _db = db;
        _http = http;
        _protector = protector;
        _allowInsecure = string.Equals(configuration["Connectors:AllowInsecureEndpoints"], "true", StringComparison.OrdinalIgnoreCase);
        _allowPrivate = string.Equals(configuration["Connectors:AllowPrivateEndpoints"], "true", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsKnownType(string? type) =>
        type is not null && Types.Contains(type, StringComparer.OrdinalIgnoreCase);

    public static string? NormalizeType(string? type) =>
        Types.FirstOrDefault(t => string.Equals(t, type, StringComparison.OrdinalIgnoreCase));

    public static bool RequiresEndpoint(string type) => type != "Sentinel";

    // ------------------------------- Queueing -------------------------------

    public async Task<int> EnqueueForAlertAsync(Alert alert, CancellationToken ct)
    {
        var organizationName = await _db.Organizations.AsNoTracking()
            .Where(o => o.Id == alert.OrganizationId).Select(o => o.Name).FirstOrDefaultAsync(ct) ?? string.Empty;
        var deviceName = await _db.Devices.AsNoTracking()
            .Where(d => d.Id == alert.DeviceRecordId).Select(d => d.DeviceName).FirstOrDefaultAsync(ct) ?? string.Empty;

        return await EnqueueAsync(alert.OrganizationId, alert.Id, new
        {
            kind = "alert",
            organizationName,
            deviceName,
            alert = ToPayload(alert)
        }, alert.Severity, ct);
    }

    public async Task<int> EnqueueForEventAsync(TelemetryEvent telemetryEvent, Device device, CancellationToken ct)
    {
        var organizationName = await _db.Organizations.AsNoTracking()
            .Where(o => o.Id == telemetryEvent.OrganizationId).Select(o => o.Name).FirstOrDefaultAsync(ct) ?? string.Empty;

        return await EnqueueAsync(telemetryEvent.OrganizationId, null, new
        {
            kind = "event",
            organizationName,
            deviceName = device.DeviceName,
            alert = ToPayload(telemetryEvent)
        }, telemetryEvent.Severity, ct);
    }

    public async Task<int> EnqueueTestAsync(OutboundConnector connector, CancellationToken ct)
    {
        var organizationName = await _db.Organizations.AsNoTracking()
            .Where(o => o.Id == connector.OrganizationId).Select(o => o.Name).FirstOrDefaultAsync(ct) ?? string.Empty;
        var now = DateTimeOffset.UtcNow;

        return await EnqueueAsync(connector.OrganizationId, null, new
        {
            kind = "test",
            organizationName,
            deviceName = "connector-test",
            alert = new
            {
                id = Guid.Empty,
                ruleId = "connector.test",
                severity = "Info",
                status = "New",
                title = "BECETTI SECURITY connector test",
                detail = "This message confirms that the connector can deliver.",
                mitreTechnique = (string?)null,
                sha256 = (string?)null,
                createdAt = now
            }
        }, "Info", ct, connector.Id);
    }

    private async Task<int> EnqueueAsync(Guid organizationId, Guid? alertId, object envelope, string severity, CancellationToken ct, Guid? onlyConnectorId = null)
    {
        var query = _db.OutboundConnectors.AsNoTracking()
            .Where(c => c.OrganizationId == organizationId && c.Enabled);
        if (onlyConnectorId is Guid connectorId)
            query = query.Where(c => c.Id == connectorId);

        var connectors = await query.ToListAsync(ct);
        var rank = TelemetryService.SeverityRank(severity);
        var payload = SerializeBounded(envelope);

        var queued = 0;
        foreach (var connector in connectors)
        {
            if (TelemetryService.SeverityRank(connector.MinSeverity) > rank)
                continue;

            _db.ConnectorDeliveries.Add(new ConnectorDelivery
            {
                OrganizationId = organizationId,
                ConnectorId = connector.Id,
                AlertId = alertId,
                PayloadJson = payload,
                Status = "Pending",
                NextAttemptAt = DateTimeOffset.UtcNow
            });
            queued++;
        }

        if (queued > 0)
            await _db.SaveChangesAsync(ct);
        return queued;
    }

    /// <summary>
    /// Serializes a delivery envelope, keeping it inside the 16000-character column. A document
    /// is never cut mid-way (that would make it unparseable): the long free-text fields are
    /// shortened first, and an envelope that is still too large is replaced by a small valid one.
    /// </summary>
    private static string SerializeBounded(object envelope)
    {
        const int maxLength = 16000;
        var payload = JsonSerializer.Serialize(envelope, Json);
        if (payload.Length <= maxLength)
            return payload;

        try
        {
            if (JsonNode.Parse(payload) is JsonObject root && root["alert"] is JsonObject alert)
            {
                foreach (var name in new[] { "detail", "title" })
                {
                    if (alert[name] is JsonValue value && value.TryGetValue<string>(out var text) && text.Length > 2000)
                        alert[name] = text[..2000] + "...";
                }
                payload = root.ToJsonString(Json);
            }
        }
        catch (JsonException)
        {
            // Fall through to the compact notice below.
        }

        return payload.Length <= maxLength
            ? payload
            : JsonSerializer.Serialize(new { kind = "truncated", error = "The original payload exceeded the delivery size limit." }, Json);
    }

    // ------------------------------- Delivery -------------------------------

    public async Task<int> ProcessPendingAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var pending = await _db.ConnectorDeliveries
            .Where(d => d.Status == "Pending" && d.NextAttemptAt <= now)
            .OrderBy(d => d.NextAttemptAt)
            .Take(50)
            .ToListAsync(ct);

        foreach (var delivery in pending)
        {
            var connector = await _db.OutboundConnectors.FirstOrDefaultAsync(c => c.Id == delivery.ConnectorId, ct);
            if (connector is null || !connector.Enabled)
            {
                delivery.Status = "DeadLetter";
                delivery.LastError = "The connector was deleted or disabled.";
                continue;
            }

            try
            {
                await SendAsync(connector, delivery, ct);
                delivery.Status = "Delivered";
                delivery.DeliveredAt = DateTimeOffset.UtcNow;
                delivery.LastError = null;
                connector.LastDeliveryAt = delivery.DeliveredAt;
                connector.LastError = null;
                connector.FailureCount = 0;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                delivery.Attempts++;
                delivery.LastError = Truncate(ex.Message, 1000);
                connector.LastError = delivery.LastError;
                connector.FailureCount++;

                if (delivery.Attempts >= MaxAttempts)
                {
                    delivery.Status = "DeadLetter";
                }
                else
                {
                    delivery.Status = "Pending";
                    delivery.NextAttemptAt = DateTimeOffset.UtcNow.AddSeconds(
                        BackoffSeconds[Math.Min(delivery.Attempts - 1, BackoffSeconds.Length - 1)]);
                }
            }
        }

        if (pending.Count > 0)
            await _db.SaveChangesAsync(ct);
        return pending.Count;
    }

    private async Task SendAsync(OutboundConnector connector, ConnectorDelivery delivery, CancellationToken ct)
    {
        using var document = JsonDocument.Parse(delivery.PayloadJson);
        var root = document.RootElement;
        var alert = root.GetProperty("alert");

        if (connector.Type == "SyslogCef")
        {
            await SendSyslogAsync(connector, root, alert, ct);
            return;
        }

        var (uri, body, contentType, extraHeaders) = BuildHttpRequest(connector, root, alert);
        using var request = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(body, Encoding.UTF8, contentType)
        };
        foreach (var header in extraHeaders)
            request.Headers.TryAddWithoutValidation(header.Key, header.Value);

        // Sentinel builds its own signed Authorization header from the shared key.
        if (connector.Type != "Sentinel" && !string.IsNullOrWhiteSpace(connector.AuthSecretCipher))
        {
            var secret = _protector.Unprotect(connector.AuthSecretCipher);
            var headerName = string.IsNullOrWhiteSpace(connector.AuthHeaderName) ? "Authorization" : connector.AuthHeaderName.Trim();
            request.Headers.TryAddWithoutValidation(headerName, secret);
        }

        using var response = await _http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            var snippet = await response.Content.ReadAsStringAsync(ct);
            throw new InvalidOperationException(
                $"The endpoint answered {(int)response.StatusCode} {response.ReasonPhrase}: {Truncate(snippet, 300)}");
        }
    }

    private (Uri Uri, string Body, string ContentType, List<KeyValuePair<string, string>> Headers) BuildHttpRequest(
        OutboundConnector connector, JsonElement root, JsonElement alert)
    {
        var headers = new List<KeyValuePair<string, string>>();
        var endpoint = connector.Endpoint?.Trim() ?? string.Empty;
        var values = TemplateValues(root, alert);
        var title = values["title"];
        var detail = values["detail"];
        var severity = values["severity"];
        var deviceName = values["deviceName"];

        switch (connector.Type)
        {
            case "Slack":
            {
                var text = $"*[{severity}] {title}*\nDevice: {deviceName}\nOrganization: {values["organizationName"]}\n{detail}";
                return (new Uri(endpoint), JsonSerializer.Serialize(new { text }, Json), "application/json", headers);
            }
            case "Teams":
            {
                var color = severity switch { "Critical" => "B00020", "High" => "D0342C", "Medium" => "E6A100", _ => "2B6CB0" };
                var card = new
                {
                    type = "MessageCard",
                    context = "https://schema.org/extensions",
                    summary = title,
                    themeColor = color,
                    sections = new[]
                    {
                        new
                        {
                            activityTitle = title,
                            activitySubtitle = $"{deviceName} - {values["organizationName"]}",
                            text = detail,
                            facts = new[]
                            {
                                new { name = "Severity", value = severity },
                                new { name = "Rule", value = values["ruleId"] },
                                new { name = "SHA-256", value = values["sha256"] },
                                new { name = "MITRE", value = values["mitre"] }
                            }
                        }
                    }
                };
                return (new Uri(endpoint), JsonSerializer.Serialize(card, Json), "application/json", headers);
            }
            case "SplunkHec":
            {
                var time = DateTimeOffset.Parse(alert.GetProperty("createdAt").GetString()!, CultureInfo.InvariantCulture).ToUnixTimeSeconds();
                var body = JsonSerializer.Serialize(new
                {
                    time,
                    sourcetype = GetOption(connector, "sourcetype") ?? "becetti:alert",
                    @event = alert
                }, Json);
                return (new Uri(endpoint), body, "application/json", headers);
            }
            case "Sentinel":
            {
                if (string.IsNullOrWhiteSpace(connector.AuthSecretCipher))
                    throw new InvalidOperationException("The Sentinel shared key is not configured.");

                var workspaceId = endpoint;
                byte[] sharedKey;
                try
                {
                    sharedKey = Convert.FromBase64String(_protector.Unprotect(connector.AuthSecretCipher));
                }
                catch (FormatException)
                {
                    throw new InvalidOperationException("The Sentinel shared key must be base64.");
                }

                var record = new Dictionary<string, string>
                {
                    ["TimeGenerated"] = alert.GetProperty("createdAt").GetString() ?? DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    ["AlertId"] = values["alertId"],
                    ["RuleId"] = values["ruleId"],
                    ["Severity"] = severity,
                    ["Status"] = values["status"],
                    ["Title"] = title,
                    ["Detail"] = detail,
                    ["DeviceName"] = deviceName,
                    ["Organization"] = values["organizationName"],
                    ["Sha256"] = values["sha256"],
                    ["MitreTechnique"] = values["mitre"]
                };
                var body = JsonSerializer.Serialize(new[] { record }, Json);
                var date = DateTimeOffset.UtcNow.ToString("r", CultureInfo.InvariantCulture);
                var signature = BuildSentinelSignature(sharedKey, date, Encoding.UTF8.GetByteCount(body));

                headers.Add(new KeyValuePair<string, string>("Authorization", $"SharedKey {workspaceId}:{signature}"));
                headers.Add(new KeyValuePair<string, string>("Log-Type", GetOption(connector, "logType") ?? "BecettiAlert"));
                headers.Add(new KeyValuePair<string, string>("x-ms-date", date));
                var uri = new Uri($"https://{workspaceId}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01");
                return (uri, body, "application/json", headers);
            }
            case "WebhookTemplate":
            case "ConnectWise":
            case "HaloPsa":
            case "NinjaOne":
            {
                var template = GetOption(connector, "template") ?? DefaultTemplate(connector.Type);
                var body = RenderTemplate(template, values);
                using (JsonDocument.Parse(body))
                {
                    // Throws when the rendered body is not valid JSON; the delivery records the error.
                }
                return (new Uri(endpoint), body, "application/json", headers);
            }
            default:
                return (new Uri(endpoint), root.GetRawText(), "application/json", headers);
        }
    }

    /// <summary>
    /// Log Analytics Data Collector signature:
    /// Base64(HMAC-SHA256(sharedKey, "POST\n{contentLength}\napplication/json\nx-ms-date:{date}\n/api/logs")).
    /// </summary>
    public static string BuildSentinelSignature(byte[] sharedKey, string date, int contentLength)
    {
        var stringToSign = $"POST\n{contentLength}\napplication/json\nx-ms-date:{date}\n/api/logs";
        using var hmac = new HMACSHA256(sharedKey);
        return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(stringToSign)));
    }

    private async Task SendSyslogAsync(OutboundConnector connector, JsonElement root, JsonElement alert, CancellationToken ct)
    {
        var (host, port, _) = ParseSyslogEndpoint(connector.Endpoint);
        var transport = (GetOption(connector, "transport") ?? "udp").ToLowerInvariant();
        if (transport is not ("udp" or "tcp"))
            throw new InvalidOperationException("The syslog transport option must be udp or tcp.");
        var values = TemplateValues(root, alert);
        var severity = values["severity"];
        var syslogSeverity = severity switch { "Critical" => 2, "High" => 3, "Medium" => 4, "Low" => 5, _ => 6 };
        var cefSeverity = severity switch { "Critical" => 10, "High" => 8, "Medium" => 5, "Low" => 3, _ => 1 };
        var facility = int.TryParse(GetOption(connector, "facility"), out var configuredFacility) && configuredFacility is >= 0 and <= 23
            ? configuredFacility
            : 16; // local0

        var createdAt = DateTimeOffset.Parse(alert.GetProperty("createdAt").GetString()!, CultureInfo.InvariantCulture);
        var timestamp = createdAt.ToString("yyyy-MM-dd'T'HH:mm:ss.fffK", CultureInfo.InvariantCulture);
        var hostname = SanitizeToken(values["deviceName"], "unknown");
        var extension =
            $"externalId={values["alertId"]} rt={timestamp} msg={CefEscapeValue(values["detail"])} " +
            $"dvchost={CefEscapeValue(values["deviceName"])} cs1={CefEscapeValue(values["sha256"])} cs1Label=SHA256 " +
            $"cs2={CefEscapeValue(values["mitre"])} cs2Label=MITRE cs3={CefEscapeValue(values["organizationName"])} cs3Label=Tenant";
        var cef = $"CEF:0|BECETTI|BECETTI SECURITY|1.3|{CefEscapeHeader(values["ruleId"])}|{CefEscapeHeader(values["title"])}|{cefSeverity}|{extension}";
        var message = $"<{facility * 8 + syslogSeverity}>1 {timestamp} {hostname} BECETTI-SECURITY - BECETTI-ALERT - {cef}";

        var bytes = Encoding.UTF8.GetBytes(message);
        if (transport == "tcp")
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, ct);
            await using var stream = tcp.GetStream();
            await stream.WriteAsync(bytes, ct);
            await stream.WriteAsync("\n"u8.ToArray(), ct);
            await stream.FlushAsync(ct);
        }
        else
        {
            using var udp = new UdpClient();
            await udp.SendAsync(bytes, bytes.Length, host, port);
        }
    }

    // ------------------------------- Helpers -------------------------------

    public (bool Ok, string? Error) ValidateEndpoint(string type, string? endpoint)
    {
        if (type == "SyslogCef")
        {
            try
            {
                var (host, port, _) = ParseSyslogEndpoint(endpoint);
                if (!_allowPrivate && IsPrivateHost(host))
                    return (false, "endpoint must not point at a loopback or private address (set Connectors:AllowPrivateEndpoints=true for an internal collector).");
                return (true, null);
            }
            catch (ArgumentException ex)
            {
                return (false, ex.Message);
            }
        }

        if (type == "Sentinel")
            return Guid.TryParse(endpoint?.Trim(), out _)
                ? (true, null)
                : (false, "endpoint must be the Log Analytics workspace id (a GUID).");

        if (string.IsNullOrWhiteSpace(endpoint) || !Uri.TryCreate(endpoint.Trim(), UriKind.Absolute, out var uri))
            return (false, "endpoint must be an absolute URL.");
        if (uri.Scheme != Uri.UriSchemeHttps && !_allowInsecure)
            return (false, "endpoint must use HTTPS (set Connectors:AllowInsecureEndpoints=true for an internal collector on HTTP).");
        if (!_allowPrivate && IsPrivateHost(uri.Host))
            return (false, "endpoint must not point at a loopback or private address (set Connectors:AllowPrivateEndpoints=true for an internal collector).");
        return (true, null);
    }

    private static bool IsPrivateHost(string host)
    {
        if (IPAddress.TryParse(host, out var ip))
        {
            if (IPAddress.IsLoopback(ip))
                return true;
            var bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
                return bytes[0] switch
                {
                    10 => true,
                    127 => true,
                    169 when bytes[1] == 254 => true,
                    172 when bytes[1] >= 16 && bytes[1] <= 31 => true,
                    192 when bytes[1] == 168 => true,
                    0 => true,
                    _ => false
                };
            // fe80::/10 link-local, fec0::/10 site-local and fc00::/7 unique-local.
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (bytes[0] & 0xFE) == 0xFC;
        }

        var lowered = host.ToLowerInvariant();
        return lowered == "localhost" || lowered.EndsWith(".localhost", StringComparison.Ordinal) ||
               lowered.EndsWith(".local", StringComparison.Ordinal) || lowered.EndsWith(".internal", StringComparison.Ordinal);
    }

    public static (string Host, int Port, string Transport) ParseSyslogEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
            throw new ArgumentException("endpoint must be host:port for a syslog connector.");

        var value = endpoint.Trim();
        var separator = value.LastIndexOf(':');
        if (separator <= 0 || separator == value.Length - 1)
            throw new ArgumentException("endpoint must be host:port for a syslog connector.");

        var host = value[..separator];
        // "[2001:db8::1]:514" - without the brackets the address could not be parsed.
        if (host.Length > 2 && host[0] == '[' && host[^1] == ']')
            host = host[1..^1];
        if (!int.TryParse(value[(separator + 1)..], out var port) || port is < 1 or > 65535)
            throw new ArgumentException("The syslog port must be between 1 and 65535.");
        if (host.Any(char.IsWhiteSpace))
            throw new ArgumentException("The syslog host must not contain whitespace.");

        return (host, port, "udp");
    }

    private static Dictionary<string, string> TemplateValues(JsonElement root, JsonElement alert) => new()
    {
        ["alertId"] = alert.GetProperty("id").GetString() ?? string.Empty,
        ["ruleId"] = alert.GetProperty("ruleId").GetString() ?? string.Empty,
        ["severity"] = alert.GetProperty("severity").GetString() ?? string.Empty,
        ["status"] = alert.GetProperty("status").GetString() ?? string.Empty,
        ["title"] = alert.GetProperty("title").GetString() ?? string.Empty,
        ["detail"] = alert.TryGetProperty("detail", out var detail) && detail.ValueKind == JsonValueKind.String ? detail.GetString()! : string.Empty,
        ["sha256"] = alert.TryGetProperty("sha256", out var sha) && sha.ValueKind == JsonValueKind.String ? sha.GetString()! : string.Empty,
        ["mitre"] = alert.TryGetProperty("mitreTechnique", out var mitre) && mitre.ValueKind == JsonValueKind.String ? mitre.GetString()! : string.Empty,
        ["createdAt"] = alert.GetProperty("createdAt").GetString() ?? string.Empty,
        ["deviceName"] = root.TryGetProperty("deviceName", out var device) && device.ValueKind == JsonValueKind.String ? device.GetString()! : string.Empty,
        ["organizationName"] = root.TryGetProperty("organizationName", out var org) && org.ValueKind == JsonValueKind.String ? org.GetString()! : string.Empty
    };

    /// <summary>Substitutes {{name}} placeholders with JSON-escaped values (safe inside JSON strings).</summary>
    public static string RenderTemplate(string template, IReadOnlyDictionary<string, string> values)
    {
        var rendered = template;
        foreach (var (key, value) in values)
            rendered = rendered.Replace("{{" + key + "}}", JsonEncodedText.Encode(value).ToString(), StringComparison.Ordinal);
        return rendered;
    }

    public static string DefaultTemplate(string type) => type switch
    {
        // ConnectWise Manage service ticket. board / company / priority identifiers are tenant-specific
        // and must be supplied through the connector's template option.
        "ConnectWise" => "{\"summary\":\"[{{severity}}] {{title}}\",\"initialDescription\":\"{{detail}}\",\"recordType\":\"ServiceTicket\"}",
        // HaloPSA ticket.
        "HaloPsa" => "{\"summary\":\"[{{severity}}] {{title}}\",\"details\":\"{{detail}}\",\"tickettype_id\":1}",
        // NinjaOne ticket.
        "NinjaOne" => "{\"subject\":\"[{{severity}}] {{title}}\",\"description\":\"{{detail}}\"}",
        _ => "{\"title\":\"[{{severity}}] {{title}}\",\"detail\":\"{{detail}}\",\"device\":\"{{deviceName}}\",\"sha256\":\"{{sha256}}\"}"
    };

    private static string? GetOption(OutboundConnector connector, string name)
    {
        if (string.IsNullOrWhiteSpace(connector.OptionsJson))
            return null;
        try
        {
            using var document = JsonDocument.Parse(connector.OptionsJson);
            if (document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty(name, out var value) &&
                value.ValueKind == JsonValueKind.String)
            {
                return value.GetString();
            }
        }
        catch (JsonException)
        {
            // A malformed options document simply means "no options".
        }

        return null;
    }

    private static object ToPayload(Alert alert) => new
    {
        id = alert.Id,
        ruleId = alert.RuleId,
        severity = alert.Severity,
        status = alert.Status,
        title = alert.Title,
        detail = alert.Detail,
        mitreTechnique = alert.MitreTechnique,
        sha256 = alert.Sha256,
        createdAt = alert.CreatedAt
    };

    private static object ToPayload(TelemetryEvent telemetryEvent) => new
    {
        id = telemetryEvent.Id,
        ruleId = telemetryEvent.EventType,
        severity = telemetryEvent.Severity,
        status = "New",
        title = telemetryEvent.Title,
        detail = telemetryEvent.Detail,
        mitreTechnique = telemetryEvent.MitreTechnique,
        sha256 = telemetryEvent.Sha256,
        createdAt = telemetryEvent.OccurredAt
    };

    private static string SanitizeToken(string value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
            return fallback;
        var builder = new StringBuilder(value.Length);
        foreach (var c in value)
            builder.Append(char.IsWhiteSpace(c) ? '_' : c);
        return builder.ToString();
    }

    private static string CefEscapeHeader(string value) => value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("|", "\\|", StringComparison.Ordinal);
    private static string CefEscapeValue(string value) => value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("=", "\\=", StringComparison.Ordinal).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max];
}
