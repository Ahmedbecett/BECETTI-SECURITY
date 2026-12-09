using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// AWS Signature Version 4 for the read-only calls the posture checks make. Implemented from the
/// published algorithm (no SDK); the unit test checks it against the example in the AWS
/// documentation.
/// </summary>
public static class AwsSigV4
{
    private const string EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private const string Algorithm = "AWS4-HMAC-SHA256";

    /// <summary>
    /// Builds the Authorization header. <paramref name="headers"/> must contain every header that
    /// is signed (host and x-amz-date at least); names are lower-cased and sorted.
    /// </summary>
    public static string AuthorizationHeader(
        string method,
        string path,
        string query,
        IEnumerable<KeyValuePair<string, string>> headers,
        string accessKeyId,
        string secretAccessKey,
        string region,
        string service,
        string amzDate)
    {
        var signed = headers
            .Select(h => new KeyValuePair<string, string>(h.Key.ToLowerInvariant(), h.Value.Trim()))
            .OrderBy(h => h.Key, StringComparer.Ordinal)
            .ToList();
        var canonicalHeaders = string.Concat(signed.Select(h => $"{h.Key}:{h.Value}\n"));
        var signedHeaders = string.Join(';', signed.Select(h => h.Key));
        var canonicalRequest = string.Join(
            "\n", method, path, query, canonicalHeaders, signedHeaders, EmptyPayloadHash);

        var date = amzDate[..8];
        var scope = $"{date}/{region}/{service}/aws4_request";
        var stringToSign = string.Join(
            "\n", Algorithm, amzDate, scope, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalRequest))).ToLowerInvariant());

        var key = HMAC(Encoding.UTF8.GetBytes("AWS4" + secretAccessKey), date);
        key = HMAC(key, region);
        key = HMAC(key, service);
        key = HMAC(key, "aws4_request");
        var signature = Convert.ToHexString(HMAC(key, stringToSign)).ToLowerInvariant();

        return $"{Algorithm} Credential={accessKeyId}/{scope}, SignedHeaders={signedHeaders}, Signature={signature}";
    }

    private static byte[] HMAC(byte[] key, string data) =>
        System.Security.Cryptography.HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(data));
}

public sealed class CloudCheckException : Exception
{
    public CloudCheckException(string message) : base(message)
    {
    }
}

/// <summary>
/// Read-only cloud posture checks for Microsoft 365 (Microsoft Graph), AWS (IAM and S3 control
/// planes) and GitHub organizations. Endpoints are fixed constants - a connection never supplies a
/// URL - and every credential is decrypted only for the duration of a check. A permission the
/// credential does not have is reported as "Unknown" with the reason, never as a pass.
/// </summary>
public sealed class CloudPostureService
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly Regex GuidPattern = new("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", RegexOptions.Compiled);
    private static readonly Regex AwsAccountPattern = new("^[0-9]{12}$", RegexOptions.Compiled);
    private static readonly Regex GithubOrgPattern = new("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$", RegexOptions.Compiled);

    private readonly AppDbContext _db;
    private readonly SecretProtector _protector;
    private readonly IHttpClientFactory _clients;

    public CloudPostureService(AppDbContext db, SecretProtector protector, IHttpClientFactory clients)
    {
        _db = db;
        _protector = protector;
        _clients = clients;
    }

    public static string? ValidateScope(string provider, string scope)
    {
        var trimmed = scope.Trim();
        return provider switch
        {
            "Microsoft365" when !GuidPattern.IsMatch(trimmed) => "The scope must be the Entra tenant id (a GUID).",
            "Aws" when !AwsAccountPattern.IsMatch(trimmed) => "The scope must be the 12-digit AWS account id.",
            "Github" when !GithubOrgPattern.IsMatch(trimmed) => "The scope must be the GitHub organization login.",
            _ => null
        };
    }

    /// <summary>Runs the provider's checks and stores what was found. Never throws for a provider error.</summary>
    public async Task<List<CloudFinding>> CheckAsync(CloudConnection connection, CancellationToken ct)
    {
        if (!_protector.IsConfigured)
            throw new CloudCheckException("The server master key is not configured, so the credential cannot be decrypted.");

        string secret;
        try
        {
            secret = _protector.Unprotect(connection.SecretCipher);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            throw new CloudCheckException("The stored credential could not be decrypted.");
        }

        List<CloudFinding> findings;
        string status;
        string? error = null;
        try
        {
            findings = connection.Provider switch
            {
                "Github" => await CheckGithubAsync(connection.Scope, secret.Trim(), ct),
                "Microsoft365" => await CheckMicrosoft365Async(connection.Scope, secret, ct),
                "Aws" => await CheckAwsAsync(secret, ct),
                _ => throw new CloudCheckException($"Unsupported provider '{connection.Provider}'.")
            };
            status = findings.Any(f => f.Status == "Unknown") ? "Partial" : "Ok";
        }
        catch (Exception ex) when (ex is CloudCheckException or HttpRequestException or TaskCanceledException or JsonException)
        {
            findings = new List<CloudFinding>();
            status = "Error";
            error = ex.Message.Length <= 1000 ? ex.Message : ex.Message[..1000];
        }

        connection.LastCheckedAt = DateTimeOffset.UtcNow;
        connection.LastStatus = status;
        connection.LastError = error;
        connection.FindingsJson = JsonSerializer.Serialize(findings, Json);
        connection.UpdatedAt = connection.LastCheckedAt.Value;
        await _db.SaveChangesAsync(ct);
        return findings;
    }

    public static CloudConnectionResponse ToResponse(CloudConnection connection) => new()
    {
        Id = connection.Id,
        Provider = connection.Provider,
        DisplayName = connection.DisplayName,
        Scope = connection.Scope,
        SecretKind = connection.SecretKind,
        Enabled = connection.Enabled,
        LastCheckedAt = connection.LastCheckedAt,
        LastStatus = connection.LastStatus,
        LastError = connection.LastError,
        Findings = ReadFindings(connection.FindingsJson),
        CreatedAt = connection.CreatedAt,
        UpdatedAt = connection.UpdatedAt
    };

    public static List<CloudFinding> ReadFindings(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<CloudFinding>>(json, Json) ?? new List<CloudFinding>();
        }
        catch (JsonException)
        {
            return new List<CloudFinding>();
        }
    }

    // ------------------------------- GitHub -------------------------------

    private async Task<List<CloudFinding>> CheckGithubAsync(string organization, string token, CancellationToken ct)
    {
        var client = _clients.CreateClient("cloud");
        var findings = new List<CloudFinding>();

        var (status, body) = await GetAsync(client, $"https://api.github.com/orgs/{Uri.EscapeDataString(organization)}", token, ct);
        if (status != HttpStatusCode.OK)
            throw new CloudCheckException($"GitHub answered {(int)status} for the organization. Check the token and the organization name.");
        using var organizationJson = JsonDocument.Parse(body);
        var root = organizationJson.RootElement;

        findings.Add(Boolean(root, "two_factor_requirement_enabled")
            ? Finding("github-2fa", "Organization requires two-factor authentication", "Pass", "required")
            : Finding("github-2fa", "Organization requires two-factor authentication", "Fail", "not required",
                "Require two-factor authentication for every organization member."));

        var permission = root.TryGetProperty("default_repository_permission", out var permissionElement) ? permissionElement.GetString() : null;
        findings.Add(permission is null
            ? Unknown("github-default-permission", "Default repository permission", "not reported by the API")
            : permission == "read"
                ? Finding("github-default-permission", "Default repository permission", "Pass", "read")
                : Finding("github-default-permission", "Default repository permission", "Fail", permission,
                    "Set the default repository permission to read."));

        if (root.TryGetProperty("members_can_create_public_repositories", out var publicRepos) && publicRepos.ValueKind == JsonValueKind.True)
            findings.Add(Finding("github-public-repos", "Members cannot create public repositories", "Fail", "members may create public repositories",
                "Restrict public repository creation to owners."));
        else
            findings.Add(Finding("github-public-repos", "Members cannot create public repositories", "Pass", "restricted"));

        foreach (var (id, title, path, recommendation) in new[]
                 {
                     ("github-dependabot", "Open Dependabot alerts", "dependabot/alerts", "Fix or dismiss the open dependency alerts."),
                     ("github-secret-scanning", "Open secret scanning alerts", "secret-scanning/alerts", "Revoke and rotate the exposed secrets.")
                 })
        {
            var (alertStatus, alertBody) = await GetAsync(client, $"https://api.github.com/orgs/{Uri.EscapeDataString(organization)}/{path}?state=open&per_page=100", token, ct);
            if (alertStatus == HttpStatusCode.Forbidden || alertStatus == HttpStatusCode.Unauthorized)
            {
                findings.Add(Unknown(id, title, $"the token is not allowed to read them ({(int)alertStatus})"));
                continue;
            }

            if (alertStatus != HttpStatusCode.OK)
            {
                findings.Add(Unknown(id, title, $"GitHub answered {(int)alertStatus}"));
                continue;
            }

            using var alerts = JsonDocument.Parse(alertBody);
            var count = alerts.RootElement.ValueKind == JsonValueKind.Array ? alerts.RootElement.GetArrayLength() : 0;
            findings.Add(count == 0
                ? Finding(id, title, "Pass", "none")
                : Finding(id, title, "Fail", count >= 100 ? "100 or more" : count.ToString(CultureInfo.InvariantCulture), recommendation));
        }

        return findings;
    }

    // ------------------------------- Microsoft 365 -------------------------------

    private async Task<List<CloudFinding>> CheckMicrosoft365Async(string tenantId, string credential, CancellationToken ct)
    {
        var separator = credential.IndexOf(':');
        if (separator <= 0 || separator == credential.Length - 1)
            throw new CloudCheckException("The Microsoft 365 credential must be \"clientId:clientSecret\".");
        var clientId = credential[..separator].Trim();
        var clientSecret = credential[(separator + 1)..].Trim();

        var client = _clients.CreateClient("cloud");
        string accessToken;
        try
        {
            using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, $"https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["client_id"] = clientId,
                    ["client_secret"] = clientSecret,
                    ["grant_type"] = "client_credentials",
                    ["scope"] = "https://graph.microsoft.com/.default"
                })
            };
            using var tokenResponse = await client.SendAsync(tokenRequest, ct);
            if (!tokenResponse.IsSuccessStatusCode)
                throw new CloudCheckException($"Entra ID rejected the client credentials ({(int)tokenResponse.StatusCode}).");
            using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync(ct));
            accessToken = tokenJson.RootElement.GetProperty("access_token").GetString() ?? string.Empty;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or KeyNotFoundException)
        {
            throw new CloudCheckException("The Entra ID token endpoint could not be reached or returned an unexpected response.");
        }

        var findings = new List<CloudFinding>();

        var (orgStatus, orgBody) = await GraphAsync(client, "https://graph.microsoft.com/v1.0/organization", accessToken, ct);
        if (orgStatus == HttpStatusCode.OK)
        {
            using var json = JsonDocument.Parse(orgBody);
            var domains = json.RootElement.TryGetProperty("value", out var value) && value.ValueKind == JsonValueKind.Array && value.GetArrayLength() > 0
                ? value[0].TryGetProperty("verifiedDomains", out var verified) && verified.ValueKind == JsonValueKind.Array
                    ? verified.GetArrayLength()
                    : 0
                : 0;
            findings.Add(domains > 0
                ? Finding("m365-verified-domains", "Tenant has verified domains", "Pass", $"{domains} verified domain(s)")
                : Finding("m365-verified-domains", "Tenant has verified domains", "Fail", "no verified domain", "Verify the tenant's primary domain."));
        }
        else
        {
            findings.Add(Unknown("m365-verified-domains", "Tenant has verified domains", $"Microsoft Graph answered {(int)orgStatus}"));
        }

        var (defaultsStatus, defaultsBody) = await GraphAsync(client, "https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy", accessToken, ct);
        if (defaultsStatus == HttpStatusCode.OK)
        {
            using var json = JsonDocument.Parse(defaultsBody);
            var enabled = json.RootElement.TryGetProperty("isEnabled", out var value) && value.ValueKind == JsonValueKind.True;
            findings.Add(enabled
                ? Finding("m365-security-defaults", "Security defaults are enabled", "Pass", "enabled")
                : Finding("m365-security-defaults", "Security defaults are enabled", "Fail", "disabled",
                    "Enable security defaults or apply an equivalent conditional access policy."));
        }
        else
        {
            findings.Add(Unknown("m365-security-defaults", "Security defaults are enabled",
                $"not readable ({(int)defaultsStatus}); the application needs Policy.Read.All"));
        }

        var (mfaStatus, mfaBody) = await GraphAsync(client, "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999", accessToken, ct);
        if (mfaStatus == HttpStatusCode.OK)
        {
            using var json = JsonDocument.Parse(mfaBody);
            var total = 0;
            var withoutMfa = 0;
            if (json.RootElement.TryGetProperty("value", out var value) && value.ValueKind == JsonValueKind.Array)
            {
                foreach (var user in value.EnumerateArray())
                {
                    total++;
                    var registered = user.TryGetProperty("isMfaRegistered", out var flag) && flag.ValueKind == JsonValueKind.True;
                    if (!registered) withoutMfa++;
                }
            }

            findings.Add(withoutMfa == 0
                ? Finding("m365-mfa-registration", "Every user is registered for multi-factor authentication", "Pass", $"{total} user(s), none without MFA")
                : Finding("m365-mfa-registration", "Every user is registered for multi-factor authentication", "Fail",
                    $"{withoutMfa} of {total} user(s) without MFA", "Register every user for multi-factor authentication."));
            if (total >= 999)
                findings[^1].Limitation = "Only the first 999 users were returned.";
        }
        else
        {
            findings.Add(Unknown("m365-mfa-registration", "Every user is registered for multi-factor authentication",
                $"not readable ({(int)mfaStatus}); the application needs Reports.Read.All"));
        }

        var (auditStatus, _) = await GraphAsync(client, "https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=1", accessToken, ct);
        findings.Add(auditStatus == HttpStatusCode.OK
            ? Finding("m365-audit-log", "Sign-in audit logs are readable", "Pass", "readable")
            : Unknown("m365-audit-log", "Sign-in audit logs are readable",
                $"not readable ({(int)auditStatus}); the application needs AuditLog.Read.All"));

        return findings;
    }

    // ------------------------------- AWS -------------------------------

    private async Task<List<CloudFinding>> CheckAwsAsync(string credential, CancellationToken ct)
    {
        var separator = credential.IndexOf(':');
        if (separator <= 0 || separator == credential.Length - 1)
            throw new CloudCheckException("The AWS credential must be \"accessKeyId:secretAccessKey\".");
        var accessKeyId = credential[..separator].Trim();
        var secretAccessKey = credential[(separator + 1)..].Trim();

        var client = _clients.CreateClient("cloud");
        var findings = new List<CloudFinding>();

        var (summaryStatus, summaryBody) = await AwsGetAsync(client, "iam.amazonaws.com", "iam",
            "Action=GetAccountSummary&Version=2010-05-08", accessKeyId, secretAccessKey, ct);
        if (summaryStatus != HttpStatusCode.OK)
            throw new CloudCheckException($"AWS IAM answered {(int)summaryStatus}. Check the access key and its permissions.");
        var summary = Child(Child(XDocument.Parse(summaryBody).Root, "GetAccountSummaryResult"), "SummaryMap");
        var rootMfa = Child(summary, "AccountMFAEnabled")?.Value;
        var rootKeys = Child(summary, "AccountAccessKeysPresent")?.Value;
        findings.Add(rootMfa == "1"
            ? Finding("aws-root-mfa", "The account root user has multi-factor authentication", "Pass", "enabled")
            : Finding("aws-root-mfa", "The account root user has multi-factor authentication", "Fail", rootMfa ?? "not reported",
                "Enable MFA for the account root user."));
        findings.Add(rootKeys == "0"
            ? Finding("aws-root-access-keys", "The account root user has no access keys", "Pass", "none")
            : Finding("aws-root-access-keys", "The account root user has no access keys", "Fail", rootKeys ?? "not reported",
                "Delete the root user's access keys and use IAM roles instead."));

        var (s3Status, s3Body) = await AwsGetAsync(client, "s3.amazonaws.com", "s3", "publicAccessBlock=", accessKeyId, secretAccessKey, ct);
        if (s3Status == HttpStatusCode.OK)
        {
            // The configuration is the document element itself.
            var configuration = XDocument.Parse(s3Body).Root;
            var allBlocked = configuration is not null &&
                             configuration.Name.LocalName == "PublicAccessBlockConfiguration" &&
                             configuration.Elements().Any() &&
                             configuration.Elements().All(e => e.Value == "true");
            findings.Add(allBlocked
                ? Finding("aws-s3-public-access-block", "S3 account-level public access block is complete", "Pass", "all four settings enabled")
                : Finding("aws-s3-public-access-block", "S3 account-level public access block is complete", "Fail", "one or more settings disabled",
                    "Enable all four account-level public access block settings."));
        }
        else if (s3Status == HttpStatusCode.NotFound)
        {
            findings.Add(Finding("aws-s3-public-access-block", "S3 account-level public access block is complete", "Fail",
                "no account-level configuration", "Enable the account-level public access block."));
        }
        else
        {
            findings.Add(Unknown("aws-s3-public-access-block", "S3 account-level public access block is complete",
                $"S3 answered {(int)s3Status}"));
        }

        var (usersStatus, usersBody) = await AwsGetAsync(client, "iam.amazonaws.com", "iam",
            "Action=ListUsers&Version=2010-05-08", accessKeyId, secretAccessKey, ct);
        if (usersStatus == HttpStatusCode.OK)
        {
            var users = Children(Child(XDocument.Parse(usersBody).Root, "ListUsersResult"), "Users")
                .SelectMany(group => Children(group, "User"))
                .ToList();
            var checkedUsers = 0;
            var withoutMfa = 0;
            foreach (var user in users.Take(20))
            {
                var name = Child(user, "UserName")?.Value; // namespaced like every IAM answer
                if (string.IsNullOrEmpty(name)) continue;
                var (mfaStatus, mfaBody) = await AwsGetAsync(client, "iam.amazonaws.com", "iam",
                    $"Action=ListMFADevices&UserName={Uri.EscapeDataString(name)}&Version=2010-05-08", accessKeyId, secretAccessKey, ct);
                if (mfaStatus != HttpStatusCode.OK) continue;
                checkedUsers++;
                var devices = Children(Child(XDocument.Parse(mfaBody).Root, "ListMFADevicesResult"), "MFADevices")
                    .SelectMany(group => Children(group, "member"))
                    .Count();
                if (devices == 0) withoutMfa++;
            }

            if (checkedUsers == 0)
            {
                findings.Add(Unknown("aws-iam-user-mfa", "Every IAM user has multi-factor authentication", "no IAM user could be checked"));
            }
            else
            {
                var finding = withoutMfa == 0
                    ? Finding("aws-iam-user-mfa", "Every IAM user has multi-factor authentication", "Pass", $"{checkedUsers} user(s) checked, none without MFA")
                    : Finding("aws-iam-user-mfa", "Every IAM user has multi-factor authentication", "Fail",
                        $"{withoutMfa} of {checkedUsers} checked user(s) without MFA", "Enable MFA for every IAM user.");
                if (users.Count > checkedUsers)
                    finding.Limitation = $"Only {checkedUsers} of {users.Count} IAM users were checked.";
                findings.Add(finding);
            }
        }
        else
        {
            findings.Add(Unknown("aws-iam-user-mfa", "Every IAM user has multi-factor authentication", $"IAM answered {(int)usersStatus}"));
        }

        return findings;
    }

    // ------------------------------- transport -------------------------------

    private static async Task<(HttpStatusCode Status, string Body)> GetAsync(
        HttpClient client, string url, string token, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.UserAgent.ParseAdd("BECETTI-SECURITY");
        using var response = await client.SendAsync(request, ct);
        return (response.StatusCode, await response.Content.ReadAsStringAsync(ct));
    }

    private static async Task<(HttpStatusCode Status, string Body)> GraphAsync(
        HttpClient client, string url, string accessToken, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await client.SendAsync(request, ct);
        return (response.StatusCode, await response.Content.ReadAsStringAsync(ct));
    }

    private static async Task<(HttpStatusCode Status, string Body)> AwsGetAsync(
        HttpClient client, string host, string service, string query, string accessKeyId, string secretAccessKey, CancellationToken ct)
    {
        var amzDate = DateTimeOffset.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var headers = new[]
        {
            new KeyValuePair<string, string>("host", host),
            new KeyValuePair<string, string>("x-amz-date", amzDate)
        };
        var authorization = AwsSigV4.AuthorizationHeader(
            "GET", "/", query, headers, accessKeyId, secretAccessKey, "us-east-1", service, amzDate);

        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{host}/?{query}");
        request.Headers.TryAddWithoutValidation("x-amz-date", amzDate);
        request.Headers.TryAddWithoutValidation("Authorization", authorization);
        using var response = await client.SendAsync(request, ct);
        return (response.StatusCode, await response.Content.ReadAsStringAsync(ct));
    }

    // AWS answers carry a default XML namespace, so elements are matched by local name.
    private static XElement? Child(XElement? element, string localName) =>
        element?.Elements().FirstOrDefault(e => e.Name.LocalName == localName);

    private static IEnumerable<XElement> Children(XElement? element, string localName) =>
        element?.Elements().Where(e => e.Name.LocalName == localName) ?? Enumerable.Empty<XElement>();

    private static bool Boolean(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;

    private static CloudFinding Finding(string id, string title, string status, string observed, string recommendation = "") => new()
    {
        Id = id,
        Title = title,
        Status = status,
        Observed = observed,
        Recommendation = recommendation
    };

    private static CloudFinding Unknown(string id, string title, string reason) => new()
    {
        Id = id,
        Title = title,
        Status = "Unknown",
        Observed = "not measured",
        Limitation = reason
    };
}
