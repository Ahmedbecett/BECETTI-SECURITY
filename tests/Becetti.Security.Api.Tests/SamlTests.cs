using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Becetti.Security.Api.Tests;

/// <summary>
/// The same test host with a SAML identity provider pinned by configuration. The "provider" is
/// <see cref="TestIdentityProvider"/>: it builds and signs assertions in the test process with a
/// throw-away key pair, so nothing here talks to a real identity provider or the network.
/// </summary>
public sealed class BecettiApiFactoryWithSaml : BecettiApiFactory
{
    protected override void ConfigureWebHost(Microsoft.AspNetCore.Hosting.IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Saml:EntityId"] = TestIdentityProvider.SpEntityId,
            ["Saml:IdpEntityId"] = TestIdentityProvider.EntityId,
            ["Saml:IdpSsoUrl"] = TestIdentityProvider.SsoUrl,
            ["Saml:AssertionConsumerServiceUrl"] = TestIdentityProvider.AcsUrl,
            ["Saml:IdpCertificate"] = TestIdentityProvider.CertificateBase64,
            ["Saml:AutoProvision"] = "true"
        }));
    }
}

/// <summary>
/// A minimal SAML 2.0 identity provider for the tests: it writes a Response with one assertion
/// and signs that assertion (enveloped signature, RSA-SHA256, exclusive canonicalization), the way
/// Entra ID, ADFS and Okta do. The key pair was generated for this test suite only.
/// </summary>
public sealed class TestIdentityProvider : IDisposable
{
    public const string SpEntityId = "https://api.example.test/saml";
    public const string EntityId = "https://idp.example.test/saml";
    public const string SsoUrl = "https://idp.example.test/saml/sso";
    public const string AcsUrl = "https://api.example.test/api/v1/auth/saml/acs";
    private const string Success = "urn:oasis:names:tc:SAML:2.0:status:Success";
    private const string NsProtocol = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string NsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion";

    public const string CertificateBase64 =
        "MIIDITCCAgmgAwIBAgIUMhqXpdtNEQixw7w3m8pNcqzG+0UwDQYJKoZIhvcNAQELBQAwIDEeMBwGA1UEAwwVYmVjZXR0aS1zYW1s" +
        "LXRlc3QtaWRwMB4XDTI2MTIwOTEzMzk0MloXDTM2MTIwNjEzMzk0MlowIDEeMBwGA1UEAwwVYmVjZXR0aS1zYW1sLXRlc3QtaWRw" +
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3YqioP/oARnlwhOZ21IhAbzsVNV/ekLzY4czjjl6x4qiqpEnSwwRUJYY" +
        "V9SaWeUiY9RYFBO8wfBRpa5dM37/bS8Hj8793y+l+g2H4f94Nfn3So6e71E772vvHvW6I6iH0FNRlJLmEJNhldvtWPv7+mGWG+1N" +
        "4CfPATYU7uW0nUTPVy26OYIe/sqoAC6XLev9LwSmVzi5QBIrmhOUG3M1RpUhesBhH8IsG/rdTpY2tpLz6qgoRrxustYRZmCRkmt/" +
        "c51lQ6RDX9TpEJTeLZu5IoSFuf/FVawscXO1NfJUYcyTGT5yWL2n/uD4ILbfZQrN55YWj9FGT8sDO9r1ITqAZwIDAQABo1MwUTAd" +
        "BgNVHQ4EFgQUz5ZeSoNmC0ay3XLnJLt9WzNnOT4wHwYDVR0jBBgwFoAUz5ZeSoNmC0ay3XLnJLt9WzNnOT4wDwYDVR0TAQH/BAUw" +
        "AwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAbEgNRXghxMZA8+A0ej1grw1i3GZh1Qp3MwG1fNVXvoyqt3veWPazG7KUsR5lEGsCvNWV" +
        "zNko6Z+kPKVvQY17Kn7PrELCU6j7XAuJ/d58UPdQDsQfPwuGFpXl9HQgtrAn8j+Qj6vZNZ5esJgOLRh+lvo4LoMkDLrp1qfFd1xh" +
        "tnsw1pI4RZ1r5UvSlaxGee83va+mcYNLWRn9AMVmQNd5xamLxmG5vrgpBtsQvyYbJ1Sf+iC/azL6oViHvSNMEYAjx6wkc5B+p0r0" +
        "iCDCRwBYVnNtgNpO5CAUpYdcfyyecJgn+nFfIHvFrokGgK/p7x+iuofGY5FyevXkPcr6kEuvhQ==";

    private const string PrivateKeyPkcs8Base64 =
        "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2d0lCQURBTkJna3Foa2lHOXcwQkFRRUZBQVNDQktrd2dnU2xBZ0VBQW9J" +
        "QkFRRGRpcUtnLytnQkdlWEMKRTVuYlVpRUJ2T3hVMVg5NlF2Tmpoek9PT1hySGlxS3FrU2RMREJGUWxoaFgxSnBaNVNKajFGZ1VF" +
        "N3pCOEZHbApybDB6ZnY5dEx3ZVB6djNmTDZYNkRZZmgvM2cxK2ZkS2pwN3ZVVHZ2YSs4ZTlib2pxSWZRVTFHVWt1WVFrMkdWCjIr" +
        "MVkrL3Y2WVpZYjdVM2dKODhCTmhUdTViU2RSTTlYTGJvNWdoNyt5cWdBTHBjdDYvMHZCS1pYT0xsQUVpdWEKRTVRYmN6VkdsU0Y2" +
        "d0dFZndpd2IrdDFPbGphMmt2UHFxQ2hHdkc2eTFoRm1ZSkdTYTM5em5XVkRwRU5mMU9rUQpsTjR0bTdraWhJVzUvOFZWckN4eGM3" +
        "VTE4bFJoekpNWlBuSll2YWYrNFBnZ3R0OWxDczNubGhhUDBVWlB5d003CjJ2VWhPb0JuQWdNQkFBRUNnZ0VBUnYxOE5Id2NVM0lC" +
        "Z2ttMnBTVnhwelZyUTVud1VmU3ZPa2JpT2VKb1doV3UKSDFzSkRNN09vNVNkTTFQUXJCcTFCT2xQMmdzakVzQlg0Vy80dEo0dTZr" +
        "VkdOb3BkSm80RnNSVng0L1R4aDlaVQpMRU44WVhLVjhwZ1RGVWduZi9LcXBwSjBVMWdwT2NtSVhUV09ubE9Nd0lSUnpod2lOc0I2" +
        "NEVmOHVEcktRQlJxCllLOW4waWlUU05wRDBoeko3Z1d1OWNONmtCN1p1TWRodnlRc0lQK04zR0pUVjBGUFBtVVJXOHY2eGg4c3kv" +
        "aGgKbWF4ekpuUUxCQ1FRSmtUaUlHUWdTTmdTaU55Vm9ub1AvMmg1b1hZc3l1R3VuVXh1VW9YRVBuenJoYVhWVDVsNAowMitkY1A2" +
        "bUZSUklWTzdiY2trZERZamIxcm5Pek1IVzIyRmROa1A4QlFLQmdRRDNtRHA5MjVPWmo4SHR5d0MvClhRTW54R2VYaFRoTC9zNWE1" +
        "MGY3M3FqMVo4cGNsaEFDV2xSbVQxTnVPODVLZDhCbm5CaURPeTVtOEhZN0k4S1QKSkdRSStoUDcwajc2OC9uVkNvMnAwOEZoM3Vu" +
        "bnQrWGs3Nzh3YWRWTkRhSEJqK21NbGRoRENscHZwdXpMalhZTApKdmw5eGdYVnZnY1l0Nm1TNXVTT3poWk5Ld0tCZ1FEbEQveXU0" +
        "WGlmNFpjOEVLKzVET0pEYTkwZWt5NDd1eEZuCkErd0YrODdhWHBSYkFKV1lMenJPK1dUY3h4ZTdwREFTQUlmM2o4cWxlVUcwa3g3" +
        "cGxsdDRKU29FNFgweHFWYzIKRUtQWkVNZjhScDJCbjZQdzdia3F0dzdVcXVka0dJQkpMU3FnQWx6RlFtUVpjamk4ZTJiZG51d2V0" +
        "MmIrQ2lBZApZWTd3d3ROVHRRS0JnUUR2R2hJNllxYnFYL3Erb2hGSnZCQUZBbFdyN0pvT1FiYVQ4TkFDT3VkZGZtcmMrSW5qClM4" +
        "by90eEZ4M2MxOCtxSlRMRm83dVJZNWtMUU1ycDhEcTl2ekUxWGpGUWwvSGNkQlpseWlDWDJ4L3l4UmVyVkgKWGdON1JHa1piVFd0" +
        "a0VYUlh3K214a1BKbVNFSi9jVm1SYkFnTnZDQmxtNlIveU9DV3ZtVHN3KzBXd0tCZ1FDbApkZ0xrb0dIdHU1cnUvRzZ5a1NmdjQ3" +
        "NTZFMzdXRHE3blp1SGJBS1hPLzNyU3NYMWR6T0FDR2d4Tm5sTDZiQU45ClBYejV5cGhySjBmYkZGckVDS1JTQ1NadEdDVEM5cnZV" +
        "aGZpVkY1WWVHVFExS2dmV1JTSDRSUHNsaTc1Umc1RkgKU3FUN3FEa3pGRjRTTTN2Z1NwTm5peUNzbjNaNkV2NVh1dHp4OVFtSjhR" +
        "S0JnUUNyWFNGVzRLWjE0S2xMRlBuQwplUEF3aTkwcndqSmlPemN1UG5WOS9RRTNpb085M0RuSCtWYzVHd1lNN05ybFNidHh2R0Vs" +
        "NXRnYklmakdRUXMrCnJqMm82SlcraG5EQVovMFZ2T2Y4V01xWElMeTJBL2I3NTc1L21XR0N1NW5qS0NTZU9Rb3diamFHbm5HOVZZ" +
        "VjcKU2pLUnQyM1BPMlR1aVBzcVB4VlJLQ1pSYWc9PQotLS0tLUVORCBQUklWQVRFIEtFWS0tLS0tCg==";

    private readonly RSA _key;
    private readonly X509Certificate2 _certificate;

    public TestIdentityProvider() : this(PrivateKeyPkcs8Base64, CertificateBase64)
    {
    }

    /// <summary>An identity provider that signs with its own key, not the pinned one.</summary>
    public static TestIdentityProvider WithAnotherKey()
    {
        var other = RSA.Create(2048);
        var pkcs8 = Convert.ToBase64String(other.ExportPkcs8PrivateKey());
        other.Dispose();
        return new TestIdentityProvider(pkcs8, CertificateBase64);
    }

    private TestIdentityProvider(string pkcs8Base64, string certificateBase64)
    {
        _key = RSA.Create();
        var keyBytes = Convert.FromBase64String(pkcs8Base64);
        // The fixture is base64-encoded PEM; WithAnotherKey supplies raw PKCS#8 DER.
        if (keyBytes.AsSpan().StartsWith("-----BEGIN"u8))
            _key.ImportFromPem(Encoding.ASCII.GetString(keyBytes));
        else
            _key.ImportPkcs8PrivateKey(keyBytes, out _);
        _certificate = new X509Certificate2(Convert.FromBase64String(certificateBase64));
    }

    public void Dispose()
    {
        _key.Dispose();
        _certificate.Dispose();
    }

    public static string Instant(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    /// <summary>One assertion inside one response; the assertion is signed.</summary>
    public string CreateSignedResponse(
        string inResponseTo,
        string email = "alice@example.test",
        string audience = SpEntityId,
        string issuer = EntityId,
        string recipient = AcsUrl,
        string status = Success,
        DateTimeOffset? notOnOrAfter = null,
        string? subjectInResponseTo = null,
        string assertionId = "_assertion-1")
    {
        var now = DateTimeOffset.UtcNow;
        var expiry = notOnOrAfter ?? now.AddMinutes(5);
        var response = $"""
        <samlp:Response xmlns:samlp="{NsProtocol}" xmlns:saml="{NsAssertion}" ID="_response-1" Version="2.0" IssueInstant="{Instant(now)}" Destination="{recipient}" InResponseTo="{inResponseTo}">
          <saml:Issuer>{issuer}</saml:Issuer>
          <samlp:Status><samlp:StatusCode Value="{status}" /></samlp:Status>
          <saml:Assertion ID="{assertionId}" Version="2.0" IssueInstant="{Instant(now)}">
            <saml:Issuer>{issuer}</saml:Issuer>
            <saml:Subject>
              <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID>
              <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                <saml:SubjectConfirmationData NotOnOrAfter="{Instant(expiry)}" Recipient="{recipient}" InResponseTo="{subjectInResponseTo ?? inResponseTo}" />
              </saml:SubjectConfirmation>
            </saml:Subject>
            <saml:Conditions NotBefore="{Instant(now.AddMinutes(-5))}" NotOnOrAfter="{Instant(expiry)}">
              <saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>
            </saml:Conditions>
            <saml:AttributeStatement>
              <saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute>
            </saml:AttributeStatement>
          </saml:Assertion>
        </samlp:Response>
        """;
        return SignAssertion(response);
    }

    /// <summary>Signs the first assertion in the document and returns the whole response.</summary>
    public string SignAssertion(string responseXml)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(responseXml);
        var assertions = document.GetElementsByTagName("Assertion", NsAssertion);
        var assertion = (XmlElement)assertions[0]!;

        var signedXml = new SignedXml(document) { SigningKey = _key };
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signedXml.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + assertion.GetAttribute("ID")) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);
        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoX509Data(_certificate));
        signedXml.KeyInfo = keyInfo;
        signedXml.ComputeSignature();

        var namespaces = new XmlNamespaceManager(document.NameTable);
        namespaces.AddNamespace("saml", NsAssertion);
        assertion.InsertAfter(document.ImportNode(signedXml.GetXml(), true), assertion.SelectSingleNode("saml:Issuer", namespaces)!);
        return document.OuterXml;
    }

    public static string Encode(string xml) => Convert.ToBase64String(Encoding.UTF8.GetBytes(xml));
}

public sealed class SamlTests : IClassFixture<BecettiApiFactoryWithSaml>
{
    private readonly BecettiApiFactoryWithSaml _factory;

    public SamlTests(BecettiApiFactoryWithSaml factory)
    {
        _factory = factory;
    }

    private sealed record Tenant(string Token, Guid OrganizationId, string Email);

    private static async Task<Tenant> RegisterAsync(HttpClient client)
    {
        var email = $"owner-{Guid.NewGuid():N}@example.test";
        var register = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            email,
            password = "correct-horse-123",
            organizationName = "SAML Test"
        });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        var tokens = await register.Content.ReadFromJsonAsync<JsonElement>();
        var token = tokens.GetProperty("accessToken").GetString()!;

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/organizations");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var organizations = await response.Content.ReadFromJsonAsync<JsonElement>();
        return new Tenant(token, organizations[0].GetProperty("id").GetGuid(), email);
    }

    private static async Task<JsonElement> ReadAsync(HttpClient client, string url, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<HttpResponseMessage> UpdateSettingsAsync(HttpClient client, Tenant tenant, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/organizations/{tenant.OrganizationId}/settings")
        {
            Content = JsonContent.Create(body)
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tenant.Token);
        return await client.SendAsync(request);
    }

    /// <summary>Starts a sign-in and returns the request ID the response must answer, plus the relay state.</summary>
    private static async Task<(string RequestId, string RelayState)> StartAsync(HttpClient client, Guid organizationId)
    {
        var start = await client.GetFromJsonAsync<JsonElement>($"/api/v1/auth/saml/start?organizationId={organizationId}");
        var redirectUrl = start.GetProperty("redirectUrl").GetString()!;
        var query = redirectUrl[(redirectUrl.IndexOf('?') + 1)..].Split('&')
            .Select(pair => pair.Split('=', 2))
            .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => Uri.UnescapeDataString(p[1]));

        using var deflate = new DeflateStream(new MemoryStream(Convert.FromBase64String(query["SAMLRequest"])), CompressionMode.Decompress);
        using var reader = new StreamReader(deflate);
        var requestXml = await reader.ReadToEndAsync();
        var document = new XmlDocument();
        document.LoadXml(requestXml);
        return (document.DocumentElement!.GetAttribute("ID"), query["RelayState"]);
    }

    /// <summary>The same response with the assertion's signature element taken out.</summary>
    private static string WithoutSignature(string xml)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(xml);
        var namespaces = new XmlNamespaceManager(document.NameTable);
        namespaces.AddNamespace("ds", SignedXml.XmlDsigNamespaceUrl);
        var signature = document.SelectSingleNode("//ds:Signature", namespaces)!;
        signature.ParentNode!.RemoveChild(signature);
        return document.OuterXml;
    }

    private static Task<HttpResponseMessage> PostAcsAsync(HttpClient client, string samlResponse, string relayState) =>
        client.PostAsync("/api/v1/auth/saml/acs", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["SAMLResponse"] = samlResponse,
            ["RelayState"] = relayState
        }));

    private static string TicketOf(HttpResponseMessage response)
    {
        var location = response.Headers.Location?.ToString() ?? string.Empty;
        const string marker = "saml_ticket=";
        var index = location.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(index >= 0, "The redirect carries no ticket: " + location);
        return Uri.UnescapeDataString(location[(index + marker.Length)..]);
    }

    /// <summary>A response that must be refused at the assertion consumer service, with no ticket issued.</summary>
    private static async Task RefusesAsync(
        HttpClient client, Guid organizationId, Func<string, string> buildResponse, string? relayStateOverride = null)
    {
        var (requestId, relayState) = await StartAsync(client, organizationId);
        using var response = await PostAcsAsync(client, buildResponse(requestId), relayStateOverride ?? relayState);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task Metadata_DescribesTheServiceProvider()
    {
        using var client = _factory.CreateClient();
        using var response = await client.GetAsync("/api/v1/auth/saml/metadata");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var xml = await response.Content.ReadAsStringAsync();
        Assert.Contains($"entityID=\"{TestIdentityProvider.SpEntityId}\"", xml);
        Assert.Contains($"Location=\"{TestIdentityProvider.AcsUrl}\"", xml);
        Assert.Contains("WantAssertionsSigned=\"true\"", xml);
    }

    [Fact]
    public async Task Start_SendsADeflatedAuthnRequest_AndStoresOnlyTheHashOfTheRelayState()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        var start = await client.GetFromJsonAsync<JsonElement>($"/api/v1/auth/saml/start?organizationId={tenant.OrganizationId}");
        var redirectUrl = start.GetProperty("redirectUrl").GetString()!;
        var relayState = start.GetProperty("relayState").GetString()!;
        Assert.StartsWith(TestIdentityProvider.SsoUrl + "?", redirectUrl);

        var (requestId, relayStateInUrl) = await StartAsync(client, tenant.OrganizationId);
        Assert.StartsWith("_", requestId);
        Assert.Equal(43, relayState.Length);
        Assert.NotEqual(relayState, relayStateInUrl);

        // A return URL outside the console's own origin is refused.
        using var foreign = await client.GetAsync(
            $"/api/v1/auth/saml/start?organizationId={tenant.OrganizationId}&returnUrl={Uri.EscapeDataString("https://evil.example.test/")}");
        Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var stored = await db.UserTokens.SingleAsync(t => t.TokenHash == TokenService.HashToken(relayState));
        Assert.Equal("SamlRequest", stored.Purpose);
        Assert.Null(stored.UserId);
        Assert.DoesNotContain(relayState, stored.Payload!);
        Assert.Null(stored.ConsumedAt);
    }

    [Fact]
    public async Task Acs_VerifiesTheAssertion_SignsTheUserIn_AndTheTicketIsSingleUse()
    {
        // Assert the ACS redirect itself; the default test client follows redirects.
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var tenant = await RegisterAsync(client);
        using var idp = new TestIdentityProvider();

        var (requestId, relayState) = await StartAsync(client, tenant.OrganizationId);
        var responseXml = idp.CreateSignedResponse(requestId, email: "alice@example.test");
        using var acs = await PostAcsAsync(client, TestIdentityProvider.Encode(responseXml), relayState);
        Assert.Equal(HttpStatusCode.Found, acs.StatusCode);
        Assert.StartsWith("https://console.example.test/?saml_ticket=", acs.Headers.Location!.ToString());

        var ticket = TicketOf(acs);
        using var redeem = await client.PostAsJsonAsync("/api/v1/auth/saml/redeem", new { ticket });
        Assert.Equal(HttpStatusCode.OK, redeem.StatusCode);
        var tokens = await redeem.Content.ReadFromJsonAsync<JsonElement>();
        var me = await ReadAsync(client, "/api/v1/auth/me", tokens.GetProperty("accessToken").GetString()!);
        Assert.Equal("alice@example.test", me.GetProperty("email").GetString());

        // The identity was linked to the provisioned account, and the sign-in was audited.
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var identity = await db.ExternalIdentities.SingleAsync(i => i.Provider == "Saml2" && i.Subject == "alice@example.test");
            Assert.Equal("alice@example.test", identity.Email);
            var audit = await db.AuditLogs.SingleAsync(a => a.Action == "auth.sso.login" && a.Detail!.Contains("Saml2"));
            Assert.Contains("alice@example.test", audit.Detail!);
        }

        // Neither the ticket nor the response can be used a second time.
        using var replay = await client.PostAsJsonAsync("/api/v1/auth/saml/redeem", new { ticket });
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        using var again = await PostAcsAsync(client, TestIdentityProvider.Encode(responseXml), relayState);
        Assert.Equal(HttpStatusCode.Unauthorized, again.StatusCode);
    }

    [Fact]
    public async Task Acs_RefusesEverythingThatIsNotAValidAssertion()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        using var idp = new TestIdentityProvider();
        // A subject no other test uses, so the check at the end cannot see another test's sign-in.
        const string email = "refused@example.test";

        // Not signed at all.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(WithoutSignature(idp.CreateSignedResponse(requestId, email))));

        // Signed, then changed: the digest no longer matches.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email).Replace(email, "tampered@example.test")));

        // Signed by a key the server does not pin.
        using (var other = TestIdentityProvider.WithAnotherKey())
            await RefusesAsync(client, tenant.OrganizationId, requestId =>
                TestIdentityProvider.Encode(other.CreateSignedResponse(requestId, email)));

        // Expired.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email, notOnOrAfter: DateTimeOffset.UtcNow.AddMinutes(-10))));

        // Addressed to another service provider.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email, audience: "https://other.example.test/saml")));

        // Issued by another identity provider.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email, issuer: "https://evil.example.test/saml")));

        // Does not answer this sign-in request (no unsolicited responses).
        await RefusesAsync(client, tenant.OrganizationId, _ =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse("_another-request", email)));

        // The subject confirmation answers another sign-in request.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email, subjectInResponseTo: "_another-request")));

        // The subject confirmation names another recipient.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email, recipient: "https://evil.example.test/acs")));

        // The provider reports a failure.
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email, status: "urn:oasis:names:tc:SAML:2.0:status:Requester")));

        // Two assertions, only one of them signed (signature wrapping).
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
        {
            var signed = idp.CreateSignedResponse(requestId, email);
            var start = signed.IndexOf("<saml:Assertion", StringComparison.Ordinal);
            var end = signed.IndexOf("</saml:Assertion>", StringComparison.Ordinal) + "</saml:Assertion>".Length;
            var assertion = signed[start..end].Replace(email, "wrapped@example.test").Replace("ID=\"_assertion-1\"", "ID=\"_assertion-2\"");
            return TestIdentityProvider.Encode(signed.Insert(end, assertion));
        });

        // Not base64, and an unknown relay state.
        await RefusesAsync(client, tenant.OrganizationId, _ => "%%%not-base64%%%");
        await RefusesAsync(client, tenant.OrganizationId, requestId =>
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email)), relayStateOverride: new string('a', 43));

        // Nothing was linked to a user.
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        Assert.Empty(await db.ExternalIdentities.Where(i => i.Provider == "Saml2" && i.Subject == email).ToListAsync());
    }

    [Fact]
    public async Task Redeem_AppliesTheOrganizationsOwnRules_AndNeedsATicket()
    {
        // Assert the ACS redirect itself; the default test client follows redirects.
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var tenant = await RegisterAsync(client);
        using var idp = new TestIdentityProvider();

        using var restricted = await UpdateSettingsAsync(client, tenant, new { allowedEmailDomains = "example.test" });
        Assert.Equal(HttpStatusCode.OK, restricted.StatusCode);

        // The assertion is valid, so the browser is sent back with a ticket...
        var (requestId, relayState) = await StartAsync(client, tenant.OrganizationId);
        using var acs = await PostAcsAsync(client,
            TestIdentityProvider.Encode(idp.CreateSignedResponse(requestId, email: "mallory@other.test")), relayState);
        Assert.Equal(HttpStatusCode.Found, acs.StatusCode);

        // ...but an e-mail domain outside the allow-list cannot join the organization.
        using var refused = await client.PostAsJsonAsync("/api/v1/auth/saml/redeem", new { ticket = TicketOf(acs) });
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);

        using var forged = await client.PostAsJsonAsync("/api/v1/auth/saml/redeem", new { ticket = new string('b', 43) });
        Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);

        // A missing relay state is a malformed request, not a failed sign-in.
        using var missing = await client.PostAsync("/api/v1/auth/saml/acs",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = "eA==" }));
        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
    }

    [Fact]
    public async Task Discover_OffersOnlyOrganizationsThatRequireSingleSignOn_ForTheDomain()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);
        await RegisterAsync(client);

        // Nothing is offered until an organization switches single sign-on on.
        var none = await client.GetFromJsonAsync<JsonElement>("/api/v1/auth/sso/discover?email=alice%40example.test");
        Assert.Empty(none.GetProperty("organizations").EnumerateArray());

        using (var enabled = await UpdateSettingsAsync(client, tenant, new { ssoRequired = true }))
            Assert.Equal(HttpStatusCode.OK, enabled.StatusCode);

        var found = await client.GetFromJsonAsync<JsonElement>("/api/v1/auth/sso/discover?email=alice%40example.test");
        var organization = Assert.Single(found.GetProperty("organizations").EnumerateArray());
        Assert.Equal(tenant.OrganizationId, organization.GetProperty("organizationId").GetGuid());
        Assert.Equal("SAML Test", organization.GetProperty("name").GetString());
        Assert.True(organization.GetProperty("saml").GetBoolean());
        Assert.True(organization.GetProperty("openIdConnect").GetBoolean());

        // The allow-list decides which addresses are offered the organization.
        using (var restricted = await UpdateSettingsAsync(client, tenant, new { ssoRequired = true, allowedEmailDomains = "example.test" }))
            Assert.Equal(HttpStatusCode.OK, restricted.StatusCode);
        var blocked = await client.GetFromJsonAsync<JsonElement>("/api/v1/auth/sso/discover?email=alice%40other.test");
        Assert.Empty(blocked.GetProperty("organizations").EnumerateArray());

        using var invalid = await client.GetAsync("/api/v1/auth/sso/discover?email=not-an-address");
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
    }

    [Fact]
    public async Task Password_IsRefused_WhenTheOrganizationRequiresSingleSignOn()
    {
        using var client = _factory.CreateClient();
        var tenant = await RegisterAsync(client);

        // The right password still works while single sign-on is optional.
        using (var allowed = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password = "correct-horse-123" }))
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);

        using (var enabled = await UpdateSettingsAsync(client, tenant, new { ssoRequired = true }))
            Assert.Equal(HttpStatusCode.OK, enabled.StatusCode);

        using var refused = await client.PostAsJsonAsync("/api/v1/auth/login", new { email = tenant.Email, password = "correct-horse-123" });
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }
}

/// <summary>SAML stays off, and answers "not configured", until every Saml:* value is set.</summary>
public sealed class SamlUnconfiguredTests
{
    [Fact]
    public async Task Saml_IsOffUntilItIsConfigured()
    {
        using var factory = new BecettiApiFactory();
        using var client = factory.CreateClient();
        var email = $"owner-{Guid.NewGuid():N}@example.test";
        var register = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            email,
            password = "correct-horse-123",
            organizationName = "No SAML"
        });
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        var token = (await register.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/organizations");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var organizations = await client.SendAsync(request);
        var organizationId = (await organizations.Content.ReadFromJsonAsync<JsonElement>())[0].GetProperty("id").GetGuid();

        using var metadata = await client.GetAsync("/api/v1/auth/saml/metadata");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, metadata.StatusCode);
        using var start = await client.GetAsync($"/api/v1/auth/saml/start?organizationId={organizationId}");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, start.StatusCode);
        using var acs = await client.PostAsync("/api/v1/auth/saml/acs",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = "eA==", ["RelayState"] = "x" }));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, acs.StatusCode);
    }
}
