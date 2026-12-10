using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

public sealed class SamlStartResult
{
    public int StatusCode { get; init; }
    public string? Error { get; init; }
    public SamlStartResponse? Response { get; init; }
}

public sealed class SamlAcsResult
{
    public int StatusCode { get; init; }
    public string? Error { get; init; }

    /// <summary>One-time ticket the console exchanges for this API's tokens.</summary>
    public string? Ticket { get; init; }

    /// <summary>Where the browser is sent with the ticket (always on the console's own origin).</summary>
    public string? ReturnUrl { get; init; }
}

/// <summary>
/// SAML 2.0 service provider. The flow is SP-initiated: <c>start</c> sends the browser to the
/// identity provider with a deflated AuthnRequest (HTTP-Redirect binding), the provider posts its
/// response back to the assertion consumer service (HTTP-POST binding), and the console exchanges
/// the one-time ticket that comes back for this API's own tokens.
///
/// What is checked before an identity is accepted:
///  * the response answers the sign-in request this server started (InResponseTo, one-time state);
///  * the provider reports success and the response is addressed to this service;
///  * the response carries exactly one assertion, it is a direct child of the response, and its
///    enveloped signature covers that assertion's ID and verifies with the pinned provider
///    certificate (RSA with SHA-256, SHA-384 or SHA-512);
///  * the assertion's issuer, audience, time window and bearer subject confirmation all match.
///
/// The provider is fixed by server configuration (Saml:*). Nothing here is enabled until
/// Saml:EntityId, Saml:IdpEntityId, Saml:IdpSsoUrl, Saml:AssertionConsumerServiceUrl and
/// Saml:IdpCertificate are all set.
/// </summary>
public sealed class SamlService
{
    public const string ProviderName = "Saml2";

    private const string RequestPurpose = "SamlRequest";
    private const string TicketPurpose = "SamlTicket";
    private const string NsProtocol = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string NsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string NsSignature = "http://www.w3.org/2000/09/xmldsig#";
    private const string StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
    private const string BearerMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    private const string NameIdEmail = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    private const string PostBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

    private const int MaxResponseLength = 512 * 1024;

    private static readonly TimeSpan RequestLifetime = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan TicketLifetime = TimeSpan.FromMinutes(2);

    private static readonly string[] AllowedSignatureMethods =
    {
        SignedXml.XmlDsigRSASHA256Url,
        SignedXml.XmlDsigRSASHA384Url,
        SignedXml.XmlDsigRSASHA512Url
    };

    private static readonly string[] AllowedDigestMethods =
    {
        SignedXml.XmlDsigSHA256Url,
        SignedXml.XmlDsigSHA384Url,
        SignedXml.XmlDsigSHA512Url
    };

    private static readonly string[] AllowedTransforms =
    {
        SignedXml.XmlDsigEnvelopedSignatureTransformUrl,
        SignedXml.XmlDsigExcC14NTransformUrl,
        SignedXml.XmlDsigExcC14NWithCommentsTransformUrl,
        SignedXml.XmlDsigC14NTransformUrl,
        SignedXml.XmlDsigC14NWithCommentsTransformUrl
    };

    private static readonly string[] EmailAttributeNames =
    {
        "email",
        "mail",
        "emailAddress",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
        "http://schemas.microsoft.com/identity/claims/emailaddress"
    };

    private readonly AppDbContext _db;
    private readonly SsoService _sso;
    private readonly IConfiguration _configuration;
    private readonly X509Certificate2? _idpCertificate;

    public SamlService(AppDbContext db, SsoService sso, IConfiguration configuration)
    {
        _db = db;
        _sso = sso;
        _configuration = configuration;
        _idpCertificate = LoadCertificate(configuration["Saml:IdpCertificate"]);
    }

    public string? EntityId => _configuration["Saml:EntityId"];
    public string? IdpEntityId => _configuration["Saml:IdpEntityId"];
    public string? IdpSsoUrl => _configuration["Saml:IdpSsoUrl"];
    public string? AcsUrl => _configuration["Saml:AssertionConsumerServiceUrl"];

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(EntityId) &&
        !string.IsNullOrWhiteSpace(IdpEntityId) &&
        !string.IsNullOrWhiteSpace(IdpSsoUrl) &&
        !string.IsNullOrWhiteSpace(AcsUrl) &&
        _idpCertificate is not null;

    private int ClockSkewSeconds =>
        int.TryParse(_configuration["Saml:ClockSkewSeconds"], out var seconds) && seconds >= 0 && seconds <= 600
            ? seconds
            : 60;

    /// <summary>Service provider metadata for the identity provider's configuration.</summary>
    public string? Metadata()
    {
        if (!IsConfigured)
            return null;

        return $"""
        <?xml version="1.0" encoding="utf-8"?>
        <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="{NsSignature}" entityID="{Escape(EntityId!)}">
          <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{NsProtocol}">
            <md:NameIDFormat>{NameIdEmail}</md:NameIDFormat>
            <md:AssertionConsumerService Binding="{PostBinding}" Location="{Escape(AcsUrl!)}" index="0" isDefault="true" />
          </md:SPSSODescriptor>
        </md:EntityDescriptor>
        """;
    }

    /// <summary>
    /// Starts a sign-in: stores the request (one-time, ten minutes) and returns the URL of the
    /// identity provider that carries the deflated AuthnRequest and the opaque relay state.
    /// </summary>
    public async Task<SamlStartResult> StartAsync(Guid organizationId, string? returnUrl, CancellationToken ct)
    {
        if (!IsConfigured)
            return new SamlStartResult
            {
                StatusCode = StatusCodes.Status503ServiceUnavailable,
                Error = "SAML single sign-on is not configured on this server (Saml:EntityId, Saml:IdpEntityId, Saml:IdpSsoUrl, Saml:AssertionConsumerServiceUrl, Saml:IdpCertificate)."
            };

        var destination = ResolveReturnUrl(returnUrl);
        if (destination is null)
            return new SamlStartResult
            {
                StatusCode = StatusCodes.Status400BadRequest,
                Error = "The return URL must be on the console's own origin (Public:BaseUrl)."
            };

        var organization = await _db.Organizations.AsNoTracking().FirstOrDefaultAsync(o => o.Id == organizationId, ct);
        if (organization is null)
            return new SamlStartResult { StatusCode = StatusCodes.Status404NotFound, Error = "Organization not found." };

        // The browser must never be sent anywhere but the provider this server is configured for.
        if (!Uri.TryCreate(IdpSsoUrl, UriKind.Absolute, out var idpUri) ||
            (idpUri.Scheme != Uri.UriSchemeHttps && idpUri.Scheme != Uri.UriSchemeHttp))
            return new SamlStartResult
            {
                StatusCode = StatusCodes.Status503ServiceUnavailable,
                Error = "Saml:IdpSsoUrl must be an absolute http or https URL."
            };

        var now = DateTimeOffset.UtcNow;
        // xs:ID must start with a letter or an underscore.
        var requestId = "_" + Base64Url(RandomNumberGenerator.GetBytes(24));
        var request = $"""
        <samlp:AuthnRequest xmlns:samlp="{NsProtocol}" xmlns:saml="{NsAssertion}" ID="{requestId}" Version="2.0" IssueInstant="{Instant(now)}" Destination="{Escape(IdpSsoUrl!)}" AssertionConsumerServiceURL="{Escape(AcsUrl!)}" ProtocolBinding="{PostBinding}">
          <saml:Issuer>{Escape(EntityId!)}</saml:Issuer>
          <samlp:NameIDPolicy Format="{NameIdEmail}" AllowCreate="true" />
        </samlp:AuthnRequest>
        """;

        var relayState = Base64Url(RandomNumberGenerator.GetBytes(32));
        _db.UserTokens.Add(new UserToken
        {
            Purpose = RequestPurpose,
            TokenHash = TokenService.HashToken(relayState),
            // No secret is stored here: the relay state itself is the secret and only its hash is kept.
            Payload = JsonSerializer.Serialize(new { requestId, organizationId, returnUrl = destination.ToString() }),
            ExpiresAt = now.Add(RequestLifetime)
        });
        await _db.SaveChangesAsync(ct);

        var separator = IdpSsoUrl!.Contains('?') ? "&" : "?";
        var redirectUrl = IdpSsoUrl + separator +
                          "SAMLRequest=" + Uri.EscapeDataString(Convert.ToBase64String(Deflate(Encoding.UTF8.GetBytes(request)))) +
                          "&RelayState=" + Uri.EscapeDataString(relayState);

        return new SamlStartResult
        {
            StatusCode = StatusCodes.Status200OK,
            Response = new SamlStartResponse { RedirectUrl = redirectUrl, RelayState = relayState }
        };
    }

    /// <summary>
    /// The assertion consumer service: validates the posted response against the sign-in request
    /// that is found through the relay state, and answers with a one-time ticket. The identity is
    /// linked to a user only when the ticket is redeemed.
    /// </summary>
    public async Task<SamlAcsResult> CompleteAsync(string? samlResponse, string? relayState, CancellationToken ct)
    {
        if (!IsConfigured)
            return new SamlAcsResult
            {
                StatusCode = StatusCodes.Status503ServiceUnavailable,
                Error = "SAML single sign-on is not configured on this server."
            };
        if (string.IsNullOrWhiteSpace(samlResponse) || string.IsNullOrWhiteSpace(relayState))
            return new SamlAcsResult
            {
                StatusCode = StatusCodes.Status400BadRequest,
                Error = "SAMLResponse and RelayState are required."
            };
        if (samlResponse.Length > MaxResponseLength)
            return new SamlAcsResult
            {
                StatusCode = StatusCodes.Status400BadRequest,
                Error = "The SAML response is too large."
            };

        var stored = await _db.UserTokens.FirstOrDefaultAsync(
            t => t.TokenHash == TokenService.HashToken(relayState.Trim()) && t.Purpose == RequestPurpose, ct);
        if (stored is null || stored.ConsumedAt is not null || stored.ExpiresAt <= DateTimeOffset.UtcNow || stored.Payload is null)
            return new SamlAcsResult
            {
                StatusCode = StatusCodes.Status401Unauthorized,
                Error = "The sign-in request is invalid or has expired."
            };

        // One-time use, whatever happens next.
        stored.ConsumedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        string requestId;
        string returnUrl;
        Guid organizationId;
        try
        {
            using var payload = JsonDocument.Parse(stored.Payload);
            var root = payload.RootElement;
            requestId = root.GetProperty("requestId").GetString() ?? string.Empty;
            returnUrl = root.GetProperty("returnUrl").GetString() ?? string.Empty;
            organizationId = root.GetProperty("organizationId").GetGuid();
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or FormatException or InvalidOperationException)
        {
            return new SamlAcsResult
            {
                StatusCode = StatusCodes.Status401Unauthorized,
                Error = "The sign-in request could not be read."
            };
        }

        SamlAssertion assertion;
        try
        {
            assertion = ReadAndVerify(samlResponse, requestId);
        }
        catch (SamlValidationException ex)
        {
            return new SamlAcsResult
            {
                StatusCode = StatusCodes.Status401Unauthorized,
                Error = "The SAML response is not valid: " + ex.Message
            };
        }

        var ticket = Base64Url(RandomNumberGenerator.GetBytes(32));
        _db.UserTokens.Add(new UserToken
        {
            Purpose = TicketPurpose,
            TokenHash = TokenService.HashToken(ticket),
            // The subject and e-mail the provider signed; no secret.
            Payload = JsonSerializer.Serialize(new { subject = assertion.Subject, email = assertion.Email, organizationId }),
            ExpiresAt = DateTimeOffset.UtcNow.Add(TicketLifetime)
        });
        await _db.SaveChangesAsync(ct);

        return new SamlAcsResult { StatusCode = StatusCodes.Status200OK, Ticket = ticket, ReturnUrl = returnUrl };
    }

    /// <summary>
    /// Exchanges the one-time ticket for this API's tokens. The organization's own rules (allowed
    /// e-mail domains, membership, automatic provisioning) are applied here, by the same code that
    /// signs in an OpenID Connect user.
    /// </summary>
    public async Task<SsoLoginResult> RedeemTicketAsync(string? ticket, string? remoteIp, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(ticket))
            return new SsoLoginResult { StatusCode = StatusCodes.Status400BadRequest, Error = "The ticket is required." };

        var stored = await _db.UserTokens.FirstOrDefaultAsync(
            t => t.TokenHash == TokenService.HashToken(ticket.Trim()) && t.Purpose == TicketPurpose, ct);
        if (stored is null || stored.ConsumedAt is not null || stored.ExpiresAt <= DateTimeOffset.UtcNow || stored.Payload is null)
            return new SsoLoginResult
            {
                StatusCode = StatusCodes.Status401Unauthorized,
                Error = "The sign-in ticket is invalid or has expired."
            };

        // One-time use, whatever happens next.
        stored.ConsumedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        string subject;
        string email;
        Guid organizationId;
        try
        {
            using var payload = JsonDocument.Parse(stored.Payload);
            var root = payload.RootElement;
            subject = root.GetProperty("subject").GetString() ?? string.Empty;
            email = root.GetProperty("email").GetString() ?? string.Empty;
            organizationId = root.GetProperty("organizationId").GetGuid();
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or FormatException or InvalidOperationException)
        {
            return new SsoLoginResult
            {
                StatusCode = StatusCodes.Status401Unauthorized,
                Error = "The sign-in ticket could not be read."
            };
        }
        if (subject.Length == 0 || email.Length == 0)
            return new SsoLoginResult
            {
                StatusCode = StatusCodes.Status401Unauthorized,
                Error = "The sign-in ticket could not be read."
            };

        var autoProvision = string.Equals(
            _configuration["Saml:AutoProvision"] ?? _configuration["Sso:AutoProvision"],
            "true",
            StringComparison.OrdinalIgnoreCase);

        return await _sso.SignInExternalAsync(ProviderName, subject, email, organizationId, autoProvision, remoteIp, ct);
    }

    // ------------------------------- response validation -------------------------------

    private SamlAssertion ReadAndVerify(string samlResponse, string expectedRequestId)
    {
        byte[] xml;
        try
        {
            xml = Convert.FromBase64String(samlResponse.Trim());
        }
        catch (FormatException)
        {
            throw new SamlValidationException("The response is not base64.");
        }

        // DTDs are refused (no entity expansion, no external entities); nothing is resolved.
        var document = new XmlDocument { PreserveWhitespace = true };
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(xml), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            });
            document.Load(reader);
        }
        catch (XmlException)
        {
            throw new SamlValidationException("The response is not well-formed XML.");
        }

        // .NET resolves a signature reference by looking for the element that carries the
        // identifier, so identifiers must be spelled the SAML way ("ID") and be unique: two
        // elements sharing one identifier would let a signed assertion hide behind an unsigned
        // one (signature wrapping).
        var nonStandard = document.SelectNodes("//*[@Id or @id]");
        if (nonStandard is not null && nonStandard.Count > 0)
            throw new SamlValidationException("The response uses a non-standard identifier attribute.");

        var identified = document.SelectNodes("//*[@ID]");
        if (identified is null || identified.Count == 0)
            throw new SamlValidationException("The response carries no identified assertion.");
        var identifiers = new HashSet<string>(StringComparer.Ordinal);
        foreach (XmlNode node in identified)
        {
            var identifier = (node as XmlElement)?.GetAttribute("ID") ?? string.Empty;
            if (identifier.Length == 0 || !identifiers.Add(identifier))
                throw new SamlValidationException("The response reuses an element identifier.");
        }

        var namespaces = new XmlNamespaceManager(document.NameTable);
        namespaces.AddNamespace("samlp", NsProtocol);
        namespaces.AddNamespace("saml", NsAssertion);
        namespaces.AddNamespace("ds", NsSignature);

        var response = document.DocumentElement;
        if (response is null || response.LocalName != "Response" || response.NamespaceURI != NsProtocol)
            throw new SamlValidationException("The response element is missing.");

        // SP-initiated only: an unsolicited response (no InResponseTo) is never accepted.
        if (response.GetAttribute("InResponseTo") != expectedRequestId)
            throw new SamlValidationException("The response does not answer the sign-in request.");

        var destination = response.GetAttribute("Destination");
        if (destination.Length > 0 && !SameLocation(destination, AcsUrl!))
            throw new SamlValidationException("The response was sent to another destination.");

        var status = response.SelectSingleNode("samlp:Status/samlp:StatusCode", namespaces) as XmlElement;
        if (status is null || status.GetAttribute("Value") != StatusSuccess)
            throw new SamlValidationException("The identity provider did not report success.");

        // Exactly one assertion, and it is the response's own child (never one hidden in an extension).
        var assertions = response.SelectNodes("saml:Assertion", namespaces);
        if (assertions is null || assertions.Count != 1 || assertions[0] is not XmlElement assertion)
            throw new SamlValidationException("The response must carry exactly one assertion.");

        var issuer = assertion.SelectSingleNode("saml:Issuer", namespaces)?.InnerText.Trim();
        if (!string.Equals(issuer, IdpEntityId, StringComparison.Ordinal))
            throw new SamlValidationException("The assertion was issued by another identity provider.");

        VerifySignature(document, assertion, namespaces);

        var now = DateTimeOffset.UtcNow;
        var skew = TimeSpan.FromSeconds(ClockSkewSeconds);

        var conditions = assertion.SelectSingleNode("saml:Conditions", namespaces) as XmlElement;
        if (conditions is null)
            throw new SamlValidationException("The assertion has no conditions.");
        var notBefore = ReadInstant(conditions.GetAttribute("NotBefore"));
        if (notBefore is not null && now.Add(skew) < notBefore.Value)
            throw new SamlValidationException("The assertion is not valid yet.");
        var notOnOrAfter = ReadInstant(conditions.GetAttribute("NotOnOrAfter"));
        if (notOnOrAfter is not null && now.Subtract(skew) >= notOnOrAfter.Value)
            throw new SamlValidationException("The assertion has expired.");

        var audiences = conditions.SelectNodes("saml:AudienceRestriction/saml:Audience", namespaces);
        if (audiences is null || audiences.Count == 0 || !audiences.Cast<XmlNode>().Any(a => a.InnerText.Trim() == EntityId))
            throw new SamlValidationException("The assertion is not addressed to this service provider.");

        var confirmation = assertion.SelectSingleNode(
            $"saml:Subject/saml:SubjectConfirmation[@Method='{BearerMethod}']/saml:SubjectConfirmationData", namespaces) as XmlElement;
        if (confirmation is null)
            throw new SamlValidationException("The assertion has no bearer subject confirmation.");
        var confirmationExpiry = ReadInstant(confirmation.GetAttribute("NotOnOrAfter"));
        if (confirmationExpiry is null || now.Subtract(skew) >= confirmationExpiry.Value)
            throw new SamlValidationException("The subject confirmation has expired.");
        var confirmationRequest = confirmation.GetAttribute("InResponseTo");
        if (confirmationRequest.Length > 0 && confirmationRequest != expectedRequestId)
            throw new SamlValidationException("The subject confirmation answers another sign-in request.");
        var recipient = confirmation.GetAttribute("Recipient");
        if (recipient.Length > 0 && !SameLocation(recipient, AcsUrl!))
            throw new SamlValidationException("The subject confirmation names another recipient.");

        var nameId = assertion.SelectSingleNode("saml:Subject/saml:NameID", namespaces)?.InnerText.Trim();
        if (string.IsNullOrEmpty(nameId))
            throw new SamlValidationException("The assertion has no NameID.");

        var email = (FindAttribute(assertion, namespaces, EmailAttributeNames) ?? nameId).Trim().ToLowerInvariant();
        if (!email.Contains('@'))
            throw new SamlValidationException("The identity provider did not return an e-mail address.");

        return new SamlAssertion(nameId, email);
    }

    /// <summary>
    /// The assertion must carry an enveloped signature that covers the assertion itself: one
    /// reference, to the assertion's ID, with the enveloped-signature transform and nothing else
    /// that changes what is signed, verified with the pinned provider certificate. A response
    /// signature alone is not accepted.
    /// </summary>
    private void VerifySignature(XmlDocument document, XmlElement assertion, XmlNamespaceManager namespaces)
    {
        var assertionId = assertion.GetAttribute("ID");
        if (assertionId.Length == 0)
            throw new SamlValidationException("The assertion is not identified.");

        var signature = assertion.SelectSingleNode("ds:Signature", namespaces) as XmlElement;
        if (signature is null)
            throw new SamlValidationException("The assertion is not signed.");

        SignedXml signedXml;
        try
        {
            signedXml = new SignedXml(document);
            signedXml.LoadXml(signature);
        }
        catch (Exception ex) when (ex is CryptographicException or XmlException or ArgumentException)
        {
            throw new SamlValidationException("The signature element is malformed.");
        }

        if (!AllowedSignatureMethods.Contains(signedXml.SignatureMethod ?? string.Empty, StringComparer.Ordinal))
            throw new SamlValidationException("The signature algorithm is not accepted.");

        var signedInfo = signedXml.SignedInfo;
        if (signedInfo is null)
            throw new SamlValidationException("The signature element is malformed.");
        var references = signedInfo.References;
        var reference = references.Count == 1 ? references[0] as Reference : null;
        if (reference is null || reference.Uri != "#" + assertionId)
            throw new SamlValidationException("The signature does not cover the assertion.");

        if (!AllowedDigestMethods.Contains(reference.DigestMethod ?? string.Empty, StringComparer.Ordinal))
            throw new SamlValidationException("The digest algorithm is not accepted.");

        var transforms = new List<string>();
        foreach (Transform transform in reference.TransformChain)
            transforms.Add(transform.Algorithm ?? string.Empty);
        if (!transforms.Contains(SignedXml.XmlDsigEnvelopedSignatureTransformUrl, StringComparer.Ordinal) ||
            transforms.Any(algorithm => !AllowedTransforms.Contains(algorithm, StringComparer.Ordinal)))
            throw new SamlValidationException("The signature transforms are not accepted.");

        // The element .NET will resolve the reference to must be the assertion itself.
        if (!ReferenceEquals(signedXml.GetIdElement(document, assertionId), assertion))
            throw new SamlValidationException("The signature does not cover the assertion.");

        bool valid;
        try
        {
            valid = signedXml.CheckSignature(_idpCertificate!, verifySignatureOnly: true);
        }
        catch (Exception ex) when (ex is CryptographicException or XmlException or ArgumentException)
        {
            valid = false;
        }
        if (!valid)
            throw new SamlValidationException("The signature is not valid.");
    }

    private static string? FindAttribute(XmlElement assertion, XmlNamespaceManager namespaces, string[] names)
    {
        var attributes = assertion.SelectNodes("saml:AttributeStatement/saml:Attribute", namespaces);
        if (attributes is null)
            return null;

        foreach (XmlNode node in attributes)
        {
            if (node is not XmlElement attribute || !names.Contains(attribute.GetAttribute("Name"), StringComparer.OrdinalIgnoreCase))
                continue;
            var value = attribute.SelectSingleNode("saml:AttributeValue", namespaces)?.InnerText.Trim();
            if (!string.IsNullOrEmpty(value))
                return value;
        }
        return null;
    }

    // ------------------------------- helpers -------------------------------

    /// <summary>
    /// The console page the browser returns to. Only the console's own origin (Public:BaseUrl) is
    /// accepted, so a ticket can never be sent to another site.
    /// </summary>
    private Uri? ResolveReturnUrl(string? returnUrl)
    {
        var baseUrl = _configuration["Public:BaseUrl"];
        if (string.IsNullOrWhiteSpace(baseUrl) || !Uri.TryCreate(baseUrl.TrimEnd('/') + "/", UriKind.Absolute, out var origin))
            return null;
        if (string.IsNullOrWhiteSpace(returnUrl))
            return origin;
        if (!Uri.TryCreate(returnUrl, UriKind.Absolute, out var candidate) ||
            !string.Equals(candidate.Scheme, origin.Scheme, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(candidate.Host, origin.Host, StringComparison.OrdinalIgnoreCase) ||
            candidate.Port != origin.Port)
            return null;
        return candidate;
    }

    private static X509Certificate2? LoadCertificate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        try
        {
            var text = value.Trim();
            return text.Contains("-----BEGIN", StringComparison.Ordinal)
                ? X509Certificate2.CreateFromPem(text)
                : new X509Certificate2(Convert.FromBase64String(text));
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return null;
        }
    }

    private static byte[] Deflate(byte[] data)
    {
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
            deflate.Write(data, 0, data.Length);
        return output.ToArray();
    }

    private static DateTimeOffset? ReadInstant(string? value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var instant)
            ? instant
            : null;

    private static bool SameLocation(string left, string right) =>
        Uri.TryCreate(left, UriKind.Absolute, out var a) &&
        Uri.TryCreate(right, UriKind.Absolute, out var b) &&
        string.Equals(a.Scheme, b.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase) &&
        a.Port == b.Port &&
        string.Equals(a.AbsolutePath.TrimEnd('/'), b.AbsolutePath.TrimEnd('/'), StringComparison.Ordinal);

    private static string Instant(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static string Escape(string value) =>
        value.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;").Replace("'", "&apos;");

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed record SamlAssertion(string Subject, string Email);

    private sealed class SamlValidationException : Exception
    {
        public SamlValidationException(string message) : base(message)
        {
        }
    }
}
