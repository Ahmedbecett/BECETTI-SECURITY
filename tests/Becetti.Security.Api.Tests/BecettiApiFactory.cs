using System.Net;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Becetti.Security.Api.Tests;

/// <summary>
/// Captures every request the connector service sends and answers with a configurable status.
/// Nothing in the test suite talks to a real SIEM, webhook site or syslog collector.
/// </summary>
public sealed class RecordingHandler : HttpMessageHandler
{
    private readonly List<CapturedRequest> _requests = new();

    public Func<CapturedRequest, HttpResponseMessage> Responder { get; set; } =
        _ => new HttpResponseMessage(HttpStatusCode.OK);

    public IReadOnlyList<CapturedRequest> Requests
    {
        get
        {
            lock (_requests)
                return _requests.ToList();
        }
    }

    public void Clear()
    {
        lock (_requests)
            _requests.Clear();
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(", ", h.Value), StringComparer.OrdinalIgnoreCase);
        var captured = new CapturedRequest(request.Method.Method, request.RequestUri?.ToString() ?? string.Empty, headers, body);

        lock (_requests)
            _requests.Add(captured);

        return Responder(captured);
    }
}

public sealed record CapturedRequest(string Method, string Uri, IReadOnlyDictionary<string, string> Headers, string Body);

/// <summary>
/// Captures account e-mail (password reset, address verification) instead of sending it. The
/// tests read the link from the captured body.
/// </summary>
public sealed class FakeEmailSender : IEmailSender
{
    private readonly List<(string To, string Subject, string Body)> _sent = new();

    public bool IsConfigured { get; set; } = true;

    public IReadOnlyList<(string To, string Subject, string Body)> Sent
    {
        get
        {
            lock (_sent)
                return _sent.ToList();
        }
    }

    public void Clear()
    {
        lock (_sent)
            _sent.Clear();
    }

    public Task<bool> SendAsync(string to, string subject, string body, CancellationToken ct)
    {
        lock (_sent)
            _sent.Add((to, subject, body));
        return Task.FromResult(true);
    }
}

/// <summary>
/// Integration-test host: swaps PostgreSQL for a shared in-memory SQLite
/// database and supplies test configuration (no real secrets).
/// </summary>
public class BecettiApiFactory : WebApplicationFactory<Program>, IDisposable
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");

    // Test signing key, shared by every reader of Jwt:SigningKey below (env var,
    // ConfigureAppConfiguration and the assertion that both ended up in sync).
    private const string TestSigningKey = "test-signing-key-that-is-long-enough-1234567890";

    // Throw-away ECDSA P-256 key pair generated for this test suite only. It signs remote
    // commands inside the test host; it protects nothing and is not used anywhere else.
    private const string TestCommandSigningKey =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg8KOuLWTozyUQoNwpU2hzSPctYxN+jLHbeqWNyyenmU+hRANCAAQJGLly9rLa1Qt+ddjk5nmVnEJKMk4hrxVDhkruN/8heGFUZkyBGidGXePZOlASl+iw9RacBMg9rN3CcPbc0BDI";

    // 32 bytes ("test-master-key-32-bytes-long!!!") - encrypts connector secrets in the test host.
    private const string TestMasterKey = "dGVzdC1tYXN0ZXIta2V5LTMyLWJ5dGVzLWxvbmchISE=";

    /// <summary>Every HTTP request the connector service made during the test.</summary>
    public RecordingHandler ConnectorHandler { get; } = new();

    /// <summary>Every HTTP request the cloud posture checks made (Microsoft 365, AWS, GitHub).</summary>
    public RecordingHandler CloudHandler { get; } = new();

    /// <summary>Every HTTP request made to the single sign-on identity provider.</summary>
    public RecordingHandler SsoHandler { get; } = new();

    /// <summary>Account e-mail captured instead of sent.</summary>
    public FakeEmailSender Email { get; } = new();

    public BecettiApiFactory()
    {
        _connection.Open();

        // Program.cs reads Jwt:SigningKey and ConnectionStrings:Postgres into plain local
        // variables at the very top of its top-level statements - BEFORE WebApplicationBuilder.Build()
        // runs. WebApplicationFactory's ConfigureWebHost/ConfigureAppConfiguration callbacks below are
        // only merged into the configuration pipeline when Build() itself executes, so they are
        // invisible to those early reads. The result: TokenService (resolved from DI at request time,
        // after Build() has finished) signs JWTs with the test key from ConfigureAppConfiguration, but
        // AddJwtBearer's TokenValidationParameters.IssuerSigningKey - captured from that early read -
        // still holds appsettings.json's placeholder key. Every signature check then fails and every
        // authenticated endpoint returns 401, regardless of how valid the token looks.
        //
        // Environment variables are read synchronously by WebApplication.CreateBuilder(args) itself,
        // before any of Program.cs's own code runs, so setting them here (using the app's documented
        // double-underscore convention, e.g. Jwt__SigningKey) is visible to those early reads too.
        Environment.SetEnvironmentVariable("ConnectionStrings__Postgres", "Host=localhost;Database=unused-in-tests");
        Environment.SetEnvironmentVariable("Jwt__SigningKey", TestSigningKey);
        Environment.SetEnvironmentVariable("Jwt__Issuer", "becetti-security-api");
        Environment.SetEnvironmentVariable("Jwt__Audience", "becetti-security-app");
        Environment.SetEnvironmentVariable("VirusTotal__ApiKey", string.Empty);
        Environment.SetEnvironmentVariable("CommandSigning__Pkcs8PrivateKeyBase64", TestCommandSigningKey);
        Environment.SetEnvironmentVariable("MasterKey__Base64", TestMasterKey);
        // The whole suite shares one client IP, so the production per-minute limits would
        // otherwise reject the later tests with 429 for no reason other than test ordering.
        Environment.SetEnvironmentVariable("RateLimits__AuthPerMinute", "1000000");
        Environment.SetEnvironmentVariable("RateLimits__ApiPerMinute", "1000000");
        Environment.SetEnvironmentVariable("RateLimits__AgentPerMinute", "1000000");
        Environment.SetEnvironmentVariable("RateLimits__EnrollPerMinute", "1000000");
        // Identity provider used by the single sign-on tests: a stub served by SsoHandler.
        Environment.SetEnvironmentVariable("Sso__Authority", "https://idp.example.test");
        Environment.SetEnvironmentVariable("Sso__ClientId", "becetti-test-client");
        Environment.SetEnvironmentVariable("Sso__ClientSecret", "test-client-secret");
        Environment.SetEnvironmentVariable("Sso__AutoProvision", "true");
        Environment.SetEnvironmentVariable("Public__BaseUrl", "https://console.example.test");
    }

    protected override void ConfigureWebHost(Microsoft.AspNetCore.Hosting.IWebHostBuilder builder)
    {
        // Kept in addition to the environment variables above for anything that reads
        // configuration lazily through IConfiguration/IOptions after the host is built.
        builder.ConfigureAppConfiguration((context, config) =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:Postgres"] = "Host=localhost;Database=unused-in-tests",
                ["Jwt:SigningKey"] = TestSigningKey,
                ["Jwt:Issuer"] = "becetti-security-api",
                ["Jwt:Audience"] = "becetti-security-app",
                ["VirusTotal:ApiKey"] = string.Empty,
                ["CommandSigning:Pkcs8PrivateKeyBase64"] = TestCommandSigningKey,
                ["MasterKey:Base64"] = TestMasterKey,
                ["RateLimits:AuthPerMinute"] = "1000000",
                ["RateLimits:ApiPerMinute"] = "1000000",
                ["RateLimits:AgentPerMinute"] = "1000000",
                ["RateLimits:EnrollPerMinute"] = "1000000",
                ["Sso:Authority"] = "https://idp.example.test",
                ["Sso:ClientId"] = "becetti-test-client",
                ["Sso:ClientSecret"] = "test-client-secret",
                ["Sso:AutoProvision"] = "true",
                ["Public:BaseUrl"] = "https://console.example.test"
            });
        });

        builder.ConfigureServices(services =>
        {
            // Removing only AppDbContext leaves Program.cs's UseNpgsql(...) options/provider
            // configuration registered, so EF Core would see two providers (Npgsql + Sqlite)
            // for the same context and throw at startup. Remove every registration AddDbContext
            // created (the context itself and its options) first.
            //
            // Note: EF Core 9+ also registers IDbContextOptionsConfiguration<TContext>, which
            // would need removing too on that version. This project pins EF Core 8.0.*, where
            // that interface does not exist yet, so it is intentionally not referenced here.
            services.RemoveAll<AppDbContext>();
            services.RemoveAll<DbContextOptions<AppDbContext>>();
            services.RemoveAll<DbContextOptions>();

            services.AddDbContext<AppDbContext>(options =>
            {
                options.UseSqlite(_connection);
            });

            // Background workers are driven explicitly by the tests (ProcessPendingAsync,
            // RunOnceAsync) so that nothing happens on a timer while a test is asserting.
            services.RemoveAll<IHostedService>();

            // Outbound connectors deliver through this handler instead of the network.
            services.AddSingleton(ConnectorHandler);
            services.AddHttpClient<ConnectorService>()
                .ConfigurePrimaryHttpMessageHandler(provider => provider.GetRequiredService<RecordingHandler>());

            // Cloud posture checks and the identity provider are stubbed the same way.
            services.AddHttpClient("cloud").ConfigurePrimaryHttpMessageHandler(() => CloudHandler);
            services.AddHttpClient("sso").ConfigurePrimaryHttpMessageHandler(() => SsoHandler);
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(Email);
        });
    }

    public new void Dispose()
    {
        _connection.Dispose();
        base.Dispose();
    }
}

/// <summary>
/// The same test host with no identity provider configured (Sso:Authority and Sso:ClientId are
/// empty), so that what the API refuses in that case can be checked.
/// </summary>
public sealed class BecettiApiFactoryWithoutSso : BecettiApiFactory
{
    protected override void ConfigureWebHost(Microsoft.AspNetCore.Hosting.IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Sso:Authority"] = string.Empty,
            ["Sso:ClientId"] = string.Empty,
            ["Sso:ClientSecret"] = string.Empty
        }));
    }
}

/// <summary>
/// The same test host with Stripe keys, a metrics scrape key and a recording handler for the
/// billing provider, so the billing and metrics routes can be exercised without any network
/// access. Nothing here talks to Stripe: the webhook signatures are computed by the tests with
/// the test webhook secret and the provider answers through the handler.
/// </summary>
public sealed class BecettiApiFactoryWithBilling : BecettiApiFactory
{
    public const string WebhookSecret = "whsec_test_secret";
    public const string MetricsKey = "metrics-test-key";

    /// <summary>Every HTTP request the billing service made to Stripe.</summary>
    public RecordingHandler StripeHandler { get; } = new();

    protected override void ConfigureWebHost(Microsoft.AspNetCore.Hosting.IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Stripe:SecretKey"] = "sk_test_fake",
            ["Stripe:WebhookSecret"] = WebhookSecret,
            ["Stripe:PriceId"] = "price_test_seat",
            ["Metrics:ApiKey"] = MetricsKey,
            ["Billing:AllowManualSubscription"] = "true"
        }));

        builder.ConfigureServices(services =>
            services.AddHttpClient("stripe").ConfigurePrimaryHttpMessageHandler(() => StripeHandler));
    }
}
