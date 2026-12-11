using System.Diagnostics;
using System.Net;
using System.Text;
using Becetti.Security.Api.Auth;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using OpenTelemetry.Exporter;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

// Rate-limit sizes (requests per minute, per client IP). Overridable through configuration so a
// load test or an integration-test host is not throttled by the production defaults.
static int Limit(IConfiguration configuration, string key, int fallback) =>
    int.TryParse(configuration[key], out var value) && value > 0 ? value : fallback;

// ---------- Configuration ----------
// Secrets come from environment variables / secret manager, never from the repo:
//   ConnectionStrings__Postgres, Jwt__SigningKey, VirusTotal__ApiKey, AdminSeed__*,
//   CommandSigning__Pkcs8PrivateKeyBase64, MasterKey__Base64
var connectionString = builder.Configuration.GetConnectionString("Postgres");
if (string.IsNullOrWhiteSpace(connectionString))
    throw new InvalidOperationException("ConnectionStrings:Postgres is not configured. Set it via environment variable ConnectionStrings__Postgres.");

var jwtKey = builder.Configuration["Jwt:SigningKey"];
if (string.IsNullOrWhiteSpace(jwtKey) || jwtKey.Length < 32)
    throw new InvalidOperationException("Jwt:SigningKey must be set via environment variable Jwt__SigningKey and be at least 32 characters long.");

// ---------- Services ----------
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddHttpContextAccessor();

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseNpgsql(connectionString));

builder.Services.AddScoped<TokenService>();
builder.Services.AddScoped<PasswordService>();
builder.Services.AddHttpClient<VirusTotalService>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(20);
});
builder.Services.AddHttpClient<MalwareBazaarService>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(25);
});

// Control plane.
builder.Services.AddSingleton<CommandSigner>();
builder.Services.AddSingleton<SecretProtector>();
builder.Services.AddScoped<TenantAccessService>();
builder.Services.AddScoped<PolicyService>();
builder.Services.AddScoped<RemoteCommandService>();
builder.Services.AddHttpClient<ConnectorService>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(15);
});
builder.Services.AddScoped<TelemetryService>();
builder.Services.AddHostedService<ConnectorDispatcher>();
// The retention pass is also callable on demand (tests, an admin "run now" action).
builder.Services.AddSingleton<TelemetryRetentionService>();
builder.Services.AddHostedService<TelemetryRetentionService>();

// Patch orchestration, reviewed scripts, compliance evidence, cloud posture, single sign-on and
// account security.
builder.Services.AddScoped<PatchOrchestrationService>();
builder.Services.AddScoped<ScriptCatalogService>();
builder.Services.AddScoped<PluginCatalogService>();
builder.Services.AddScoped<ComplianceEvidenceService>();
builder.Services.AddSingleton<EvidenceSchedulerService>();
builder.Services.AddHostedService<EvidenceSchedulerHostedService>();
builder.Services.AddScoped<CloudPostureService>();
builder.Services.AddHttpClient("cloud", client =>
{
    client.Timeout = TimeSpan.FromSeconds(20);
});
builder.Services.AddHttpClient("sso", client =>
{
    client.Timeout = TimeSpan.FromSeconds(15);
});
builder.Services.AddSingleton<SsoDiscoveryCache>();
builder.Services.AddScoped<SsoService>();
builder.Services.AddScoped<SamlService>();
builder.Services.AddScoped<AccountSecurityService>();
builder.Services.AddSingleton<IEmailSender, SmtpEmailSender>();

// Seat billing (Stripe) and Prometheus metrics.
builder.Services.AddScoped<BillingService>();
builder.Services.AddHttpClient(BillingService.ClientName, client =>
{
    client.BaseAddress = new Uri(builder.Configuration["Stripe:BaseUrl"] ?? "https://api.stripe.com");
    client.Timeout = TimeSpan.FromSeconds(20);
});
builder.Services.AddSingleton<MetricsRegistry>();
builder.Services.AddScoped<SlaService>();

// OpenAPI document (always available at /swagger/v1/swagger.json; the UI is opt-in).
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "BECETTI SECURITY API",
        Version = "v1",
        Description = "Endpoint agent, multi-tenant console and integration API. " +
                      "Authentication: Bearer JWT (users), X-Api-Key (integrations), " +
                      "Authorization: Device <token> (enrolled endpoints)."
    });
    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header
    });
    options.AddSecurityDefinition("ApiKey", new OpenApiSecurityScheme
    {
        Name = "X-Api-Key",
        Type = SecuritySchemeType.ApiKey,
        In = ParameterLocation.Header
    });
    options.AddSecurityDefinition("Device", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "Device",
        In = ParameterLocation.Header
    });
});

// Authentication: user JWT (default), endpoint device credential, organization API key.
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"] ?? "becetti-security-api",
            ValidAudience = builder.Configuration["Jwt:Audience"] ?? "becetti-security-app",
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
            ClockSkew = TimeSpan.FromMinutes(1)
        };
    })
    .AddScheme<AuthenticationSchemeOptions, DeviceAuthenticationHandler>(DeviceAuthenticationHandler.SchemeName, _ => { })
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(ApiKeyAuthenticationHandler.SchemeName, _ => { });

builder.Services.AddAuthorization();

// Rate limiting: strict for auth, generous for the rest. Keyed by client IP.
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("auth", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = Limit(builder.Configuration, "RateLimits:AuthPerMinute", 10),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
    options.AddPolicy("api", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = Limit(builder.Configuration, "RateLimits:ApiPerMinute", 120),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
    // Agents heartbeat and upload continuously from behind one corporate NAT.
    options.AddPolicy("agent", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = Limit(builder.Configuration, "RateLimits:AgentPerMinute", 600),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
    // Mass deployment (GPO / Intune) enrolls many machines at once from the same address.
    options.AddPolicy("enroll", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = Limit(builder.Configuration, "RateLimits:EnrollPerMinute", 120),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
});

// ---------- Logging & tracing ----------
// Structured JSON logs with the trace id on every line.
builder.Logging.ClearProviders();
builder.Logging.AddJsonConsole(options =>
{
    options.IncludeScopes = true;
    options.UseUtcTimestamp = true;
    options.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ";
});
builder.Logging.Configure(options =>
    options.ActivityTrackingOptions = ActivityTrackingOptions.TraceId | ActivityTrackingOptions.SpanId | ActivityTrackingOptions.ParentId);

// OpenTelemetry traces are exported only when an OTLP endpoint is configured.
if (!string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
{
    builder.Services.AddOpenTelemetry()
        .ConfigureResource(resource => resource.AddService("becetti-security-api"))
        .WithTracing(tracing => tracing
            .AddAspNetCoreInstrumentation()
            .AddHttpClientInstrumentation()
            .AddOtlpExporter());
}

// ---------- Forwarded headers (client IP for rate limiting) ----------
// The defaults only trust loopback proxies, which is correct when the API is
// exposed directly (a client cannot spoof X-Forwarded-For and escape the IP
// rate limiter). When TLS terminates at a real reverse proxy on ANOTHER host,
// that proxy's address must be added explicitly via configuration:
//   ForwardedHeaders__KnownProxies__0=10.0.0.5      (comma-free list, one per index)
//   ForwardedHeaders__KnownNetworks__0=10.0.0.0/8
// Anything not listed here is treated as an untrusted peer, so an attacker
// hitting the API directly can never inject a fake client IP.
var forwardedOptions = new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto
};
foreach (var proxy in builder.Configuration.GetSection("ForwardedHeaders:KnownProxies").Get<string[]>() ?? Array.Empty<string>())
{
    if (IPAddress.TryParse(proxy?.Trim(), out var proxyIp))
        forwardedOptions.KnownProxies.Add(proxyIp);
}
foreach (var network in builder.Configuration.GetSection("ForwardedHeaders:KnownNetworks").Get<string[]>() ?? Array.Empty<string>())
{
    // "10.0.0.0/8" style entries; a malformed value is a deployment mistake,
    // not a runtime failure — skip it and keep the loopback-only default.
    var parts = network?.Trim().Split('/');
    if (parts is { Length: 2 } &&
        IPAddress.TryParse(parts[0], out var netAddr) &&
        int.TryParse(parts[1], out var prefixLength) &&
        prefixLength >= 0 &&
        prefixLength <= (netAddr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128))
    {
        // Fully qualified: on .NET 8 BOTH System.Net.IPNetwork and
        // Microsoft.AspNetCore.HttpOverrides.IPNetwork exist, and KnownNetworks
        // is IList<Microsoft.AspNetCore.HttpOverrides.IPNetwork> — the bare
        // name is ambiguous (CS0104) once both namespaces are imported.
        forwardedOptions.KnownNetworks.Add(
            new Microsoft.AspNetCore.HttpOverrides.IPNetwork(netAddr, prefixLength));
    }
}

var app = builder.Build();

// ---------- Middleware pipeline ----------
// TLS is terminated at the reverse proxy; only explicitly trusted proxies
// (see options above) may supply X-Forwarded-For.
app.UseForwardedHeaders(forwardedOptions);

// The admin console is static files under wwwroot (no server-side rendering and no secrets in
// it). They are served before routing, so an asset is not counted as an API request and does
// not go through the API rate limiter.
app.UseDefaultFiles();
app.UseStaticFiles();

// Routing runs first so the request log and the metrics can name the matched route template
// instead of the raw path (no device id, token or query string ever becomes a metric label).
app.UseRouting();

// One structured line per request: method, path, status, duration and trace id.
app.Use(async (context, next) =>
{
    var started = Stopwatch.GetTimestamp();
    // Read once, right after routing: the template is what the metric and the log line name.
    var route = context.GetEndpoint() is RouteEndpoint matched ? matched.RoutePattern.RawText ?? "other" : "other";
    try
    {
        await next();
    }
    finally
    {
        var elapsed = Stopwatch.GetElapsedTime(started);
        context.RequestServices.GetRequiredService<MetricsRegistry>()
            .ObserveRequest(context.Request.Method, route, context.Response.StatusCode, elapsed.TotalSeconds);
        context.RequestServices.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Becetti.Security.Api.Request")
            .LogInformation(
                "{Method} {Path} -> {StatusCode} in {ElapsedMs:0.0} ms (trace {TraceId})",
                context.Request.Method,
                context.Request.Path,
                context.Response.StatusCode,
                elapsed.TotalMilliseconds,
                Activity.Current?.TraceId.ToString() ?? context.TraceIdentifier);
    }
});

app.UseSwagger();
if (string.Equals(builder.Configuration["OpenApi:EnableUi"], "true", StringComparison.OrdinalIgnoreCase))
    app.UseSwaggerUI();

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.MapControllers();

// Readiness: the process is up (GET /health) and the database answers (GET /health/ready).
app.MapGet("/health/ready", async (AppDbContext db, CancellationToken ct) =>
{
    try
    {
        return await db.Database.CanConnectAsync(ct)
            ? (IResult)Results.Ok(new { status = "ready", serverTime = DateTimeOffset.UtcNow })
            : Results.Json(new { status = "not-ready", reason = "database-unreachable" },
                statusCode: StatusCodes.Status503ServiceUnavailable);
    }
    catch (Exception ex)
    {
        return (IResult)Results.Json(new { status = "not-ready", reason = ex.GetType().Name },
            statusCode: StatusCodes.Status503ServiceUnavailable);
    }
});

// ---------- Database: apply migrations, seed admin if configured ----------
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    // SQLite is used only by integration tests; production uses PostgreSQL migrations.
    if (db.Database.ProviderName == "Microsoft.EntityFrameworkCore.Sqlite")
        db.Database.EnsureCreated();
    else
        db.Database.Migrate();

    var seedEmail = builder.Configuration["AdminSeed:Email"];
    var seedPassword = builder.Configuration["AdminSeed:Password"];
    if (!string.IsNullOrWhiteSpace(seedEmail) && !string.IsNullOrWhiteSpace(seedPassword))
    {
        var normalized = seedEmail.Trim().ToLowerInvariant();
        if (!db.Users.Any(u => u.Email == normalized))
        {
            var passwords = scope.ServiceProvider.GetRequiredService<PasswordService>();
            db.Users.Add(new User
            {
                Email = normalized,
                PasswordHash = passwords.Hash(seedPassword),
                IsAdmin = true
            });
            db.SaveChanges();
        }
    }
}

app.Run();

// Exposed for integration tests.
public partial class Program
{
}
