using System.Net;
using System.Text;
using Microsoft.AspNetCore.HttpOverrides;
using Becetti.Security.Api.Data;
using Becetti.Security.Api.Models;
using Becetti.Security.Api.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

// ---------- Configuration ----------
// Secrets come from environment variables / secret manager, never from the repo:
//   ConnectionStrings__Postgres, Jwt__SigningKey, VirusTotal__ApiKey, AdminSeed__*
var connectionString = builder.Configuration.GetConnectionString("Postgres");
if (string.IsNullOrWhiteSpace(connectionString))
    throw new InvalidOperationException("ConnectionStrings:Postgres is not configured. Set it via environment variable ConnectionStrings__Postgres.");

var jwtKey = builder.Configuration["Jwt:SigningKey"];
if (string.IsNullOrWhiteSpace(jwtKey) || jwtKey.Length < 32)
    throw new InvalidOperationException("Jwt:SigningKey must be set via environment variable Jwt__SigningKey and be at least 32 characters long.");

// ---------- Services ----------
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseNpgsql(connectionString));

builder.Services.AddScoped<TokenService>();
builder.Services.AddScoped<PasswordService>();
builder.Services.AddHttpClient<VirusTotalService>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(20);
});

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
    });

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
                PermitLimit = 10,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
    options.AddPolicy("api", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 120,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
});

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
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.MapControllers();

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
