using Becetti.Security.Api.Data;
using Microsoft.EntityFrameworkCore;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Enforces each tenant's telemetry retention period (Organizations.RetentionDays). Events are
/// removed in bounded batches; alerts are kept, their link to the event is cleared by the
/// foreign key. Nothing is deleted for a tenant that has not asked for a shorter period.
/// </summary>
public sealed class TelemetryRetentionService : BackgroundService
{
    private const int BatchSize = 5000;

    private readonly IServiceScopeFactory _scopes;
    private readonly IConfiguration _configuration;
    private readonly ILogger<TelemetryRetentionService> _logger;

    public TelemetryRetentionService(
        IServiceScopeFactory scopes,
        IConfiguration configuration,
        ILogger<TelemetryRetentionService> logger)
    {
        _scopes = scopes;
        _configuration = configuration;
        _logger = logger;
    }

    /// <summary>Runs one retention pass and returns the number of events deleted.</summary>
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var now = DateTimeOffset.UtcNow;

        var organizations = await db.Organizations.AsNoTracking()
            .Select(o => new { o.Id, o.RetentionDays })
            .ToListAsync(ct);

        var deleted = 0;
        foreach (var organization in organizations)
        {
            var days = Math.Clamp(organization.RetentionDays, 7, 3650);
            var cutoff = now.AddDays(-days);
            var expired = await db.TelemetryEvents
                .Where(e => e.OrganizationId == organization.Id && e.OccurredAt < cutoff)
                .Take(BatchSize)
                .ToListAsync(ct);
            if (expired.Count == 0)
                continue;

            db.TelemetryEvents.RemoveRange(expired);
            await db.SaveChangesAsync(ct);
            deleted += expired.Count;
        }

        if (deleted > 0)
            _logger.LogInformation("Telemetry retention removed {Count} expired event(s).", deleted);
        return deleted;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var minutes = int.TryParse(_configuration["Retention:IntervalMinutes"], out var configured) && configured >= 1
            ? configured
            : 60;

        try
        {
            await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);
            using var timer = new PeriodicTimer(TimeSpan.FromMinutes(minutes));
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await RunOnceAsync(stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "The telemetry retention pass failed.");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }
}
