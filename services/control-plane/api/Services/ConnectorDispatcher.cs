namespace Becetti.Security.Api.Services;

/// <summary>
/// Background worker that drains the connector delivery queue. Each cycle runs in its own
/// dependency-injection scope, so a failure in one delivery cannot affect the next cycle.
/// </summary>
public sealed class ConnectorDispatcher : BackgroundService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IConfiguration _configuration;
    private readonly ILogger<ConnectorDispatcher> _logger;

    public ConnectorDispatcher(
        IServiceScopeFactory scopes,
        IConfiguration configuration,
        ILogger<ConnectorDispatcher> logger)
    {
        _scopes = scopes;
        _configuration = configuration;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var seconds = int.TryParse(_configuration["Connectors:PollSeconds"], out var configured) && configured >= 1
            ? configured
            : 15;

        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(seconds));
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    using var scope = _scopes.CreateScope();
                    var connectors = scope.ServiceProvider.GetRequiredService<ConnectorService>();
                    await connectors.ProcessPendingAsync(stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError(ex, "The connector dispatch cycle failed.");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }
}
