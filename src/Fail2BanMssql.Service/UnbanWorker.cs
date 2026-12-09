using Fail2BanMssql.Core.Banning;

namespace Fail2BanMssql.Service;

/// <summary>A cada minuto, expira bans vencidos reconciliando o firewall com o estado atual.</summary>
public sealed class UnbanWorker(BanManager banManager, ILogger<UnbanWorker> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await banManager.ReconcileAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Erro na reconciliação periódica");
            }
        }
    }
}
