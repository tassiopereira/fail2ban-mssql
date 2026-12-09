using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Core.Configuration;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Service;

/// <summary>Inicializa o estado, reconcilia o firewall e consome as falhas de login.</summary>
public sealed class MonitorWorker(
    IOptions<Fail2BanOptions> options,
    IBanStore store,
    IFailureSource source,
    BanManager banManager,
    TimeProvider time,
    ILogger<MonitorWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var jail = options.Value.Jail;
        if (!jail.Enabled)
        {
            logger.LogWarning("Jail desabilitado na configuração. Nada a monitorar.");
            return;
        }

        await store.InitializeAsync(stoppingToken);

        // Reconciliação ao iniciar: remove regras órfãs e reaplica bans ainda válidos.
        await banManager.ReconcileAsync(stoppingToken);

        // TODO (v0.1): verificar se a auditoria de login do SQL Server está em "Failed logins only" ou "Both" e avisar.
        var since = time.GetUtcNow() - jail.LookbackOnStart;
        logger.LogInformation("Monitorando eventos {EventIds} desde {Since:o}{DryRun}",
            string.Join(',', jail.EventIds), since, options.Value.DryRun ? " [dry-run]" : "");

        await foreach (var failure in source.ReadAsync(since, stoppingToken))
        {
            try
            {
                await banManager.HandleFailureAsync(failure, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Erro ao processar falha de {Ip}", failure.Address);
            }
        }
    }
}
