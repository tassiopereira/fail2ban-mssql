using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Service.Monitoring;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Service;

/// <summary>Inicializa o estado, reconcilia o firewall, checa a saúde e consome as falhas de login.</summary>
public sealed class MonitorWorker(
    IOptions<Fail2BanOptions> options,
    IBanStore store,
    IFailureSource source,
    BanManager banManager,
    HealthMonitor health,
    IEventJournal journal,
    StartupGate startup,
    TimeProvider time,
    ILogger<MonitorWorker> logger) : BackgroundService
{
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        var o = options.Value;
        var message =
            $"fail2ban-mssql {StatusFile.Version} iniciado{(o.DryRun ? " em DRY-RUN (nada é bloqueado)" : "")}. " +
            $"MaxRetry={o.Jail.MaxRetry}, FindTime={o.Jail.FindTime}, BanTime={o.Jail.BanTime}, BlockScope={o.Jail.BlockScope}, " +
            $"instâncias={string.Join(",", o.Jail.Instances)}, IgnoreIp={string.Join(",", o.IgnoreIp)}.";
        logger.LogInformation("{Message}", message);
        journal.Write(EventCode.ServiceStarted, JournalLevel.Information, message);
        await base.StartAsync(cancellationToken);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        logger.LogInformation("fail2ban-mssql parado.");
        journal.Write(EventCode.ServiceStopped, JournalLevel.Information, "fail2ban-mssql parado. As regras do firewall continuam ativas.");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var jail = options.Value.Jail;

        await store.InitializeAsync(stoppingToken);

        // Reconciliação ao iniciar: expira bans vencidos, remove regras órfãs e reaplica bans ainda válidos.
        await banManager.ReconcileAsync(stoppingToken);
        await health.RunAsync(record: true, stoppingToken);
        startup.SetReady();

        if (!jail.Enabled)
        {
            logger.LogWarning("Jail desabilitado na configuração (Jail.Enabled = false). Nada a monitorar.");
            return;
        }

        var since = time.GetUtcNow() - jail.LookbackOnStart;
        logger.LogInformation("Monitorando eventos {EventIds} desde {Since:o}", string.Join(',', jail.EventIds), since);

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
