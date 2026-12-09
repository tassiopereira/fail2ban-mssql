using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Service.Monitoring;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Service;

/// <summary>
/// Tarefas periódicas, num tick de 1 minuto:
///   - expira bans e reconcilia o firewall (todo minuto);
///   - atualiza o status.json (todo minuto);
///   - heartbeat com contadores (padrão: 15 min);
///   - checagens de saúde (padrão: 1 h);
///   - purga do histórico antigo (1x por dia).
/// </summary>
public sealed class MaintenanceWorker(
    IOptions<Fail2BanOptions> options,
    BanManager banManager,
    IBanStore store,
    HealthMonitor health,
    ServiceStats stats,
    IEventJournal journal,
    StartupGate startup,
    ILogger<MaintenanceWorker> logger) : BackgroundService
{
    private static readonly TimeSpan Tick = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await startup.WaitAsync(stoppingToken);

        var o = options.Value;
        var statusPath = StatusFile.ResolvePath(o.Monitoring);
        var lastHeartbeat = DateTimeOffset.UtcNow;
        var lastHealth = DateTimeOffset.UtcNow; // a primeira checagem roda no MonitorWorker, ao iniciar
        var lastPurge = DateTimeOffset.MinValue;
        var previous = stats.Snapshot();

        using var timer = new PeriodicTimer(Tick);
        do
        {
            var now = DateTimeOffset.UtcNow;
            await RunSafeAsync("reconciliação", () => banManager.ReconcileAsync(stoppingToken));

            if (now - lastHealth >= o.Monitoring.HealthCheckInterval)
            {
                lastHealth = now;
                await RunSafeAsync("checagens de saúde", () => health.RunAsync(record: true, stoppingToken));
            }

            if (now - lastPurge >= TimeSpan.FromDays(1))
            {
                lastPurge = now;
                await RunSafeAsync("purga do histórico", async () =>
                {
                    var removed = await store.PurgeHistoryAsync(now - o.Storage.HistoryRetention, stoppingToken);
                    if (removed > 0)
                    {
                        logger.LogInformation("Histórico: {Count} ban(s) encerrados há mais de {Retention} foram apagados (a reincidência por IP é mantida).",
                            removed, o.Storage.HistoryRetention);
                    }
                });
            }

            await RunSafeAsync("status.json", async () =>
            {
                var active = await store.GetActiveBansAsync(now, stoppingToken);
                var snapshot = stats.Snapshot();

                if (now - lastHeartbeat >= o.Monitoring.HeartbeatInterval)
                {
                    var delta = snapshot.Minus(previous);
                    var message =
                        $"Heartbeat: ativo{(o.DryRun ? " [dry-run]" : "")}. Desde o último: {delta.Failures} falha(s), {delta.Bans} ban(s), {delta.Unbans} unban(s), {delta.Ignored} ignorada(s). " +
                        $"Total desde o início: {snapshot.Failures} falha(s), {snapshot.Bans} ban(s). Bans ativos: {active.Count}. " +
                        $"Última falha: {(snapshot.LastFailureAt is { } at ? at.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "nenhuma")}. Saúde: {StatusFile.Overall(health.Last.Select(h => h.Result))}.";
                    logger.LogInformation("{Message}", message);
                    journal.Write(EventCode.Heartbeat, JournalLevel.Information, message);
                    previous = snapshot;
                    lastHeartbeat = now;
                }

                var report = new StatusReport(
                    StatusFile.Version,
                    Environment.ProcessId,
                    stats.StartedAt,
                    now,
                    o.DryRun,
                    StatusFile.Overall(health.Last.Select(h => h.Result)),
                    new StatusCounters(snapshot.Failures, snapshot.Ignored, snapshot.Bans, snapshot.Unbans, snapshot.LastFailureAt, active.Count),
                    active.Select(StatusBan.From).ToList(),
                    health.Last.Select(h => new StatusHealth(h.Result.Name, h.Result.Status.ToString(), h.Result.Message, h.CheckedAt)).ToList());
                await StatusFile.WriteAsync(statusPath, report, stoppingToken);
            });
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task RunSafeAsync(string what, Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Erro na tarefa periódica: {Task}", what);
        }
    }
}

/// <summary>Faz o MaintenanceWorker esperar a inicialização (banco, reconciliação inicial) do MonitorWorker.</summary>
public sealed class StartupGate
{
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void SetReady() => _ready.TrySetResult();

    public Task WaitAsync(CancellationToken cancellationToken) => _ready.Task.WaitAsync(cancellationToken);
}
