using Fail2BanMssql.Core.Diagnostics;

namespace Fail2BanMssql.Service.Monitoring;

/// <summary>Roda as checagens de saúde, guarda o último resultado e registra problemas no log e no Event Log.</summary>
public sealed class HealthMonitor(
    IEnumerable<IHealthCheck> checks,
    IEventJournal journal,
    ILogger<HealthMonitor> logger)
{
    private volatile IReadOnlyList<(HealthResult Result, DateTimeOffset CheckedAt)> _last = [];

    public IReadOnlyList<(HealthResult Result, DateTimeOffset CheckedAt)> Last => _last;

    public async Task<IReadOnlyList<HealthResult>> RunAsync(bool record, CancellationToken cancellationToken)
    {
        var results = new List<HealthResult>();
        foreach (var check in checks)
        {
            try
            {
                results.AddRange(await check.CheckAsync(cancellationToken));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                results.Add(new HealthResult(check.Name, HealthStatus.Failed,
                    $"A checagem falhou: {ex.GetType().Name}: {ex.Message}", EventCode.HealthCheckFailed));
            }
        }

        if (record)
        {
            var now = DateTimeOffset.UtcNow;
            _last = results.Select(r => (r, now)).ToList();
            foreach (var r in results)
            {
                switch (r.Status)
                {
                    case HealthStatus.Ok:
                        logger.LogInformation("Saúde OK: {Check}: {Message}", r.Name, r.Message);
                        break;
                    case HealthStatus.Warning:
                        logger.LogWarning("Saúde AVISO: {Check}: {Message}", r.Name, r.Message);
                        journal.Write(r.Code ?? EventCode.HealthCheckFailed, JournalLevel.Warning, $"{r.Name}: {r.Message}");
                        break;
                    default:
                        // Warning (e não Error) no log da aplicação, para não duplicar como ID 3000 no Event Log.
                        logger.LogWarning("Saúde FALHA: {Check}: {Message}", r.Name, r.Message);
                        journal.Write(r.Code ?? EventCode.HealthCheckFailed, JournalLevel.Error, $"{r.Name}: {r.Message}");
                        break;
                }
            }
        }

        return results;
    }
}
