using System.Diagnostics.Eventing.Reader;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Threading.Channels;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Model;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Windows.EventLog;

/// <summary>
/// Lê o log Application: primeiro os eventos desde <c>since</c> (leitura retroativa),
/// depois assina em tempo real com <see cref="EventLogWatcher"/> (sem polling).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EventLogFailureSource(
    IOptions<Fail2BanOptions> options,
    ILogger<EventLogFailureSource> logger) : IFailureSource
{
    public async IAsyncEnumerable<LoginFailure> ReadAsync(
        DateTimeOffset since,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var jail = options.Value.Jail;
        var channel = Channel.CreateUnbounded<LoginFailure>(new UnboundedChannelOptions { SingleReader = true });

        // 1) Tempo real: liga o watcher antes da leitura retroativa para não perder eventos no meio.
        var liveQuery = new EventLogQuery("Application", PathType.LogName, BuildXPath(jail.EventIds, null));
        using var watcher = new EventLogWatcher(liveQuery);
        watcher.EventRecordWritten += (_, e) =>
        {
            if (e.EventException is not null)
            {
                logger.LogError(e.EventException, "Erro no EventLogWatcher");
                return;
            }

            using var record = e.EventRecord;
            if (record is not null && TryConvert(record, jail, out var failure))
            {
                channel.Writer.TryWrite(failure!);
            }
        };
        watcher.Enabled = true;

        // 2) Retroativo.
        long lastHistoryRecord = 0;
        var historyCount = 0;
        var historyQuery = new EventLogQuery("Application", PathType.LogName, BuildXPath(jail.EventIds, since));
        using (var reader = new EventLogReader(historyQuery))
        {
            for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
            {
                using (record)
                {
                    lastHistoryRecord = Math.Max(lastHistoryRecord, record.RecordId ?? 0);
                    if (TryConvert(record, jail, out var failure))
                    {
                        historyCount++;
                        yield return failure!;
                    }
                }
            }
        }

        logger.LogInformation("Leitura retroativa concluída: {Count} falha(s) desde {Since:o}. Monitorando em tempo real.", historyCount, since);

        // Eventos que chegaram ao watcher durante a leitura retroativa já foram emitidos: descarta pelo RecordId.
        await foreach (var failure in channel.Reader.ReadAllAsync(cancellationToken))
        {
            if (failure.RecordId is { } id && id <= lastHistoryRecord)
            {
                continue;
            }

            yield return failure;
        }
    }

    /// <summary>XML dos eventos do SQL Server desde <paramref name="since"/>, do mais recente para o mais antigo (usado no selftest).</summary>
    public static IEnumerable<string> ReadRecentXml(IEnumerable<int> eventIds, DateTimeOffset since, int max)
    {
        var query = new EventLogQuery("Application", PathType.LogName, BuildXPath(eventIds, since)) { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        var count = 0;
        for (var record = reader.ReadEvent(); record is not null && count < max; record = reader.ReadEvent(), count++)
        {
            using (record)
            {
                yield return record.ToXml();
            }
        }
    }

    public static string BuildXPath(IEnumerable<int> eventIds, DateTimeOffset? since)
    {
        var ids = string.Join(" or ", eventIds.Select(id => $"EventID={id}"));
        var time = since is null
            ? ""
            : $" and TimeCreated[@SystemTime>='{since.Value.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ}']";
        // O XPath do Event Log não suporta starts-with(): filtra só por EventID e tempo,
        // e o MssqlEventParser descarta eventos cuja origem não começa com "MSSQL".
        return $"*[System[({ids}){time}]]";
    }

    private bool TryConvert(EventRecord record, JailOptions jail, out LoginFailure? failure)
    {
        failure = null;
        try
        {
            if (!MssqlEventParser.TryParse(record.ToXml(), out failure))
            {
                return false;
            }

            return jail.Instances.Contains("*")
                || jail.Instances.Contains(failure!.Instance, StringComparer.OrdinalIgnoreCase);
        }
        catch (EventLogException ex)
        {
            logger.LogWarning(ex, "Não foi possível ler o evento {RecordId}", record.RecordId);
            return false;
        }
    }
}
