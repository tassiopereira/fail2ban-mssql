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
        var historyQuery = new EventLogQuery("Application", PathType.LogName, BuildXPath(jail.EventIds, since));
        using (var reader = new EventLogReader(historyQuery))
        {
            for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
            {
                using (record)
                {
                    if (TryConvert(record, jail, out var failure))
                    {
                        yield return failure!;
                    }
                }
            }
        }

        // TODO: eventos que chegam ao watcher durante a leitura retroativa podem sair duplicados. Deduplicar por RecordId.
        await foreach (var failure in channel.Reader.ReadAllAsync(cancellationToken))
        {
            yield return failure;
        }
    }

    public static string BuildXPath(IEnumerable<int> eventIds, DateTimeOffset? since)
    {
        var ids = string.Join(" or ", eventIds.Select(id => $"EventID={id}"));
        var time = since is null
            ? ""
            : $" and TimeCreated[@SystemTime>='{since.Value.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ}']";
        return $"*[System[Provider[starts-with(@Name,'MSSQL')] and ({ids}){time}]]";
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
