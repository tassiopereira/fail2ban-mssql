namespace Fail2BanMssql.Core.Diagnostics;

/// <summary>Contadores em memória desde o início do serviço, usados no heartbeat e no status.json.</summary>
public sealed class ServiceStats
{
    private long _failures;
    private long _ignored;
    private long _bans;
    private long _unbans;
    private long _lastFailureTicks;

    public DateTimeOffset StartedAt { get; } = DateTimeOffset.UtcNow;

    public long Failures => Interlocked.Read(ref _failures);
    public long Ignored => Interlocked.Read(ref _ignored);
    public long Bans => Interlocked.Read(ref _bans);
    public long Unbans => Interlocked.Read(ref _unbans);

    public DateTimeOffset? LastFailureAt
    {
        get
        {
            var ticks = Interlocked.Read(ref _lastFailureTicks);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    public void RecordFailure(DateTimeOffset at)
    {
        Interlocked.Increment(ref _failures);
        Interlocked.Exchange(ref _lastFailureTicks, at.UtcTicks);
    }

    public void RecordIgnored() => Interlocked.Increment(ref _ignored);
    public void RecordBan() => Interlocked.Increment(ref _bans);
    public void RecordUnban() => Interlocked.Increment(ref _unbans);

    public StatsSnapshot Snapshot() => new(Failures, Ignored, Bans, Unbans, LastFailureAt);
}

public sealed record StatsSnapshot(long Failures, long Ignored, long Bans, long Unbans, DateTimeOffset? LastFailureAt)
{
    public StatsSnapshot Minus(StatsSnapshot previous) =>
        new(Failures - previous.Failures, Ignored - previous.Ignored, Bans - previous.Bans, Unbans - previous.Unbans, LastFailureAt);
}
