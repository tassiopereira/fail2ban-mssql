using System.Net;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Core.Model;
using Fail2BanMssql.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Options = Microsoft.Extensions.Options.Options;

namespace Fail2BanMssql.Core.Tests;

public sealed class BanManagerTests : IAsyncLifetime
{
    private static readonly IPAddress Attacker = IPAddress.Parse("203.0.113.5");
    private static readonly IPAddress Office = IPAddress.Parse("10.0.0.7");

    private readonly string _db = Path.Combine(Path.GetTempPath(), $"f2b-test-{Guid.NewGuid():N}.db");
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeFirewall _firewall = new();
    private readonly RecordingActionLog _actions = new();
    private readonly RecordingJournal _journal = new();
    private readonly ServiceStats _stats = new();
    private SqliteBanStore _store = null!;
    private BanManager _manager = null!;

    public async Task InitializeAsync()
    {
        var options = Options.Create(new Fail2BanOptions
        {
            IgnoreIp = ["10.0.0.0/8"],
            Storage = new StorageOptions { DatabasePath = _db },
            Jail = new JailOptions { MaxRetry = 3, BanTime = TimeSpan.FromHours(1) },
        });
        _store = new SqliteBanStore(options);
        await _store.InitializeAsync(default);
        _manager = new BanManager(options, _store, _firewall, _time, NullLogger<BanManager>.Instance, _actions, _journal, _stats);
    }

    public Task DisposeAsync()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (var file in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(_db) + "*"))
        {
            File.Delete(file);
        }

        return Task.CompletedTask;
    }

    private LoginFailure Failure(IPAddress ip) => new(_time.GetUtcNow(), ip, "user", "MSSQLSERVER", 18456);

    private async Task FailTimes(IPAddress ip, int times)
    {
        for (var i = 0; i < times; i++)
        {
            await _manager.HandleFailureAsync(Failure(ip), default);
        }
    }

    [Fact]
    public async Task Bans_after_max_retry_logs_action_and_updates_firewall()
    {
        await FailTimes(Attacker, 3);

        Assert.Contains(Attacker, _firewall.Blocked);
        Assert.Equal(["Ban 203.0.113.5"], _actions.Lines);
        Assert.Contains(_journal.Entries, e => e.Code == EventCode.Ban);
        Assert.Equal(1, _stats.Bans);
    }

    [Fact]
    public async Task Does_not_ban_again_while_already_banned()
    {
        await FailTimes(Attacker, 6);

        Assert.Single(_actions.Lines);
        Assert.Equal(1, await _store.GetPreviousBanCountAsync(Attacker, default));
    }

    [Fact]
    public async Task Ignored_ip_is_never_banned_but_reported_when_reaching_limit()
    {
        await FailTimes(Office, 3);

        Assert.Empty(_firewall.Blocked);
        Assert.Empty(_actions.Lines);
        Assert.Contains(_journal.Entries, e => e.Code == EventCode.IgnoredIpReachedLimit);
    }

    [Fact]
    public async Task Expired_ban_is_logged_as_unban_and_removed_from_firewall()
    {
        await FailTimes(Attacker, 3);
        _time.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1));

        await _manager.ReconcileAsync(default);

        Assert.DoesNotContain(Attacker, _firewall.Blocked);
        Assert.Equal(["Ban 203.0.113.5", "Unban 203.0.113.5 (Expired)"], _actions.Lines);
        Assert.Contains(_journal.Entries, e => e.Code == EventCode.Unban);
    }

    [Fact]
    public async Task Repeat_offender_gets_longer_ban_even_after_history_purge()
    {
        await FailTimes(Attacker, 3);
        _time.Advance(TimeSpan.FromHours(2));
        await _manager.ReconcileAsync(default);

        // Purga tudo o que já terminou: a reincidência fica na tabela offenders.
        Assert.Equal(1, await _store.PurgeHistoryAsync(_time.GetUtcNow(), default));

        await FailTimes(Attacker, 3);
        var active = Assert.Single(await _store.GetActiveBansAsync(_time.GetUtcNow(), default));
        Assert.Equal(2, active.BanCount);
        Assert.Equal(TimeSpan.FromHours(2), active.ExpiresAt - active.BannedAt);
    }

    [Fact]
    public async Task Manual_unban_is_logged()
    {
        await _manager.BanAsync(Attacker, "manual", manual: true, default);
        Assert.True(await _manager.UnbanAsync(Attacker, default));
        Assert.False(await _manager.UnbanAsync(Attacker, default));

        Assert.Equal(["Ban 203.0.113.5 (manual)", "Unban 203.0.113.5 (Manual)"], _actions.Lines);
        Assert.Empty(_firewall.Blocked);
    }

    private sealed class FakeFirewall : IFirewallProvider
    {
        public HashSet<IPAddress> Blocked { get; } = [];

        public Task ReconcileAsync(IReadOnlyCollection<IPAddress> blocked, CancellationToken cancellationToken)
        {
            Blocked.Clear();
            Blocked.UnionWith(blocked);
            return Task.CompletedTask;
        }

        public Task<IReadOnlySet<IPAddress>> GetBlockedAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlySet<IPAddress>>(Blocked.ToHashSet());
    }

    private sealed class RecordingActionLog : IActionLog
    {
        public List<string> Lines { get; } = [];
        public void Ban(BanEntry ban, bool manual, bool dryRun) => Lines.Add($"Ban {ban.Address}{(manual ? " (manual)" : "")}");
        public void Unban(IPAddress address, UnbanReason reason, bool dryRun) => Lines.Add($"Unban {address} ({reason})");
    }

    private sealed class RecordingJournal : IEventJournal
    {
        public List<(EventCode Code, string Message)> Entries { get; } = [];
        public void Write(EventCode code, JournalLevel level, string message) => Entries.Add((code, message));
    }
}
