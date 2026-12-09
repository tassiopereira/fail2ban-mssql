using System.Net;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Core.Model;
using Fail2BanMssql.Core.Network;
using Fail2BanMssql.Core.Tracking;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Core.Banning;

/// <summary>
/// Orquestra: falha → tracker → ban → store → reconciliação do firewall.
/// Toda alteração do firewall passa por <see cref="ReconcileAsync"/>, que aplica o estado completo do store.
/// </summary>
public sealed class BanManager
{
    private readonly Fail2BanOptions _options;
    private readonly IBanStore _store;
    private readonly IFirewallProvider _firewall;
    private readonly TimeProvider _time;
    private readonly ILogger<BanManager> _logger;
    private readonly IActionLog _actions;
    private readonly IEventJournal _journal;
    private readonly ServiceStats _stats;
    private readonly IgnoreList _ignoreList;
    private readonly FailureTracker _tracker;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public BanManager(
        IOptions<Fail2BanOptions> options,
        IBanStore store,
        IFirewallProvider firewall,
        TimeProvider time,
        ILogger<BanManager> logger,
        IActionLog actions,
        IEventJournal journal,
        ServiceStats stats)
    {
        _options = options.Value;
        _store = store;
        _firewall = firewall;
        _time = time;
        _logger = logger;
        _actions = actions;
        _journal = journal;
        _stats = stats;
        _ignoreList = new IgnoreList(_options.IgnoreIp);
        _tracker = new FailureTracker(_options.Jail);
    }

    public bool DryRun => _options.DryRun;

    public async Task HandleFailureAsync(LoginFailure failure, CancellationToken cancellationToken)
    {
        if (!IpExtractor.IsBannable(failure.Address))
        {
            return;
        }

        var ignored = _ignoreList.Contains(failure.Address);
        _logger.LogDebug("Falha de login: ip={Ip} login={Login} instancia={Instance} evento={EventId}{Ignored}",
            failure.Address, failure.Login, failure.Instance, failure.EventId, ignored ? " (IgnoreIp)" : "");

        if (ignored)
        {
            _stats.RecordIgnored();
        }
        else
        {
            _stats.RecordFailure(failure.Timestamp);
        }

        if (!_tracker.Register(failure))
        {
            return;
        }

        if (ignored)
        {
            var message = $"O IP {failure.Address} está em IgnoreIp e atingiu o limite de falhas (último login '{failure.Login}'). Não foi banido.";
            _logger.LogWarning("{Message}", message);
            _journal.Write(EventCode.IgnoredIpReachedLimit, JournalLevel.Warning, message);
            return;
        }

        await BanAsync(failure.Address, $"login '{failure.Login}'", manual: false, cancellationToken);
    }

    public async Task<BanEntry> BanAsync(IPAddress address, string reason, bool manual, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var now = _time.GetUtcNow();

            // Já banido (ex.: eventos relidos ao iniciar, ou dry-run, em que o IP continua tentando).
            var current = (await _store.GetActiveBansAsync(now, cancellationToken)).FirstOrDefault(b => b.Address.Equals(address));
            if (current is not null && !manual)
            {
                _logger.LogDebug("{Ip} já está banido até {ExpiresAt:o}", address, current.ExpiresAt);
                return current;
            }

            var previous = await _store.GetPreviousBanCountAsync(address, cancellationToken);
            var duration = BanTimeCalculator.Calculate(_options.Jail, previous);
            var ban = new BanEntry(address, now, now + duration, previous + 1, reason);

            await _store.AddBanAsync(ban, cancellationToken);
            _stats.RecordBan();

            var message = $"Ban {address} por {duration} ({reason}; ban nº {ban.BanCount}; expira {ban.ExpiresAt.ToLocalTime():yyyy-MM-dd HH:mm:ss}){(manual ? " [manual]" : "")}{(_options.DryRun ? " [dry-run]" : "")}";
            _logger.LogWarning("{Message}", message);
            _actions.Ban(ban, manual, _options.DryRun);
            _journal.Write(EventCode.Ban, JournalLevel.Warning, message);

            await ReconcileCoreAsync(cancellationToken);
            return ban;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Remove manualmente o ban de um IP. Retorna false se ele não estava banido.</summary>
    public async Task<bool> UnbanAsync(IPAddress address, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var removed = await _store.RemoveBanAsync(address, cancellationToken);
            _tracker.Reset(address);
            if (removed)
            {
                LogUnban(address, UnbanReason.Manual);
            }

            await ReconcileCoreAsync(cancellationToken);
            return removed;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Expira bans vencidos e reaplica o estado atual no firewall (também usado ao iniciar).</summary>
    public async Task ReconcileAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var now = _time.GetUtcNow();
            _tracker.Prune(now);
            foreach (var address in await _store.ExpireBansAsync(now, cancellationToken))
            {
                LogUnban(address, UnbanReason.Expired);
            }

            await ReconcileCoreAsync(cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    private void LogUnban(IPAddress address, UnbanReason reason)
    {
        _stats.RecordUnban();
        var message = $"Unban {address} ({(reason == UnbanReason.Expired ? "expirou" : "manual")}){(_options.DryRun ? " [dry-run]" : "")}";
        _logger.LogInformation("{Message}", message);
        _actions.Unban(address, reason, _options.DryRun);
        _journal.Write(EventCode.Unban, JournalLevel.Information, message);
    }

    private async Task ReconcileCoreAsync(CancellationToken cancellationToken)
    {
        var active = await _store.GetActiveBansAsync(_time.GetUtcNow(), cancellationToken);
        if (_options.DryRun)
        {
            _logger.LogDebug("[dry-run] {Count} IP(s) estariam bloqueados", active.Count);
            return;
        }

        await _firewall.ReconcileAsync(active.Select(b => b.Address).ToArray(), cancellationToken);
    }
}
