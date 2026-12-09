using System.Net;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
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
    private readonly IgnoreList _ignoreList;
    private readonly FailureTracker _tracker;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public BanManager(
        IOptions<Fail2BanOptions> options,
        IBanStore store,
        IFirewallProvider firewall,
        TimeProvider time,
        ILogger<BanManager> logger)
    {
        _options = options.Value;
        _store = store;
        _firewall = firewall;
        _time = time;
        _logger = logger;
        _ignoreList = new IgnoreList(_options.IgnoreIp);
        _tracker = new FailureTracker(_options.Jail);
    }

    public async Task HandleFailureAsync(LoginFailure failure, CancellationToken cancellationToken)
    {
        if (!IpExtractor.IsBannable(failure.Address) || _ignoreList.Contains(failure.Address))
        {
            return;
        }

        if (!_tracker.Register(failure))
        {
            return;
        }

        await BanAsync(failure.Address, $"login '{failure.Login}' state {failure.State?.ToString() ?? "?"}", cancellationToken);
    }

    public async Task BanAsync(IPAddress address, string reason, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var now = _time.GetUtcNow();
            var previous = await _store.GetPreviousBanCountAsync(address, cancellationToken);
            var duration = BanTimeCalculator.Calculate(_options.Jail, previous);
            var ban = new BanEntry(address, now, now + duration, previous + 1, reason);

            _logger.LogWarning("Banindo {Ip} por {Duration} ({Reason}, ban nº {Count}){DryRun}",
                address, duration, reason, ban.BanCount, _options.DryRun ? " [dry-run]" : "");

            await _store.AddBanAsync(ban, cancellationToken);
            await ReconcileCoreAsync(cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task UnbanAsync(IPAddress address, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await _store.RemoveBanAsync(address, cancellationToken);
            _tracker.Reset(address);
            await ReconcileCoreAsync(cancellationToken);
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
            _tracker.Prune(_time.GetUtcNow());
            await ReconcileCoreAsync(cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task ReconcileCoreAsync(CancellationToken cancellationToken)
    {
        var active = await _store.GetActiveBansAsync(_time.GetUtcNow(), cancellationToken);
        if (_options.DryRun)
        {
            _logger.LogInformation("[dry-run] {Count} IP(s) estariam bloqueados", active.Count);
            return;
        }

        await _firewall.ReconcileAsync(active.Select(b => b.Address).ToArray(), cancellationToken);
    }
}
