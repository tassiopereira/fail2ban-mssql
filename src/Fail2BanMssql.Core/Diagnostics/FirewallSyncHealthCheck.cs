using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Core.Diagnostics;

/// <summary>Confere se os IPs nas regras do firewall batem com os bans ativos do banco.</summary>
public sealed class FirewallSyncHealthCheck(
    IOptions<Fail2BanOptions> options,
    IBanStore store,
    IFirewallProvider firewall,
    TimeProvider time) : IHealthCheck
{
    public string Name => "Regras do firewall x banco";

    public async Task<IReadOnlyList<HealthResult>> CheckAsync(CancellationToken cancellationToken)
    {
        if (options.Value.DryRun)
        {
            return [HealthResult.Ok(Name, "Ignorado em dry-run (nenhuma regra é criada).")];
        }

        var expected = (await store.GetActiveBansAsync(time.GetUtcNow(), cancellationToken))
            .Select(b => b.Address)
            .ToHashSet();
        var actual = await firewall.GetBlockedAsync(cancellationToken);

        var missing = expected.Count(ip => !actual.Contains(ip));
        var extra = actual.Count(ip => !expected.Contains(ip));
        if (missing == 0 && extra == 0)
        {
            return [HealthResult.Ok(Name, $"{expected.Count} IP(s) bloqueados, regras em dia.")];
        }

        return [new HealthResult(Name, HealthStatus.Warning,
            $"Divergência: {missing} IP(s) banidos fora do firewall e {extra} IP(s) no firewall sem ban ativo. A reconciliação vai corrigir.",
            EventCode.FirewallOutOfSync)];
    }
}
