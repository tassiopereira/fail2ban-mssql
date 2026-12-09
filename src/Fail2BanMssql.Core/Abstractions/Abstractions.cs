using System.Net;
using Fail2BanMssql.Core.Model;

namespace Fail2BanMssql.Core.Abstractions;

/// <summary>Fonte de falhas de login (no Windows: EventLogWatcher do SQL Server).</summary>
public interface IFailureSource
{
    /// <summary>Emite falhas a partir de <paramref name="since"/> (leitura retroativa) e depois em tempo real.</summary>
    IAsyncEnumerable<LoginFailure> ReadAsync(DateTimeOffset since, CancellationToken cancellationToken);
}

/// <summary>
/// Aplica o conjunto desejado de IPs bloqueados no firewall.
/// É o único caminho de alteração do firewall: recebe o estado completo e reconcilia
/// (cria, atualiza e remove regras com o prefixo configurado).
/// </summary>
public interface IFirewallProvider
{
    Task ReconcileAsync(IReadOnlyCollection<IPAddress> blocked, CancellationToken cancellationToken);
}

/// <summary>Persistência dos bans e do histórico de reincidência.</summary>
public interface IBanStore
{
    Task InitializeAsync(CancellationToken cancellationToken);
    Task<IReadOnlyList<BanEntry>> GetActiveBansAsync(DateTimeOffset now, CancellationToken cancellationToken);
    Task<int> GetPreviousBanCountAsync(IPAddress address, CancellationToken cancellationToken);
    Task AddBanAsync(BanEntry ban, CancellationToken cancellationToken);
    Task RemoveBanAsync(IPAddress address, CancellationToken cancellationToken);
}
