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

    /// <summary>IPs atualmente presentes nas regras com o prefixo configurado.</summary>
    Task<IReadOnlySet<IPAddress>> GetBlockedAsync(CancellationToken cancellationToken);
}

/// <summary>Persistência dos bans e do histórico de reincidência.</summary>
public interface IBanStore
{
    Task InitializeAsync(CancellationToken cancellationToken);

    Task<IReadOnlyList<BanEntry>> GetActiveBansAsync(DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>Quantas vezes o IP já foi banido (sobrevive à purga do histórico).</summary>
    Task<int> GetPreviousBanCountAsync(IPAddress address, CancellationToken cancellationToken);

    Task AddBanAsync(BanEntry ban, CancellationToken cancellationToken);

    /// <summary>Encerra manualmente o ban ativo do IP. Retorna false se não havia ban ativo.</summary>
    Task<bool> RemoveBanAsync(IPAddress address, CancellationToken cancellationToken);

    /// <summary>Marca como expirados os bans vencidos e retorna os IPs que deixaram de estar banidos.</summary>
    Task<IReadOnlyList<IPAddress>> ExpireBansAsync(DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>Apaga bans encerrados antes de <paramref name="olderThan"/>. Retorna quantos foram apagados.</summary>
    Task<int> PurgeHistoryAsync(DateTimeOffset olderThan, CancellationToken cancellationToken);
}
