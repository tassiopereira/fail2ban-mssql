using System.Net;

namespace Fail2BanMssql.Core.Model;

/// <summary>
/// Uma falha de login extraída de um evento. Não contém nenhum texto traduzido:
/// tudo vem dos parâmetros estruturados do evento.
/// </summary>
public sealed record LoginFailure(
    DateTimeOffset Timestamp,
    IPAddress Address,
    string Login,
    string Instance,
    int EventId,
    long? RecordId = null);

/// <summary>Um ban ativo ou histórico.</summary>
public sealed record BanEntry(
    IPAddress Address,
    DateTimeOffset BannedAt,
    DateTimeOffset ExpiresAt,
    int BanCount,
    string Reason);

/// <summary>Por que um ban terminou.</summary>
public enum UnbanReason
{
    Expired,
    Manual,
}
