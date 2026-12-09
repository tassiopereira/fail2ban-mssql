namespace Fail2BanMssql.Core.Diagnostics;

/// <summary>
/// IDs fixos gravados no Visualizador de Eventos (log "fail2ban-mssql").
/// São contrato público para ferramentas de monitoramento: não renumerar.
/// </summary>
public enum EventCode
{
    // 1xxx: ciclo de vida
    ServiceStarted = 1000,
    ServiceStopped = 1001,
    Heartbeat = 1002,
    SelfTest = 1003,

    // 2xxx: ações
    Ban = 2001,
    Unban = 2002,
    IgnoredIpReachedLimit = 2003,

    // 3xxx: erros e saúde
    Error = 3000,
    SqlAuditDisabled = 3001,
    FirewallDisabled = 3002,
    FirewallOutOfSync = 3003,
    SqlInstanceNotFound = 3004,
    HealthCheckFailed = 3099,
}

public enum JournalLevel
{
    Information,
    Warning,
    Error,
}
