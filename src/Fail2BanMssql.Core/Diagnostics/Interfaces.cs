using System.Net;
using Fail2BanMssql.Core.Model;

namespace Fail2BanMssql.Core.Diagnostics;

/// <summary>Grava eventos com ID fixo no Visualizador de Eventos (ou em lugar nenhum, fora do Windows/testes).</summary>
public interface IEventJournal
{
    void Write(EventCode code, JournalLevel level, string message);
}

/// <summary>
/// Log de ações: sempre ligado, uma linha por ban/unban, no formato do fail2ban
/// ("NOTICE  [mssql] Ban 203.0.113.5"), para ferramentas que já leem o fail2ban.
/// </summary>
public interface IActionLog
{
    void Ban(BanEntry ban, bool manual, bool dryRun);
    void Unban(IPAddress address, UnbanReason reason, bool dryRun);
}

public sealed class NullEventJournal : IEventJournal
{
    public static readonly NullEventJournal Instance = new();
    public void Write(EventCode code, JournalLevel level, string message) { }
}

public sealed class NullActionLog : IActionLog
{
    public static readonly NullActionLog Instance = new();
    public void Ban(BanEntry ban, bool manual, bool dryRun) { }
    public void Unban(IPAddress address, UnbanReason reason, bool dryRun) { }
}
