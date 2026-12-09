using System.Net;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Core.Model;
using Serilog.Core;
using Serilog.Events;

namespace Fail2BanMssql.Service.Logging;

/// <summary>
/// Log de ações no formato do fail2ban, para ferramentas que já leem o fail2ban.log:
///   2026-12-09 10:00:00,123 fail2ban.actions        [4321]: NOTICE  [mssql] Ban 203.0.113.5
///   2026-12-09 11:00:00,456 fail2ban.actions        [4321]: NOTICE  [mssql] Unban 203.0.113.5
/// Em dry-run o jail aparece como [mssql-dryrun], para não disparar alertas de ban real.
/// Opcionalmente grava a mesma ação em JSON, com todos os detalhes.
/// </summary>
public sealed class SerilogActionLog(Logger logger) : IActionLog, IDisposable
{
    public const string TextLineProperty = "Fail2BanLine";

    private static readonly int ProcessId = Environment.ProcessId;

    public void Ban(BanEntry ban, bool manual, bool dryRun)
    {
        var jail = Jail(dryRun);
        WriteText($"NOTICE  [{jail}] Ban {ban.Address}");
        WriteJson(new Dictionary<string, object?>
        {
            ["Action"] = "Ban",
            ["Ip"] = ban.Address.ToString(),
            ["Jail"] = jail,
            ["Manual"] = manual,
            ["DryRun"] = dryRun,
            ["BanCount"] = ban.BanCount,
            ["BannedAt"] = ban.BannedAt,
            ["ExpiresAt"] = ban.ExpiresAt,
            ["DurationSeconds"] = (long)(ban.ExpiresAt - ban.BannedAt).TotalSeconds,
            ["Reason"] = ban.Reason,
        });
    }

    public void Unban(IPAddress address, UnbanReason reason, bool dryRun)
    {
        var jail = Jail(dryRun);
        WriteText($"NOTICE  [{jail}] Unban {address}");
        WriteJson(new Dictionary<string, object?>
        {
            ["Action"] = "Unban",
            ["Ip"] = address.ToString(),
            ["Jail"] = jail,
            ["Manual"] = reason == UnbanReason.Manual,
            ["DryRun"] = dryRun,
            ["Reason"] = reason == UnbanReason.Expired ? "expired" : "manual",
        });
    }

    private static string Jail(bool dryRun) => dryRun ? $"{Fail2BanOptions.JailName}-dryrun" : Fail2BanOptions.JailName;

    private void WriteText(string action)
    {
        var line = $"fail2ban.actions        [{ProcessId}]: {action}";
        logger.Write(new LogEvent(
            DateTimeOffset.Now,
            LogEventLevel.Information,
            null,
            MessageTemplate.Empty,
            [new LogEventProperty(TextLineProperty, new ScalarValue(line))]));
    }

    private void WriteJson(Dictionary<string, object?> properties)
    {
        var props = properties.Select(p => new LogEventProperty(p.Key, new ScalarValue(p.Value))).ToList();
        logger.Write(new LogEvent(
            DateTimeOffset.Now,
            LogEventLevel.Information,
            null,
            new Serilog.Parsing.MessageTemplateParser().Parse("{Action} {Ip}"),
            props));
    }

    public void Dispose() => logger.Dispose();
}
