using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Compact;

namespace Fail2BanMssql.Service.Logging;

/// <summary>
/// Dois logs em arquivo, separados como no IIS/nginx:
///   fail2ban-mssql-AAAAMMDD.log — diagnóstico, com níveis padrão (Information por padrão, Debug mostra cada falha);
///   actions-AAAAMMDD.log        — só ações (ban/unban), sempre ligado, no formato do fail2ban.
/// Ambos com troca por tamanho e retenção configuráveis. Erros também vão para o Event Log (ID 3000).
/// </summary>
public static class LoggingSetup
{
    public const string ApplicationOutputTemplate =
        "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {Message:lj} <{SourceContext}>{NewLine}{Exception}";

    public static string ResolveLogDirectory(LogOptions options) =>
        Fail2BanOptions.ResolveDirectory(options.Directory, "logs");

    public static Logger CreateApplicationLogger(LogOptions options, IEventJournal journal, bool console)
    {
        var directory = ResolveLogDirectory(options);
        var config = new LoggerConfiguration()
            .MinimumLevel.Is(ParseLevel(options.MinimumLevel))
            .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
            .MinimumLevel.Override("Microsoft.Hosting.Lifetime", LogEventLevel.Information)
            .Enrich.FromLogContext()
            .WriteTo.File(
                Path.Combine(directory, "fail2ban-mssql-.log"),
                outputTemplate: ApplicationOutputTemplate,
                rollingInterval: RollingInterval.Day,
                rollOnFileSizeLimit: true,
                fileSizeLimitBytes: Math.Max(1, options.FileSizeLimitMB) * 1024L * 1024L,
                retainedFileCountLimit: Math.Max(1, options.RetainedFileCount),
                shared: true,
                flushToDiskInterval: TimeSpan.FromSeconds(2))
            .WriteTo.Sink(new EventJournalSink(journal), LogEventLevel.Error);

        if (console)
        {
            config.WriteTo.Console(outputTemplate: "{Timestamp:HH:mm:ss} [{Level:u3}] {Message:lj}{NewLine}{Exception}");
        }

        return config.CreateLogger();
    }

    public static Logger CreateActionsLogger(LogOptions options)
    {
        var directory = ResolveLogDirectory(options);
        var fileSize = Math.Max(1, options.FileSizeLimitMB) * 1024L * 1024L;
        var retained = Math.Max(1, options.RetainedFileCount);

        var config = new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .WriteTo.Logger(text => text
                .Filter.ByIncludingOnly(e => e.Properties.ContainsKey(SerilogActionLog.TextLineProperty))
                .WriteTo.File(
                    Path.Combine(directory, "actions-.log"),
                    outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss,fff} {" + SerilogActionLog.TextLineProperty + ":l}{NewLine}",
                    rollingInterval: RollingInterval.Day,
                    rollOnFileSizeLimit: true,
                    fileSizeLimitBytes: fileSize,
                    retainedFileCountLimit: retained,
                    shared: true,
                flushToDiskInterval: TimeSpan.FromSeconds(1)));

        if (options.ActionsJson)
        {
            config.WriteTo.Logger(json => json
                .Filter.ByExcluding(e => e.Properties.ContainsKey(SerilogActionLog.TextLineProperty))
                .WriteTo.File(
                    new CompactJsonFormatter(),
                    Path.Combine(directory, "actions-.json"),
                    rollingInterval: RollingInterval.Day,
                    rollOnFileSizeLimit: true,
                    fileSizeLimitBytes: fileSize,
                    retainedFileCountLimit: retained,
                    shared: true,
                flushToDiskInterval: TimeSpan.FromSeconds(1)));
        }

        return config.CreateLogger();
    }

    /// <summary>Aceita os nomes do Serilog e do Microsoft.Extensions.Logging (Trace, Critical...).</summary>
    public static LogEventLevel ParseLevel(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "verbose" or "trace" => LogEventLevel.Verbose,
        "debug" => LogEventLevel.Debug,
        "warning" or "warn" => LogEventLevel.Warning,
        "error" => LogEventLevel.Error,
        "fatal" or "critical" => LogEventLevel.Fatal,
        _ => LogEventLevel.Information,
    };
}

/// <summary>Encaminha erros do log da aplicação para o Event Log com o ID 3000.</summary>
public sealed class EventJournalSink(IEventJournal journal) : ILogEventSink
{
    public void Emit(LogEvent logEvent)
    {
        var message = logEvent.RenderMessage();
        if (logEvent.Exception is not null)
        {
            message += Environment.NewLine + logEvent.Exception;
        }

        journal.Write(EventCode.Error, JournalLevel.Error, message);
    }
}
