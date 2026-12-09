using System.Security.Principal;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Core.Network;
using Fail2BanMssql.Service.Logging;
using Fail2BanMssql.Service.Monitoring;
using Fail2BanMssql.Windows.EventLog;
using Microsoft.Extensions.Logging.Abstractions;

namespace Fail2BanMssql.Service.Commands;

/// <summary>
/// "selftest": verifica tudo o que o serviço precisa, sem bloquear ninguém, e mostra
/// como os eventos 18456 recentes deste servidor são interpretados (independente do idioma).
/// Código de saída: 0 = tudo OK ou só avisos; 1 = alguma falha.
/// </summary>
public static class SelfTestCommand
{
    private static int _failures;
    private static int _warnings;

    public static async Task<int> RunAsync()
    {
        Console.WriteLine($"fail2ban-mssql {StatusFile.Version}: autoteste{Environment.NewLine}");

        // 1) Configuração
        Fail2BanOptions options;
        IConfiguration configuration;
        try
        {
            configuration = ServiceHost.LoadConfiguration();
            options = ServiceHost.BindOptions(configuration);
            _ = new IgnoreList(options.IgnoreIp);
            Report(HealthStatus.Ok, "Configuração", $"{Path.Combine(AppContext.BaseDirectory, "appsettings.json")} lido. " +
                $"MaxRetry={options.Jail.MaxRetry}, FindTime={options.Jail.FindTime}, BanTime={options.Jail.BanTime}, BlockScope={options.Jail.BlockScope}.");
            Report(options.DryRun ? HealthStatus.Warning : HealthStatus.Ok, "Modo",
                options.DryRun ? "DRY-RUN: o serviço só registra, não bloqueia. Mude \"DryRun\" para false quando estiver confiante." : "Bloqueio real ativo.");
        }
        catch (Exception ex)
        {
            Report(HealthStatus.Failed, "Configuração", ex.Message);
            return Finish();
        }

        // 2) Privilégios
        using (var identity = WindowsIdentity.GetCurrent())
        {
            var admin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            Report(admin ? HealthStatus.Ok : HealthStatus.Warning, "Privilégios",
                admin ? "Rodando como administrador." : "Sem privilégios de administrador: algumas verificações podem falhar. Rode o PowerShell como administrador.");
        }

        // 3) Pasta de logs
        var logDir = LoggingSetup.ResolveLogDirectory(options.Log);
        try
        {
            Directory.CreateDirectory(logDir);
            var probe = Path.Combine(logDir, $".selftest-{Environment.ProcessId}");
            await File.WriteAllTextAsync(probe, "ok");
            File.Delete(probe);
            Report(HealthStatus.Ok, "Logs", $"{logDir} (nível {options.Log.MinimumLevel}, {options.Log.FileSizeLimitMB} MB por arquivo, {options.Log.RetainedFileCount} arquivos, JSON de ações {(options.Log.ActionsJson ? "ligado" : "desligado")}).");
        }
        catch (Exception ex)
        {
            Report(HealthStatus.Failed, "Logs", $"Não foi possível gravar em {logDir}: {ex.Message}");
        }

        // 4) Visualizador de Eventos
        using var journal = new WindowsEventJournal(options.Log.EventLog);
        if (journal.IsAvailable)
        {
            journal.Write(EventCode.SelfTest, JournalLevel.Information, "Autoteste do fail2ban-mssql executado.");
            Report(HealthStatus.Ok, "Visualizador de Eventos",
                $"Log '{options.Log.EventLog.LogName}' pronto (até {options.Log.EventLog.MaximumKilobytes / 1024} MB). Evento de teste {(int)EventCode.SelfTest} gravado.");
        }
        else
        {
            Report(options.Log.EventLog.Enabled ? HealthStatus.Failed : HealthStatus.Warning, "Visualizador de Eventos", journal.InitializationError ?? "indisponível");
        }

        // 5) Banco, firewall e SQL Server
        var services = new ServiceCollection();
        services.AddLogging(b => b.ClearProviders());
        services.AddFail2Ban(configuration, journal, NullActionLog.Instance);
        services.AddSingleton<ILogger<HealthMonitor>>(NullLogger<HealthMonitor>.Instance);
        await using var provider = services.BuildServiceProvider();

        try
        {
            var store = provider.GetRequiredService<IBanStore>();
            await store.InitializeAsync(CancellationToken.None);
            var active = await store.GetActiveBansAsync(DateTimeOffset.UtcNow, CancellationToken.None);
            Report(HealthStatus.Ok, "Banco de dados", $"{Storage.SqliteBanStore.ResolvePath(options.Storage.DatabasePath)} ({active.Count} ban(s) ativo(s)).");
        }
        catch (Exception ex)
        {
            Report(HealthStatus.Failed, "Banco de dados", ex.Message);
        }

        var health = provider.GetRequiredService<HealthMonitor>();
        foreach (var result in await health.RunAsync(record: false, CancellationToken.None))
        {
            Report(result.Status, result.Name, result.Message);
        }

        // 6) Eventos reais deste servidor
        CheckRecentEvents(options);

        return Finish();
    }

    private static void CheckRecentEvents(Fail2BanOptions options)
    {
        const int Max = 500;
        var since = DateTimeOffset.UtcNow.AddDays(-1);
        try
        {
            var total = 0;
            var withIp = new List<Core.Model.LoginFailure>();
            foreach (var xml in EventLogFailureSource.ReadRecentXml(options.Jail.EventIds, since, Max))
            {
                total++;
                if (MssqlEventParser.TryParse(xml, out var failure))
                {
                    withIp.Add(failure!);
                }
            }

            if (total == 0)
            {
                Report(HealthStatus.Ok, "Eventos 18456 (24 h)",
                    "Nenhuma falha de login nas últimas 24 h. Para testar, erre a senha de propósito de outro computador e rode o selftest de novo.");
                return;
            }

            var ignoreList = new IgnoreList(options.IgnoreIp);
            var ips = withIp.GroupBy(f => f.Address).OrderByDescending(g => g.Count()).ToList();
            Report(HealthStatus.Ok, "Eventos 18456 (24 h)",
                $"{total}{(total == Max ? "+" : "")} evento(s) lido(s): {withIp.Count} com IP remoto, {total - withIp.Count} local/named pipe (ignorados). {ips.Count} IP(s) distinto(s).");
            foreach (var group in ips.Take(5))
            {
                var last = group.First();
                var tag = !IpExtractor.IsBannable(group.Key) ? " [loopback]" : ignoreList.Contains(group.Key) ? " [IgnoreIp]" : "";
                Console.WriteLine($"         {group.Key,-40} {group.Count(),5}x  último login '{last.Login}' ({last.Instance}){tag}");
            }
        }
        catch (Exception ex)
        {
            Report(HealthStatus.Failed, "Eventos 18456 (24 h)", $"Não foi possível ler o log Aplicativo: {ex.Message}");
        }
    }

    private static void Report(HealthStatus status, string name, string message)
    {
        var (tag, color) = status switch
        {
            HealthStatus.Ok => ("[ OK  ]", ConsoleColor.Green),
            HealthStatus.Warning => ("[AVISO]", ConsoleColor.Yellow),
            _ => ("[FALHA]", ConsoleColor.Red),
        };
        if (status == HealthStatus.Failed) _failures++;
        if (status == HealthStatus.Warning) _warnings++;

        var previous = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.Write(tag);
        Console.ForegroundColor = previous;
        Console.WriteLine($" {name}: {message}");
    }

    private static int Finish()
    {
        Console.WriteLine();
        Console.WriteLine(_failures > 0
            ? $"Resultado: {_failures} falha(s), {_warnings} aviso(s). Corrija as falhas antes de confiar no serviço."
            : $"Resultado: nenhuma falha, {_warnings} aviso(s).");
        return _failures > 0 ? 1 : 0;
    }
}
