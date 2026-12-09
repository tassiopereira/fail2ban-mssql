using System.Net;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Service.Logging;
using Fail2BanMssql.Windows.EventLog;
using Serilog;

namespace Fail2BanMssql.Service.Commands;

/// <summary>
/// "ban &lt;ip&gt;" e "unban &lt;ip&gt;": alteram o banco e reconciliam o firewall na hora.
/// Funciona com o serviço rodando (ele relê o banco a cada minuto). Gera as mesmas entradas de log de ações.
/// </summary>
public static class BanCommand
{
    public static async Task<int> RunAsync(string command, string[] args)
    {
        if (args.Length != 1 || !IPAddress.TryParse(args[0], out var address))
        {
            Console.Error.WriteLine($"Uso: {command} <ip>");
            return 1;
        }

        var configuration = ServiceHost.LoadConfiguration();
        var options = ServiceHost.BindOptions(configuration);

        using var journal = new WindowsEventJournal(options.Log.EventLog);
        using var appLogger = LoggingSetup.CreateApplicationLogger(options.Log, journal, console: true);
        using var actionLog = new SerilogActionLog(LoggingSetup.CreateActionsLogger(options.Log));

        var services = new ServiceCollection();
        services.AddLogging(b => b.ClearProviders().AddSerilog(appLogger));
        services.AddFail2Ban(configuration, journal, actionLog);
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IBanStore>().InitializeAsync(CancellationToken.None);
        var manager = provider.GetRequiredService<BanManager>();

        if (command == "ban")
        {
            var ban = await manager.BanAsync(address, "manual", manual: true, CancellationToken.None);
            Console.WriteLine($"{address} banido até {ban.ExpiresAt.ToLocalTime():yyyy-MM-dd HH:mm:ss}{(options.DryRun ? " (dry-run: nada foi bloqueado)" : "")}.");
        }
        else if (await manager.UnbanAsync(address, CancellationToken.None))
        {
            Console.WriteLine($"Ban de {address} removido.");
        }
        else
        {
            Console.WriteLine($"{address} não estava banido.");
        }

        return 0;
    }
}
