using System.Text;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Service;
using Fail2BanMssql.Service.Commands;

Console.OutputEncoding = Encoding.UTF8;

var command = args.FirstOrDefault()?.TrimStart('-', '/').ToLowerInvariant();
switch (command)
{
    case null or "run":
        return await ServiceHost.RunAsync(args.Skip(1).ToArray());
    case "selftest" or "self-test" or "test":
        return await SelfTestCommand.RunAsync();
    case "status":
        return await StatusCommand.RunAsync();
    case "ban" or "unban":
        return await BanCommand.RunAsync(command, args.Skip(1).ToArray());
    case "version":
        Console.WriteLine(Fail2BanMssql.Service.Monitoring.StatusFile.Version);
        return 0;
    case "help" or "h" or "?":
        PrintHelp();
        return 0;
    default:
        Console.Error.WriteLine($"Comando desconhecido: {args[0]}");
        PrintHelp();
        return 1;
}

static void PrintHelp() => Console.WriteLine($"""
    fail2ban-mssql {Fail2BanMssql.Service.Monitoring.StatusFile.Version}

    Uso: Fail2BanMssql.Service.exe [comando]

      (sem comando)   Roda o serviço (no console, se não for iniciado pelo Windows)
      selftest        Verifica configuração, SQL Server, Event Log, firewall e banco, e testa os eventos 18456 recentes
      status          Mostra o status atual (lê o status.json gravado pelo serviço)
      ban <ip>        Bane um IP manualmente (usa o BanTime e a reincidência)
      unban <ip>      Remove o ban de um IP
      version         Mostra a versão

    Configuração: {Path.Combine(AppContext.BaseDirectory, "appsettings.json")}
    Dados e logs: {Fail2BanOptions.DefaultDataDirectory}
    """);
