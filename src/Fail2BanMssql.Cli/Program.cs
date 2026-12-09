// CLI do fail2ban-mssql (v0.2): conversa com o serviço por named pipe com ACL só para administradores.
// Comandos planejados: status | list | ban <ip> | unban <ip> | test-event <arquivo.xml>

var command = args.FirstOrDefault()?.ToLowerInvariant();

switch (command)
{
    case "status":
    case "list":
    case "ban":
    case "unban":
    case "test-event":
        Console.Error.WriteLine($"'{command}' ainda não implementado (planejado para v0.2).");
        return 2;
    default:
        Console.WriteLine("""
            fail2ban-mssql CLI

            Uso:
              f2b-mssql status              Estado do serviço e contagem de bans
              f2b-mssql list                Lista IPs banidos e quando expiram
              f2b-mssql ban <ip>            Bane um IP manualmente
              f2b-mssql unban <ip>          Remove o ban de um IP
              f2b-mssql test-event <xml>    Mostra como um evento exportado seria interpretado
            """);
        return command is null ? 0 : 1;
}
