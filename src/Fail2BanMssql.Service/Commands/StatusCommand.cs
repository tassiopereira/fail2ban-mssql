using System.Text.Json;
using Fail2BanMssql.Service.Monitoring;

namespace Fail2BanMssql.Service.Commands;

/// <summary>"status": mostra o status.json gravado pelo serviço em execução.</summary>
public static class StatusCommand
{
    public static async Task<int> RunAsync()
    {
        var options = ServiceHost.BindOptions(ServiceHost.LoadConfiguration());
        var path = StatusFile.ResolvePath(options.Monitoring);
        if (!File.Exists(path))
        {
            Console.Error.WriteLine($"{path} não existe. O serviço já rodou alguma vez?");
            return 1;
        }

        await using var stream = File.OpenRead(path);
        var report = await JsonSerializer.DeserializeAsync<StatusReport>(stream, StatusFile.JsonOptions);
        if (report is null)
        {
            Console.Error.WriteLine($"{path} está vazio ou inválido.");
            return 1;
        }

        var age = DateTimeOffset.UtcNow - report.UpdatedAt;
        Console.WriteLine($"fail2ban-mssql {report.Version}{(report.DryRun ? " [dry-run]" : "")}");
        Console.WriteLine($"  Atualizado:   {report.UpdatedAt.ToLocalTime():yyyy-MM-dd HH:mm:ss} (há {age.TotalMinutes:0} min){(age > TimeSpan.FromMinutes(5) ? "  <-- o serviço pode estar parado" : "")}");
        Console.WriteLine($"  Em execução:  desde {report.StartedAt.ToLocalTime():yyyy-MM-dd HH:mm:ss} (PID {report.ProcessId})");
        Console.WriteLine($"  Saúde:        {report.Health}");
        Console.WriteLine($"  Contadores:   {report.Counters.Failures} falha(s), {report.Counters.Bans} ban(s), {report.Counters.Unbans} unban(s), {report.Counters.Ignored} ignorada(s)");
        Console.WriteLine($"  Bans ativos:  {report.Counters.ActiveBans}");
        foreach (var ban in report.ActiveBans.Take(50))
        {
            Console.WriteLine($"    {ban.Ip,-40} até {ban.ExpiresAt.ToLocalTime():yyyy-MM-dd HH:mm}  (ban nº {ban.BanCount}; {ban.Reason})");
        }

        foreach (var check in report.HealthChecks.Where(c => c.Status != "Ok"))
        {
            Console.WriteLine($"  [{check.Status}] {check.Name}: {check.Message}");
        }

        return 0;
    }
}
