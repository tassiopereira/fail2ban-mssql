using System.Runtime.Versioning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Windows.Firewall;
using Microsoft.Extensions.Options;
using Microsoft.Win32;

namespace Fail2BanMssql.Windows.Health;

/// <summary>
/// Verifica no registro se cada instância do SQL Server audita logins com falha
/// (AuditLevel 2 = só falhas, 3 = ambos). Sem isso o evento 18456 não é gerado.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SqlAuditHealthCheck(IOptions<Fail2BanOptions> options) : IHealthCheck
{
    private const string InstancesKey = @"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL";

    public string Name => "Auditoria de login do SQL Server";

    public Task<IReadOnlyList<HealthResult>> CheckAsync(CancellationToken cancellationToken)
    {
        var configured = options.Value.Jail.Instances;
        var results = new List<HealthResult>();

        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var instances = baseKey.OpenSubKey(InstancesKey);
        if (instances is null || instances.ValueCount == 0)
        {
            results.Add(new HealthResult(Name, HealthStatus.Failed,
                "Nenhuma instância do SQL Server encontrada neste computador.", EventCode.SqlInstanceNotFound));
            return Task.FromResult<IReadOnlyList<HealthResult>>(results);
        }

        foreach (var instanceName in instances.GetValueNames())
        {
            if (!configured.Contains("*") && !configured.Contains(instanceName, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            var instanceId = instances.GetValue(instanceName) as string;
            using var serverKey = baseKey.OpenSubKey($@"SOFTWARE\Microsoft\Microsoft SQL Server\{instanceId}\MSSQLServer");
            var level = serverKey?.GetValue("AuditLevel") as int?;
            var label = level switch
            {
                0 => "nenhum",
                1 => "só sucesso",
                2 => "só falhas",
                3 => "falhas e sucesso",
                _ => "desconhecido",
            };

            results.Add(level is 2 or 3
                ? HealthResult.Ok(Name, $"{instanceName}: auditoria de login = {label}.")
                : new HealthResult(Name, HealthStatus.Failed,
                    $"{instanceName}: auditoria de login = {label}. Configure \"Failed logins only\" ou \"Both\" no SSMS (Propriedades do servidor → Segurança) e reinicie o serviço do SQL Server. Sem isso, nenhuma tentativa é detectada.",
                    EventCode.SqlAuditDisabled));
        }

        if (results.Count == 0)
        {
            results.Add(new HealthResult(Name, HealthStatus.Failed,
                $"Nenhuma das instâncias configuradas ({string.Join(", ", configured)}) existe neste computador. Instâncias encontradas: {string.Join(", ", instances.GetValueNames())}.",
                EventCode.SqlInstanceNotFound));
        }

        return Task.FromResult<IReadOnlyList<HealthResult>>(results);
    }
}

/// <summary>Verifica se o Firewall do Windows está ligado nos perfis de rede ativos.</summary>
[SupportedOSPlatform("windows")]
public sealed class FirewallEnabledHealthCheck : IHealthCheck
{
    public string Name => "Firewall do Windows";

    public Task<IReadOnlyList<HealthResult>> CheckAsync(CancellationToken cancellationToken)
    {
        var profiles = WindowsFirewallProvider.GetActiveProfilesState();
        var disabled = profiles.Where(p => !p.Enabled).Select(p => p.Profile).ToList();
        var active = string.Join(", ", profiles.Select(p => p.Profile));

        HealthResult result = disabled.Count == 0
            ? HealthResult.Ok(Name, $"Ligado nos perfis ativos ({active}).")
            : new HealthResult(Name, HealthStatus.Failed,
                $"Desligado no(s) perfil(is) ativo(s): {string.Join(", ", disabled)}. As regras de bloqueio não têm efeito.",
                EventCode.FirewallDisabled);
        return Task.FromResult<IReadOnlyList<HealthResult>>([result]);
    }
}
