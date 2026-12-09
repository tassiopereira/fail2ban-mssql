using System.Net;
using System.Runtime.Versioning;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Windows.Firewall;

/// <summary>
/// Firewall do Windows via COM (HNetCfg.FwPolicy2 / INetFwPolicy2), bem mais rápido que netsh ou PowerShell.
/// Regras agrupadas: {Prefix}_Block_001, _002... com até MaxIpsPerRule IPs cada.
/// Reconcilia: cria/atualiza as regras necessárias e remove as sobras com o mesmo prefixo.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsFirewallProvider(
    IOptions<Fail2BanOptions> options,
    ILogger<WindowsFirewallProvider> logger) : IFirewallProvider
{
    private const int NetFwActionBlock = 0;
    private const int NetFwRuleDirIn = 1;
    private const int NetFwIpProtocolTcp = 6;
    private const int NetFwIpProtocolAny = 256;
    private const int NetFwProfileAll = 0x7FFFFFFF;

    public Task ReconcileAsync(IReadOnlyCollection<IPAddress> blocked, CancellationToken cancellationToken)
    {
        var fw = options.Value.Firewall;
        var jail = options.Value.Jail;
        var prefix = $"{fw.RulePrefix}_Block_";

        var desired = blocked
            .Select(ip => ip.ToString())
            .Order(StringComparer.Ordinal)
            .Chunk(fw.MaxIpsPerRule)
            .Select((chunk, i) => (Name: $"{prefix}{i + 1:000}", Addresses: string.Join(',', chunk)))
            .ToDictionary(r => r.Name, r => r.Addresses);

        var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        dynamic policy = Activator.CreateInstance(policyType)!;
        dynamic rules = policy.Rules;

        var existing = new List<string>();
        foreach (dynamic rule in rules)
        {
            string name = rule.Name;
            if (name.StartsWith(prefix, StringComparison.Ordinal))
            {
                existing.Add(name);
            }
        }

        foreach (var name in existing.Where(n => !desired.ContainsKey(n)))
        {
            rules.Remove(name);
            logger.LogInformation("Regra removida: {Rule}", name);
        }

        foreach (var (name, addresses) in desired)
        {
            if (existing.Contains(name))
            {
                dynamic rule = rules.Item(name);
                if ((string)rule.RemoteAddresses != addresses)
                {
                    rule.RemoteAddresses = addresses;
                }

                continue;
            }

            var policyRuleType = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!;
            dynamic newRule = Activator.CreateInstance(policyRuleType)!;
            newRule.Name = name;
            newRule.Description = "Criada automaticamente pelo fail2ban-mssql. Não edite manualmente.";
            newRule.Direction = NetFwRuleDirIn;
            newRule.Action = NetFwActionBlock;
            newRule.Profiles = NetFwProfileAll;
            if (jail.BlockScope == BlockScope.SqlPortOnly)
            {
                newRule.Protocol = NetFwIpProtocolTcp;
                newRule.LocalPorts = string.Join(',', jail.SqlPorts);
            }
            else
            {
                newRule.Protocol = NetFwIpProtocolAny;
            }

            newRule.RemoteAddresses = addresses;
            newRule.Enabled = true;
            rules.Add(newRule);
            logger.LogInformation("Regra criada: {Rule}", name);
        }

        return Task.CompletedTask;
    }
}
