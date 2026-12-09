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

        dynamic policy = GetPolicy();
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
                // O Windows devolve os endereços com máscara (ex.: 1.2.3.4/255.255.255.255): compara como conjunto.
                if (!ParseAddresses((string)rule.RemoteAddresses).SetEquals(ParseAddresses(addresses)))
                {
                    rule.RemoteAddresses = addresses;
                    logger.LogInformation("Regra atualizada: {Rule}", name);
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

    public Task<IReadOnlySet<IPAddress>> GetBlockedAsync(CancellationToken cancellationToken)
    {
        var prefix = $"{options.Value.Firewall.RulePrefix}_Block_";
        var result = new HashSet<IPAddress>();
        foreach (dynamic rule in GetPolicy().Rules)
        {
            string name = rule.Name;
            if (name.StartsWith(prefix, StringComparison.Ordinal))
            {
                result.UnionWith(ParseAddresses((string)rule.RemoteAddresses));
            }
        }

        return Task.FromResult<IReadOnlySet<IPAddress>>(result);
    }

    /// <summary>Firewall ligado em cada perfil ativo (Domínio, Privado, Público).</summary>
    public static IReadOnlyList<(string Profile, bool Enabled)> GetActiveProfilesState()
    {
        dynamic policy = GetPolicy();
        int current = policy.CurrentProfileTypes;
        var result = new List<(string, bool)>();
        foreach (var (bit, label) in new[] { (1, "Domínio"), (2, "Privado"), (4, "Público") })
        {
            if ((current & bit) != 0)
            {
                bool enabled = policy.FirewallEnabled[bit];
                result.Add((label, enabled));
            }
        }

        return result;
    }

    public static HashSet<IPAddress> ParseAddresses(string? remoteAddresses)
    {
        var result = new HashSet<IPAddress>();
        if (string.IsNullOrWhiteSpace(remoteAddresses) || remoteAddresses == "*")
        {
            return result;
        }

        foreach (var part in remoteAddresses.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var slash = part.IndexOf('/');
            if (IPAddress.TryParse(slash >= 0 ? part[..slash] : part, out var ip))
            {
                result.Add(ip);
            }
        }

        return result;
    }

    private static dynamic GetPolicy()
    {
        var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        return Activator.CreateInstance(policyType)!;
    }
}
