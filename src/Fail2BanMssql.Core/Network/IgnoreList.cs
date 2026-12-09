using System.Net;

namespace Fail2BanMssql.Core.Network;

/// <summary>Lista de IPs/redes (CIDR) que nunca são banidos (equivalente ao ignoreip do fail2ban).</summary>
public sealed class IgnoreList
{
    private readonly List<IPNetwork> _networks = [];

    public IgnoreList(IEnumerable<string> entries)
    {
        foreach (var entry in entries)
        {
            var value = entry.Trim();
            if (value.Length == 0)
            {
                continue;
            }

            if (!value.Contains('/') && IPAddress.TryParse(value, out var single))
            {
                var prefix = single.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
                _networks.Add(new IPNetwork(single, prefix));
            }
            else if (IPNetwork.TryParse(value, out var network))
            {
                _networks.Add(network);
            }
            else
            {
                throw new FormatException($"Entrada inválida em IgnoreIp: '{entry}'.");
            }
        }
    }

    public bool Contains(IPAddress address)
    {
        var normalized = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return _networks.Any(n => n.Contains(normalized));
    }
}
