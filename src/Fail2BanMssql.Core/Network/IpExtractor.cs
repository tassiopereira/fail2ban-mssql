using System.Net;
using System.Text.RegularExpressions;

namespace Fail2BanMssql.Core.Network;

/// <summary>
/// Extrai o IP do cliente do parâmetro do evento (ex.: "[CLIENT: 203.0.113.5]").
/// Não depende do literal "CLIENT:", que pode mudar entre versões/idiomas.
/// </summary>
public static partial class IpExtractor
{
    // Candidatos: qualquer sequência de hex, '.' e ':'. A validação real é feita depois.
    [GeneratedRegex(@"[0-9A-Fa-f:.]{3,}")]
    private static partial Regex CandidateRegex();

    // IPv4 só no formato completo (evita que "1.2" seja aceito como 1.0.0.2 pelo TryParse).
    [GeneratedRegex(@"^\d{1,3}(?:\.\d{1,3}){3}$")]
    private static partial Regex StrictIPv4Regex();

    public static bool TryExtract(string? text, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        foreach (Match match in CandidateRegex().Matches(text))
        {
            var candidate = match.Value.Contains(':') ? match.Value : match.Value.Trim('.');
            var plausible = candidate.Contains(':') || StrictIPv4Regex().IsMatch(candidate);
            if (plausible && IPAddress.TryParse(candidate, out var parsed))
            {
                address = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;
                return true;
            }
        }

        return false;
    }

    /// <summary>Endereços que nunca fazem sentido banir (loopback, não especificado).</summary>
    public static bool IsBannable(IPAddress address) =>
        !IPAddress.IsLoopback(address)
        && !address.Equals(IPAddress.Any)
        && !address.Equals(IPAddress.IPv6Any)
        && !address.Equals(IPAddress.None);
}
