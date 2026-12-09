using System.Buffers.Binary;
using System.Globalization;
using System.Xml.Linq;
using Fail2BanMssql.Core.Model;
using Fail2BanMssql.Core.Network;

namespace Fail2BanMssql.Windows.EventLog;

/// <summary>
/// Converte o XML de um evento do SQL Server (ex.: 18456) em <see cref="LoginFailure"/>.
///
/// Regra principal: nunca usar o texto formatado da mensagem, que muda com o idioma da instalação.
/// Usa só os parâmetros estruturados:
///   Data[0]  = login                        (não traduzido)
///   Data[1]  = motivo                       (traduzido: ignorado)
///   Data[^1] = "[CLIENT: x.x.x.x]"          (IP extraído por regex + IPAddress.TryParse)
///   Binary   = nº do erro, severidade, state (Int32 little-endian, nesta ordem)
///
/// Recebe XML (EventRecord.ToXml()) para poder ser testado com fixtures de vários idiomas.
/// </summary>
public static class MssqlEventParser
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static bool TryParse(string eventXml, out LoginFailure? failure)
    {
        failure = null;

        XDocument doc;
        try
        {
            doc = XDocument.Parse(eventXml);
        }
        catch (System.Xml.XmlException)
        {
            return false;
        }

        var system = doc.Root?.Element(Ns + "System");
        var eventData = doc.Root?.Element(Ns + "EventData");
        if (system is null || eventData is null)
        {
            return false;
        }

        var provider = system.Element(Ns + "Provider")?.Attribute("Name")?.Value ?? "";
        if (!provider.StartsWith("MSSQL", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!int.TryParse(system.Element(Ns + "EventID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var eventId))
        {
            return false;
        }

        var data = eventData.Elements(Ns + "Data").Select(d => d.Value).ToList();
        if (data.Count == 0 || !IpExtractor.TryExtract(data[^1], out var address))
        {
            // Sem IP: conexão local, named pipe ou shared memory. Nada para banir.
            return false;
        }

        var timestamp = DateTimeOffset.TryParse(
            system.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal,
            out var created)
            ? created
            : DateTimeOffset.UtcNow;

        failure = new LoginFailure(
            timestamp,
            address,
            Login: data.Count > 1 ? data[0] : "",
            State: TryReadState(eventData.Element(Ns + "Binary")?.Value),
            Instance: InstanceFromProvider(provider),
            EventId: eventId);
        return true;
    }

    /// <summary>"MSSQLSERVER" → "MSSQLSERVER"; "MSSQL$SQLEXPRESS" → "SQLEXPRESS".</summary>
    public static string InstanceFromProvider(string provider)
    {
        var dollar = provider.IndexOf('$');
        return dollar >= 0 ? provider[(dollar + 1)..] : provider;
    }

    /// <summary>Lê o state (3º Int32 little-endian) do campo Binary, em hexadecimal.</summary>
    public static int? TryReadState(string? binaryHex)
    {
        if (string.IsNullOrWhiteSpace(binaryHex) || binaryHex.Length < 24)
        {
            return null;
        }

        try
        {
            var bytes = Convert.FromHexString(binaryHex.AsSpan(0, 24));
            return BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8, 4));
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
