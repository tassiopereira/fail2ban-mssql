using System.Net;
using Fail2BanMssql.Windows.EventLog;

namespace Fail2BanMssql.Windows.Tests;

public class MssqlEventParserTests
{
    private static string Fixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "fixtures", "events", name));

    [Fact]
    public void Parses_ptBR_event_without_depending_on_text()
    {
        Assert.True(MssqlEventParser.TryParse(Fixture("18456-pt-BR-password-mismatch.xml"), out var f));
        Assert.Equal(IPAddress.Parse("203.0.113.5"), f!.Address);
        Assert.Equal("sa", f.Login);
        Assert.Equal(8, f.State);
        Assert.Equal("MSSQLSERVER", f.Instance);
        Assert.Equal(18456, f.EventId);
    }

    [Fact]
    public void Parses_named_instance_and_ipv6()
    {
        Assert.True(MssqlEventParser.TryParse(Fixture("18456-en-named-instance-ipv6.xml"), out var f));
        Assert.Equal(IPAddress.Parse("2001:db8::42"), f!.Address);
        Assert.Equal(5, f.State);
        Assert.Equal("SQLEXPRESS", f.Instance);
    }

    [Fact]
    public void Ignores_local_machine()
    {
        Assert.False(MssqlEventParser.TryParse(Fixture("18456-ja-local-machine.xml"), out _));
    }

    [Fact]
    public void Every_fixture_is_valid_xml()
    {
        var dir = Path.Combine(AppContext.BaseDirectory, "fixtures", "events");
        foreach (var file in Directory.GetFiles(dir, "*.xml"))
        {
            System.Xml.Linq.XDocument.Load(file);
        }
    }

    [Fact]
    public void Builds_xpath_with_time_filter()
    {
        var xpath = EventLogFailureSource.BuildXPath([18456], new DateTimeOffset(2026, 12, 9, 4, 0, 0, TimeSpan.Zero));
        Assert.Equal(
            "*[System[Provider[starts-with(@Name,'MSSQL')] and (EventID=18456) and TimeCreated[@SystemTime>='2026-12-09T04:00:00.000Z']]]",
            xpath);
    }
}
