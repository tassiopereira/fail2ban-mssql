using System.Net;
using System.Text.RegularExpressions;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Model;
using Fail2BanMssql.Service.Logging;
using Fail2BanMssql.Windows.Firewall;
using Microsoft.Extensions.Configuration;
using Serilog.Events;

namespace Fail2BanMssql.Windows.Tests;

public class LoggingTests
{
    [Fact]
    public void Actions_log_uses_fail2ban_format_and_optional_json()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"f2b-logs-{Guid.NewGuid():N}");
        try
        {
            var options = new LogOptions { Directory = dir, ActionsJson = true };
            var ip = IPAddress.Parse("203.0.113.5");
            var now = DateTimeOffset.UtcNow;
            using (var log = new SerilogActionLog(LoggingSetup.CreateActionsLogger(options)))
            {
                log.Ban(new BanEntry(ip, now, now.AddHours(1), 1, "login 'sa'"), manual: false, dryRun: false);
                log.Unban(ip, UnbanReason.Expired, dryRun: false);
                log.Ban(new BanEntry(ip, now, now.AddHours(1), 2, "x"), manual: false, dryRun: true);
            }

            var lines = File.ReadAllLines(Directory.GetFiles(dir, "actions-*.log").Single());
            Assert.Equal(3, lines.Length);
            Assert.Matches(new Regex(@"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} fail2ban\.actions\s+\[\d+\]: NOTICE  \[mssql\] Ban 203\.0\.113\.5$"), lines[0]);
            Assert.EndsWith("NOTICE  [mssql] Unban 203.0.113.5", lines[1]);
            Assert.EndsWith("NOTICE  [mssql-dryrun] Ban 203.0.113.5", lines[2]);

            var json = File.ReadAllLines(Directory.GetFiles(dir, "actions-*.json").Single());
            Assert.Equal(3, json.Length);
            Assert.Contains("\"Action\":\"Ban\"", json[0]);
            Assert.Contains("\"Ip\":\"203.0.113.5\"", json[0]);
            Assert.Contains("\"DurationSeconds\":3600", json[0]);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Theory]
    [InlineData("Debug", LogEventLevel.Debug)]
    [InlineData("trace", LogEventLevel.Verbose)]
    [InlineData("Critical", LogEventLevel.Fatal)]
    [InlineData("", LogEventLevel.Information)]
    public void Parses_levels_from_both_conventions(string value, LogEventLevel expected) =>
        Assert.Equal(expected, LoggingSetup.ParseLevel(value));

    [Fact]
    public void Parses_firewall_remote_addresses_with_masks()
    {
        var set = WindowsFirewallProvider.ParseAddresses("203.0.113.5/255.255.255.255,2001:db8::42/128, 198.51.100.7");
        Assert.Equal(3, set.Count);
        Assert.Contains(IPAddress.Parse("2001:db8::42"), set);
        Assert.Empty(WindowsFirewallProvider.ParseAddresses("*"));
    }
}

public class ConfigurationBindingTests
{
    [Fact]
    public void Configured_lists_replace_defaults_instead_of_appending()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Fail2BanMssql:Jail:Instances:0"] = "SQLEXPRESS",
                ["Fail2BanMssql:Jail:SqlPorts:0"] = "14330",
            })
            .Build();

        var options = Fail2BanMssql.Service.ServiceHost.BindOptions(configuration);

        Assert.Equal(["SQLEXPRESS"], options.Jail.Instances);
        Assert.Equal([14330], options.Jail.SqlPorts);
        Assert.Equal([18456], options.Jail.EventIds);
        Assert.Empty(options.IgnoreIp);
    }
}
