using System.Net;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Model;
using Fail2BanMssql.Core.Network;
using Fail2BanMssql.Core.Tracking;

namespace Fail2BanMssql.Core.Tests;

public class IpExtractorTests
{
    [Theory]
    [InlineData(" [CLIENT: 203.0.113.5]", "203.0.113.5")]
    [InlineData(" [CLIENTE: 203.0.113.5]", "203.0.113.5")]
    [InlineData(" [クライアント: 198.51.100.7]", "198.51.100.7")]
    [InlineData(" [CLIENT: 2001:db8::1]", "2001:db8::1")]
    [InlineData(" [CLIENT: ::ffff:192.0.2.10]", "192.0.2.10")]
    public void Extracts_ip_in_any_language(string text, string expected)
    {
        Assert.True(IpExtractor.TryExtract(text, out var ip));
        Assert.Equal(IPAddress.Parse(expected), ip);
    }

    [Theory]
    [InlineData(" [CLIENT: <local machine>]")]
    [InlineData(" [CLIENT: <named pipe>]")]
    [InlineData("")]
    [InlineData(null)]
    public void Returns_false_without_ip(string? text) =>
        Assert.False(IpExtractor.TryExtract(text, out _));
}

public class IgnoreListTests
{
    [Fact]
    public void Matches_cidr_and_single_ip()
    {
        var list = new IgnoreList(["10.0.0.0/8", "203.0.113.5", "2001:db8::/32"]);
        Assert.True(list.Contains(IPAddress.Parse("10.1.2.3")));
        Assert.True(list.Contains(IPAddress.Parse("203.0.113.5")));
        Assert.True(list.Contains(IPAddress.Parse("2001:db8::99")));
        Assert.False(list.Contains(IPAddress.Parse("203.0.113.6")));
    }
}

public class FailureTrackerTests
{
    private static readonly IPAddress Ip = IPAddress.Parse("203.0.113.5");
    private static readonly DateTimeOffset T0 = new(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);

    private static LoginFailure Fail(int seconds, string login = "user") =>
        new(T0.AddSeconds(seconds), Ip, login, 8, "MSSQLSERVER", 18456);

    [Fact]
    public void Bans_after_max_retry_within_find_time_even_with_different_logins()
    {
        var tracker = new FailureTracker(new JailOptions { MaxRetry = 3, FindTime = TimeSpan.FromMinutes(10) });
        Assert.False(tracker.Register(Fail(0, "a")));
        Assert.False(tracker.Register(Fail(10, "b")));
        Assert.True(tracker.Register(Fail(20, "c")));
    }

    [Fact]
    public void Old_failures_fall_out_of_window()
    {
        var tracker = new FailureTracker(new JailOptions { MaxRetry = 3, FindTime = TimeSpan.FromMinutes(1) });
        Assert.False(tracker.Register(Fail(0)));
        Assert.False(tracker.Register(Fail(10)));
        Assert.False(tracker.Register(Fail(120)));
    }

    [Fact]
    public void Instant_ban_login_bans_immediately()
    {
        var tracker = new FailureTracker(new JailOptions { InstantBanLogins = ["sa"] });
        Assert.True(tracker.Register(Fail(0, "SA")));
    }
}

public class BanTimeCalculatorTests
{
    [Theory]
    [InlineData(0, 1)]
    [InlineData(1, 2)]
    [InlineData(2, 4)]
    [InlineData(20, 168)] // limitado ao MaxBanTime (7 dias)
    public void Increments_and_caps(int previousBans, double expectedHours)
    {
        var options = new JailOptions { BanTime = TimeSpan.FromHours(1) };
        Assert.Equal(TimeSpan.FromHours(expectedHours), BanTimeCalculator.Calculate(options, previousBans));
    }
}
