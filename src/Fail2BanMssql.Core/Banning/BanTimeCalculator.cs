using Fail2BanMssql.Core.Configuration;

namespace Fail2BanMssql.Core.Banning;

/// <summary>Ban incremental (como bantime.increment do fail2ban): BanTime * Factor^(bans anteriores), até MaxBanTime.</summary>
public static class BanTimeCalculator
{
    public static TimeSpan Calculate(JailOptions options, int previousBans)
    {
        var increment = options.BanTimeIncrement;
        if (!increment.Enabled || previousBans <= 0)
        {
            return options.BanTime;
        }

        var ticks = options.BanTime.Ticks * Math.Pow(increment.Factor, previousBans);
        return ticks >= increment.MaxBanTime.Ticks
            ? increment.MaxBanTime
            : TimeSpan.FromTicks((long)ticks);
    }
}
