namespace Fail2BanMssql.Core.Configuration;

/// <summary>Raiz da configuração (seção "Fail2BanMssql" do appsettings.json).</summary>
public sealed class Fail2BanOptions
{
    public const string SectionName = "Fail2BanMssql";

    public JailOptions Jail { get; set; } = new();

    /// <summary>IPs ou redes (CIDR) que nunca serão banidos.</summary>
    public List<string> IgnoreIp { get; set; } = ["127.0.0.0/8", "::1/128"];

    public FirewallOptions Firewall { get; set; } = new();

    public StorageOptions Storage { get; set; } = new();

    /// <summary>Quando true, só registra o que faria, sem tocar no firewall.</summary>
    public bool DryRun { get; set; }
}

public sealed class JailOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>Instâncias monitoradas. "*" = todas (MSSQLSERVER e MSSQL$NOME).</summary>
    public List<string> Instances { get; set; } = ["*"];

    public List<int> EventIds { get; set; } = [18456];

    public int MaxRetry { get; set; } = 5;

    public TimeSpan FindTime { get; set; } = TimeSpan.FromMinutes(10);

    public TimeSpan BanTime { get; set; } = TimeSpan.FromHours(1);

    public BanTimeIncrementOptions BanTimeIncrement { get; set; } = new();

    /// <summary>Logins que causam ban na primeira tentativa (ex.: sa, admin).</summary>
    public List<string> InstantBanLogins { get; set; } = [];

    public BlockScope BlockScope { get; set; } = BlockScope.SqlPortOnly;

    /// <summary>Portas bloqueadas quando BlockScope = SqlPortOnly.</summary>
    public List<int> SqlPorts { get; set; } = [1433];

    /// <summary>Ao iniciar, relê os eventos deste período para não perder tentativas.</summary>
    public TimeSpan LookbackOnStart { get; set; } = TimeSpan.FromMinutes(10);
}

public sealed class BanTimeIncrementOptions
{
    public bool Enabled { get; set; } = true;
    public double Factor { get; set; } = 2;
    public TimeSpan MaxBanTime { get; set; } = TimeSpan.FromDays(7);
}

public sealed class FirewallOptions
{
    public string RulePrefix { get; set; } = "Fail2BanMssql";
    public int MaxIpsPerRule { get; set; } = 1000;
}

public sealed class StorageOptions
{
    /// <summary>Caminho do banco SQLite. Vazio = %ProgramData%\fail2ban-mssql\state.db.</summary>
    public string DatabasePath { get; set; } = "";
}

public enum BlockScope
{
    SqlPortOnly,
    AllPorts,
}
