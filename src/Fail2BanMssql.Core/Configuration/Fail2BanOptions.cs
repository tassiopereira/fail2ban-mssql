namespace Fail2BanMssql.Core.Configuration;

/// <summary>Raiz da configuração (seção "Fail2BanMssql" do appsettings.json).</summary>
public sealed class Fail2BanOptions
{
    public const string SectionName = "Fail2BanMssql";

    public JailOptions Jail { get; set; } = new();

    /// <summary>IPs ou redes (CIDR) que nunca serão banidos. Loopback nunca é banido, mesmo fora desta lista.</summary>
    public List<string> IgnoreIp { get; set; } = [];

    public FirewallOptions Firewall { get; set; } = new();

    public StorageOptions Storage { get; set; } = new();

    public LogOptions Log { get; set; } = new();

    public MonitoringOptions Monitoring { get; set; } = new();

    /// <summary>Quando true, só registra o que faria, sem tocar no firewall.</summary>
    public bool DryRun { get; set; }

    /// <summary>
    /// Aplica os padrões das listas depois do bind. As listas começam vazias porque o binder
    /// do .NET acrescenta (não substitui) itens a listas já preenchidas.
    /// </summary>
    public Fail2BanOptions Normalize()
    {
        Jail.Instances = Jail.Instances.Count == 0 ? ["*"] : Jail.Instances.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        Jail.EventIds = Jail.EventIds.Count == 0 ? [18456] : Jail.EventIds.Distinct().ToList();
        Jail.SqlPorts = Jail.SqlPorts.Count == 0 ? [1433] : Jail.SqlPorts.Distinct().ToList();
        IgnoreIp = IgnoreIp.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return this;
    }

    /// <summary>Nome do jail nos logs de ações (formato fail2ban).</summary>
    public const string JailName = "mssql";

    /// <summary>Pasta base de dados do serviço: %ProgramData%\fail2ban-mssql.</summary>
    public static string DefaultDataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "fail2ban-mssql");

    public static string ResolveDirectory(string configured, string defaultSubfolder) =>
        string.IsNullOrWhiteSpace(configured)
            ? Path.Combine(DefaultDataDirectory, defaultSubfolder)
            : Environment.ExpandEnvironmentVariables(configured);
}

public sealed class LogOptions
{
    /// <summary>Pasta dos arquivos de log. Vazio = %ProgramData%\fail2ban-mssql\logs.</summary>
    public string Directory { get; set; } = "";

    /// <summary>Nível do log da aplicação: Verbose, Debug, Information, Warning, Error. Debug mostra cada falha de login.</summary>
    public string MinimumLevel { get; set; } = "Information";

    /// <summary>Ao atingir este tamanho, o arquivo do dia é dividido (_001, _002...).</summary>
    public int FileSizeLimitMB { get; set; } = 10;

    /// <summary>Quantos arquivos de cada log são mantidos.</summary>
    public int RetainedFileCount { get; set; } = 30;

    /// <summary>Também grava o log de ações em JSON (actions-AAAAMMDD.json), uma linha por evento.</summary>
    public bool ActionsJson { get; set; }

    public EventLogOptions EventLog { get; set; } = new();
}

public sealed class EventLogOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>Log próprio em "Logs de Aplicativos e Serviços". A origem tem o mesmo nome.</summary>
    public string LogName { get; set; } = "fail2ban-mssql";

    /// <summary>Tamanho máximo do log no Visualizador de Eventos (sobrescreve os mais antigos).</summary>
    public int MaximumKilobytes { get; set; } = 20480;
}

public sealed class MonitoringOptions
{
    /// <summary>Intervalo do heartbeat (resumo com contadores no log e no Event Log).</summary>
    public TimeSpan HeartbeatInterval { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Intervalo das checagens de saúde (auditoria do SQL, firewall, regras x banco).</summary>
    public TimeSpan HealthCheckInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Arquivo JSON com o estado atual, atualizado a cada minuto. Vazio = %ProgramData%\fail2ban-mssql\status.json.</summary>
    public string StatusFile { get; set; } = "";
}

public sealed class JailOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>Instâncias monitoradas. "*" = todas (MSSQLSERVER e MSSQL$NOME).</summary>
    public List<string> Instances { get; set; } = [];

    public List<int> EventIds { get; set; } = [];

    public int MaxRetry { get; set; } = 5;

    public TimeSpan FindTime { get; set; } = TimeSpan.FromMinutes(10);

    public TimeSpan BanTime { get; set; } = TimeSpan.FromHours(1);

    public BanTimeIncrementOptions BanTimeIncrement { get; set; } = new();

    /// <summary>Logins que causam ban na primeira tentativa (ex.: sa, admin).</summary>
    public List<string> InstantBanLogins { get; set; } = [];

    public BlockScope BlockScope { get; set; } = BlockScope.SqlPortOnly;

    /// <summary>Portas bloqueadas quando BlockScope = SqlPortOnly.</summary>
    public List<int> SqlPorts { get; set; } = [];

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

    /// <summary>Bans encerrados há mais que isso são apagados. A contagem de reincidência por IP é mantida.</summary>
    public TimeSpan HistoryRetention { get; set; } = TimeSpan.FromDays(90);
}

public enum BlockScope
{
    SqlPortOnly,
    AllPorts,
}
