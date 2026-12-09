using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Service.Logging;
using Fail2BanMssql.Service.Monitoring;
using Fail2BanMssql.Storage;
using Fail2BanMssql.Windows.EventLog;
using Fail2BanMssql.Windows.Firewall;
using Fail2BanMssql.Windows.Health;
using Microsoft.Extensions.Hosting.WindowsServices;
using Serilog;

namespace Fail2BanMssql.Service;

public static class ServiceHost
{
    public const string ServiceName = "fail2ban-mssql";

    /// <summary>Lê o appsettings.json ao lado do executável (o diretório atual de um serviço é System32).</summary>
    public static IConfiguration LoadConfiguration(string[]? args = null) =>
        new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json", optional: false, reloadOnChange: false)
            .AddEnvironmentVariables("FAIL2BAN_MSSQL_")
            .AddCommandLine(args ?? [])
            .Build();

    public static Fail2BanOptions BindOptions(IConfiguration configuration)
    {
        var options = new Fail2BanOptions();
        configuration.GetSection(Fail2BanOptions.SectionName).Bind(options);
        return options.Normalize();
    }

    /// <summary>Serviços comuns ao serviço e aos comandos (selftest, ban, unban).</summary>
    public static void AddFail2Ban(this IServiceCollection services, IConfiguration configuration, IEventJournal journal, IActionLog actionLog)
    {
        services.Configure<Fail2BanOptions>(configuration.GetSection(Fail2BanOptions.SectionName));
        services.PostConfigure<Fail2BanOptions>(o => o.Normalize());
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(journal);
        services.AddSingleton(actionLog);
        services.AddSingleton<ServiceStats>();
        services.AddSingleton<IBanStore, SqliteBanStore>();
        services.AddSingleton<IFirewallProvider, WindowsFirewallProvider>();
        services.AddSingleton<IFailureSource, EventLogFailureSource>();
        services.AddSingleton<BanManager>();
        services.AddSingleton<IHealthCheck, SqlAuditHealthCheck>();
        services.AddSingleton<IHealthCheck, FirewallEnabledHealthCheck>();
        services.AddSingleton<IHealthCheck, FirewallSyncHealthCheck>();
        services.AddSingleton<HealthMonitor>();
    }

    public static async Task<int> RunAsync(string[] args)
    {
        var configuration = LoadConfiguration(args);
        var options = BindOptions(configuration);

        using var journal = new WindowsEventJournal(options.Log.EventLog);
        var appLogger = LoggingSetup.CreateApplicationLogger(options.Log, journal, console: !WindowsServiceHelpers.IsWindowsService());
        using var actionLog = new SerilogActionLog(LoggingSetup.CreateActionsLogger(options.Log));
        Log.Logger = appLogger;

        try
        {
            if (journal.InitializationError is { } error)
            {
                Log.Warning("Visualizador de Eventos indisponível: {Error}", error);
            }

            var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
            {
                Args = args,
                ContentRootPath = AppContext.BaseDirectory,
                Configuration = new ConfigurationManager(),
            });
            builder.Configuration.AddConfiguration(configuration);

            builder.Services.AddWindowsService(o => o.ServiceName = ServiceName);
            builder.Logging.ClearProviders();
            builder.Services.AddSerilog(appLogger, dispose: false);
            builder.Services.AddFail2Ban(configuration, journal, actionLog);
            builder.Services.AddSingleton<StartupGate>();
            builder.Services.AddHostedService<MonitorWorker>();
            builder.Services.AddHostedService<MaintenanceWorker>();

            await builder.Build().RunAsync();
            return 0;
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "O serviço parou por um erro");
            return 1;
        }
        finally
        {
            await Log.CloseAndFlushAsync();
        }
    }
}
