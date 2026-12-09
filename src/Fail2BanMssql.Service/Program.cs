using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Banning;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Service;
using Fail2BanMssql.Storage;
using Fail2BanMssql.Windows.EventLog;
using Fail2BanMssql.Windows.Firewall;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(o => o.ServiceName = "fail2ban-mssql");
builder.Services.Configure<Fail2BanOptions>(builder.Configuration.GetSection(Fail2BanOptions.SectionName));

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IBanStore, SqliteBanStore>();
builder.Services.AddSingleton<IFirewallProvider, WindowsFirewallProvider>();
builder.Services.AddSingleton<IFailureSource, EventLogFailureSource>();
builder.Services.AddSingleton<BanManager>();

builder.Services.AddHostedService<MonitorWorker>();
builder.Services.AddHostedService<UnbanWorker>();

builder.Build().Run();
