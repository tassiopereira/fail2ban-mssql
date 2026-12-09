using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Diagnostics;
using Fail2BanMssql.Core.Model;

namespace Fail2BanMssql.Service.Monitoring;

/// <summary>Conteúdo do status.json, atualizado a cada minuto para monitoramento externo.</summary>
public sealed record StatusReport(
    string Version,
    int ProcessId,
    DateTimeOffset StartedAt,
    DateTimeOffset UpdatedAt,
    bool DryRun,
    string Health,
    StatusCounters Counters,
    IReadOnlyList<StatusBan> ActiveBans,
    IReadOnlyList<StatusHealth> HealthChecks);

public sealed record StatusCounters(long Failures, long Ignored, long Bans, long Unbans, DateTimeOffset? LastFailureAt, int ActiveBans);

public sealed record StatusBan(string Ip, DateTimeOffset BannedAt, DateTimeOffset ExpiresAt, int BanCount, string Reason)
{
    public static StatusBan From(BanEntry b) => new(b.Address.ToString(), b.BannedAt, b.ExpiresAt, b.BanCount, b.Reason);
}

public sealed record StatusHealth(string Name, string Status, string Message, DateTimeOffset CheckedAt);

public static class StatusFile
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Version =>
        typeof(StatusFile).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? "?";

    public static string ResolvePath(MonitoringOptions options) =>
        string.IsNullOrWhiteSpace(options.StatusFile)
            ? Path.Combine(Fail2BanOptions.DefaultDataDirectory, "status.json")
            : Environment.ExpandEnvironmentVariables(options.StatusFile);

    /// <summary>Grava em arquivo temporário e troca, para quem lê nunca ver um JSON pela metade.</summary>
    public static async Task WriteAsync(string path, StatusReport report, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        await using (var stream = File.Create(temp))
        {
            await JsonSerializer.SerializeAsync(stream, report, JsonOptions, cancellationToken);
        }

        File.Move(temp, path, overwrite: true);
    }

    public static string Overall(IEnumerable<HealthResult> results)
    {
        var list = results.ToList();
        return list.Any(r => r.Status == HealthStatus.Failed) ? "Failed"
            : list.Any(r => r.Status == HealthStatus.Warning) ? "Warning"
            : "Ok";
    }
}
