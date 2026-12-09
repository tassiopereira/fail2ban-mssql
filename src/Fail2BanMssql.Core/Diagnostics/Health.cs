namespace Fail2BanMssql.Core.Diagnostics;

public enum HealthStatus
{
    Ok,
    Warning,
    Failed,
}

public sealed record HealthResult(string Name, HealthStatus Status, string Message, EventCode? Code = null)
{
    public static HealthResult Ok(string name, string message) => new(name, HealthStatus.Ok, message);
}

/// <summary>Uma checagem de saúde, usada periodicamente pelo serviço e pelo comando "selftest".</summary>
public interface IHealthCheck
{
    string Name { get; }
    Task<IReadOnlyList<HealthResult>> CheckAsync(CancellationToken cancellationToken);
}
