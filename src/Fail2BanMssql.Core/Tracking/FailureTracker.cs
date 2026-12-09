using System.Net;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Model;

namespace Fail2BanMssql.Core.Tracking;

/// <summary>
/// Conta falhas por IP dentro da janela FindTime. Conta por IP (e não por IP+login),
/// para pegar "spray" de vários logins diferentes vindos do mesmo endereço.
/// </summary>
public sealed class FailureTracker(JailOptions options)
{
    private readonly Dictionary<IPAddress, Queue<DateTimeOffset>> _failures = [];
    private readonly HashSet<string> _instantBanLogins =
        new(options.InstantBanLogins, StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();

    /// <summary>Registra a falha e retorna true se o IP deve ser banido agora.</summary>
    public bool Register(LoginFailure failure)
    {
        if (_instantBanLogins.Contains(failure.Login))
        {
            Reset(failure.Address);
            return true;
        }

        lock (_lock)
        {
            if (!_failures.TryGetValue(failure.Address, out var times))
            {
                times = new Queue<DateTimeOffset>();
                _failures[failure.Address] = times;
            }

            times.Enqueue(failure.Timestamp);
            var windowStart = failure.Timestamp - options.FindTime;
            while (times.Count > 0 && times.Peek() < windowStart)
            {
                times.Dequeue();
            }

            if (times.Count >= options.MaxRetry)
            {
                _failures.Remove(failure.Address);
                return true;
            }

            return false;
        }
    }

    public void Reset(IPAddress address)
    {
        lock (_lock)
        {
            _failures.Remove(address);
        }
    }

    /// <summary>Remove IPs sem falhas recentes, para a memória não crescer indefinidamente.</summary>
    public void Prune(DateTimeOffset now)
    {
        var windowStart = now - options.FindTime;
        lock (_lock)
        {
            foreach (var (ip, times) in _failures.ToArray())
            {
                while (times.Count > 0 && times.Peek() < windowStart)
                {
                    times.Dequeue();
                }

                if (times.Count == 0)
                {
                    _failures.Remove(ip);
                }
            }
        }
    }
}
