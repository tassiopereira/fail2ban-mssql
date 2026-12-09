using System.Net;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Model;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Storage;

/// <summary>
/// Persistência em SQLite para os bans sobreviverem a reinicializações.
///
/// Tabelas:
///   bans      — um registro por ban. status: 0 = ativo, 1 = removido manualmente, 2 = expirado.
///   offenders — um registro por IP com o total de bans; não é purgado, para manter a reincidência.
/// </summary>
public sealed class SqliteBanStore(IOptions<Fail2BanOptions> options) : IBanStore
{
    private const int StatusActive = 0;
    private const int StatusManual = 1;
    private const int StatusExpired = 2;

    private readonly string _path = ResolvePath(options.Value.Storage.DatabasePath);

    public string DatabasePath => _path;

    public static string ResolvePath(string configured) =>
        string.IsNullOrWhiteSpace(configured)
            ? Path.Combine(Fail2BanOptions.DefaultDataDirectory, "state.db")
            : Environment.ExpandEnvironmentVariables(configured);

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await using var connection = await OpenAsync(cancellationToken);
        await ExecuteAsync(connection, """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS bans (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip          TEXT    NOT NULL,
                banned_at   INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL,
                ended_at    INTEGER NULL,
                ban_count   INTEGER NOT NULL,
                reason      TEXT    NOT NULL,
                status      INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS ix_bans_ip ON bans(ip);
            CREATE INDEX IF NOT EXISTS ix_bans_status ON bans(status, expires_at);
            CREATE TABLE IF NOT EXISTS offenders (
                ip          TEXT    PRIMARY KEY,
                ban_count   INTEGER NOT NULL,
                last_ban_at INTEGER NOT NULL
            );
            """, cancellationToken);
    }

    public async Task<IReadOnlyList<BanEntry>> GetActiveBansAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT ip, banned_at, expires_at, ban_count, reason
            FROM bans
            WHERE status = 0 AND expires_at > $now
            ORDER BY expires_at
            """;
        command.Parameters.AddWithValue("$now", now.ToUnixTimeSeconds());

        var result = new Dictionary<IPAddress, BanEntry>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var ban = new BanEntry(
                IPAddress.Parse(reader.GetString(0)),
                DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(1)),
                DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(2)),
                reader.GetInt32(3),
                reader.GetString(4));
            result[ban.Address] = ban; // o que expira por último prevalece
        }

        return result.Values.ToList();
    }

    public async Task<int> GetPreviousBanCountAsync(IPAddress address, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COALESCE(MAX(ban_count), 0) FROM offenders WHERE ip = $ip";
        command.Parameters.AddWithValue("$ip", address.ToString());
        return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken));
    }

    public async Task AddBanAsync(BanEntry ban, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken);
        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                UPDATE bans SET status = 1, ended_at = $banned WHERE ip = $ip AND status = 0;
                INSERT INTO bans (ip, banned_at, expires_at, ban_count, reason, status)
                VALUES ($ip, $banned, $expires, $count, $reason, 0);
                INSERT INTO offenders (ip, ban_count, last_ban_at) VALUES ($ip, $count, $banned)
                ON CONFLICT(ip) DO UPDATE SET ban_count = excluded.ban_count, last_ban_at = excluded.last_ban_at;
                """;
            command.Parameters.AddWithValue("$ip", ban.Address.ToString());
            command.Parameters.AddWithValue("$banned", ban.BannedAt.ToUnixTimeSeconds());
            command.Parameters.AddWithValue("$expires", ban.ExpiresAt.ToUnixTimeSeconds());
            command.Parameters.AddWithValue("$count", ban.BanCount);
            command.Parameters.AddWithValue("$reason", ban.Reason);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
    }

    public async Task<bool> RemoveBanAsync(IPAddress address, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE bans SET status = $manual, ended_at = $now WHERE ip = $ip AND status = 0";
        command.Parameters.AddWithValue("$manual", StatusManual);
        command.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        command.Parameters.AddWithValue("$ip", address.ToString());
        return await command.ExecuteNonQueryAsync(cancellationToken) > 0;
    }

    public async Task<IReadOnlyList<IPAddress>> ExpireBansAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE bans SET status = $expired, ended_at = expires_at
            WHERE status = $active AND expires_at <= $now
            RETURNING ip
            """;
        command.Parameters.AddWithValue("$expired", StatusExpired);
        command.Parameters.AddWithValue("$active", StatusActive);
        command.Parameters.AddWithValue("$now", now.ToUnixTimeSeconds());

        var result = new HashSet<IPAddress>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            result.Add(IPAddress.Parse(reader.GetString(0)));
        }

        return result.ToList();
    }

    public async Task<int> PurgeHistoryAsync(DateTimeOffset olderThan, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM bans WHERE status <> 0 AND ended_at < $cutoff";
        command.Parameters.AddWithValue("$cutoff", olderThan.ToUnixTimeSeconds());
        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = _path,
            DefaultTimeout = 30,
        }.ToString());
        await connection.OpenAsync(cancellationToken);
        return connection;
    }

    private static async Task ExecuteAsync(SqliteConnection connection, string sql, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
