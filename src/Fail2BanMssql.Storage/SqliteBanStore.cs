using System.Net;
using Fail2BanMssql.Core.Abstractions;
using Fail2BanMssql.Core.Configuration;
using Fail2BanMssql.Core.Model;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;

namespace Fail2BanMssql.Storage;

/// <summary>Persistência em SQLite para os bans sobreviverem a reinicializações.</summary>
public sealed class SqliteBanStore(IOptions<Fail2BanOptions> options) : IBanStore
{
    private readonly string _connectionString = new SqliteConnectionStringBuilder
    {
        DataSource = ResolvePath(options.Value.Storage.DatabasePath),
    }.ToString();

    public static string ResolvePath(string configured) =>
        string.IsNullOrWhiteSpace(configured)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "fail2ban-mssql",
                "state.db")
            : configured;

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(ResolvePath(options.Value.Storage.DatabasePath));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS bans (
                ip          TEXT    NOT NULL,
                banned_at   INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL,
                ban_count   INTEGER NOT NULL,
                reason      TEXT    NOT NULL,
                removed     INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS ix_bans_ip ON bans(ip);
            CREATE INDEX IF NOT EXISTS ix_bans_active ON bans(removed, expires_at);
            """;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<BanEntry>> GetActiveBansAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT ip, MIN(banned_at), MAX(expires_at), MAX(ban_count), reason
            FROM bans WHERE removed = 0 AND expires_at > $now
            GROUP BY ip
            """;
        command.Parameters.AddWithValue("$now", now.ToUnixTimeSeconds());

        var result = new List<BanEntry>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            result.Add(new BanEntry(
                IPAddress.Parse(reader.GetString(0)),
                DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(1)),
                DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(2)),
                reader.GetInt32(3),
                reader.GetString(4)));
        }

        return result;
    }

    public async Task<int> GetPreviousBanCountAsync(IPAddress address, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COALESCE(MAX(ban_count), 0) FROM bans WHERE ip = $ip";
        command.Parameters.AddWithValue("$ip", address.ToString());
        return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken));
    }

    public async Task AddBanAsync(BanEntry ban, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO bans (ip, banned_at, expires_at, ban_count, reason)
            VALUES ($ip, $banned, $expires, $count, $reason)
            """;
        command.Parameters.AddWithValue("$ip", ban.Address.ToString());
        command.Parameters.AddWithValue("$banned", ban.BannedAt.ToUnixTimeSeconds());
        command.Parameters.AddWithValue("$expires", ban.ExpiresAt.ToUnixTimeSeconds());
        command.Parameters.AddWithValue("$count", ban.BanCount);
        command.Parameters.AddWithValue("$reason", ban.Reason);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task RemoveBanAsync(IPAddress address, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE bans SET removed = 1 WHERE ip = $ip AND removed = 0";
        command.Parameters.AddWithValue("$ip", address.ToString());
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        return connection;
    }
}
