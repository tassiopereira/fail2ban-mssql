# Configuração

Tudo fica na seção `Fail2BanMssql` do `appsettings.json`, ao lado do executável.

| Chave | Padrão | Descrição |
|---|---|---|
| `Jail.Enabled` | `true` | Liga/desliga o monitoramento |
| `Jail.Instances` | `["*"]` | Instâncias monitoradas (`MSSQLSERVER`, `SQLEXPRESS`...). `*` = todas |
| `Jail.EventIds` | `[18456]` | Eventos que contam como falha |
| `Jail.MaxRetry` | `5` | Falhas dentro de `FindTime` para banir |
| `Jail.FindTime` | `00:10:00` | Janela de contagem |
| `Jail.BanTime` | `01:00:00` | Duração do primeiro ban |
| `Jail.BanTimeIncrement.Enabled` | `true` | Reincidentes ficam mais tempo banidos |
| `Jail.BanTimeIncrement.Factor` | `2` | Multiplicador a cada reincidência |
| `Jail.BanTimeIncrement.MaxBanTime` | `7.00:00:00` | Limite do ban incremental |
| `Jail.InstantBanLogins` | `[]` | Logins que banem na primeira tentativa (ex.: `sa`) |
| `Jail.BlockScope` | `SqlPortOnly` | `SqlPortOnly` ou `AllPorts` |
| `Jail.SqlPorts` | `[1433]` | Portas bloqueadas em `SqlPortOnly` |
| `Jail.LookbackOnStart` | `00:10:00` | Período relido ao iniciar o serviço |
| `IgnoreIp` | loopback | IPs/CIDR que nunca são banidos |
| `Firewall.RulePrefix` | `Fail2BanMssql` | Prefixo das regras criadas |
| `Firewall.MaxIpsPerRule` | `1000` | IPs por regra do firewall |
| `Storage.DatabasePath` | `%ProgramData%\fail2ban-mssql\state.db` | Banco SQLite |
| `DryRun` | `false` (o appsettings de exemplo usa `true`) | Só registra, não bloqueia |

Os tempos usam o formato do .NET `TimeSpan`: `d.hh:mm:ss`.

> **Cuidado com `InstantBanLogins`:** se uma aplicação legítima usa `sa` e erra a senha, ela é banida na hora. Coloque os IPs das aplicações em `IgnoreIp`.
