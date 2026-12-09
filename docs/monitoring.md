# Logs e monitoramento

O fail2ban-mssql grava o que faz em quatro lugares. Todos ficam em `%ProgramData%\fail2ban-mssql` por padrão.

| Onde | Para quê | Configuração |
|---|---|---|
| `logs\fail2ban-mssql-AAAAMMDD.log` | Diagnóstico: início, saúde, heartbeat, erros. Em `Debug`, cada falha de login | `Log.MinimumLevel` |
| `logs\actions-AAAAMMDD.log` | Só ações (ban/unban), sempre ligado, formato do fail2ban | sempre ativo |
| `logs\actions-AAAAMMDD.json` | As mesmas ações com todos os detalhes, uma linha JSON por evento | `Log.ActionsJson` |
| Visualizador de Eventos → **Logs de Aplicativos e Serviços → fail2ban-mssql** | Ações e alertas de saúde, com IDs fixos | `Log.EventLog` |
| `status.json` | Estado atual, atualizado a cada minuto | `Monitoring.StatusFile` |

Os arquivos trocam por dia e também ao atingir `Log.FileSizeLimitMB` (padrão 10 MB, gerando `_001`, `_002`...). São mantidos os `Log.RetainedFileCount` mais recentes (padrão 30) de cada log. O log do Visualizador de Eventos tem até `Log.EventLog.MaximumKilobytes` (padrão 20 MB) e sobrescreve os eventos mais antigos.

## Log da aplicação

Níveis padrão: `Error`, `Warning`, `Information` (padrão), `Debug`, `Verbose`. Para investigar, mude para `Debug` no `appsettings.json` e reinicie o serviço: cada falha de login passa a aparecer.

```
2026-12-09 10:00:00.123 -03:00 [INF] fail2ban-mssql 0.1.0 iniciado. MaxRetry=5, FindTime=00:10:00, BanTime=01:00:00, ...
2026-12-09 10:00:00.456 -03:00 [INF] Saúde OK: Auditoria de login do SQL Server: MSSQLSERVER: auditoria de login = só falhas.
2026-12-09 10:03:12.789 -03:00 [WRN] Ban 203.0.113.5 por 01:00:00 (login 'sa'; ban nº 1; expira 2026-12-09 11:03:12)
2026-12-09 10:15:00.000 -03:00 [INF] Heartbeat: ativo. Desde o último: 42 falha(s), 1 ban(s), 0 unban(s), 0 ignorada(s). ...
```

## Log de ações (formato fail2ban)

Uma linha por ação, no mesmo formato do `fail2ban.log`. Ferramentas que já leem o fail2ban (regras do Wazuh, Graylog, Splunk, scripts com `grep`) funcionam sem ajuste:

```
2026-12-09 10:03:12,789 fail2ban.actions        [4321]: NOTICE  [mssql] Ban 203.0.113.5
2026-12-09 11:03:13,001 fail2ban.actions        [4321]: NOTICE  [mssql] Unban 203.0.113.5
```

Em dry-run o jail aparece como `[mssql-dryrun]`, para não disparar alertas de ban real.

Com `"ActionsJson": true`, cada ação também vai para `actions-AAAAMMDD.json` (formato [CLEF](https://clef-json.org/), pronto para Seq, Elastic, Loki):

```json
{"@t":"2026-12-09T13:03:12.789Z","@mt":"{Action} {Ip}","Action":"Ban","Ip":"203.0.113.5","Jail":"mssql","Manual":false,"DryRun":false,"BanCount":1,"BannedAt":"...","ExpiresAt":"...","DurationSeconds":3600,"Reason":"login 'sa'"}
```

## Visualizador de Eventos: IDs fixos

Os IDs são contrato público: não mudam entre versões.

| ID | Nível | Quando |
|---|---|---|
| 1000 | Informação | Serviço iniciado (com a configuração efetiva) |
| 1001 | Informação | Serviço parado |
| 1002 | Informação | Heartbeat (padrão: a cada 15 min), com contadores |
| 1003 | Informação | `selftest` executado |
| 2001 | Aviso | **Ban** de um IP |
| 2002 | Informação | **Unban** (expirou ou manual) |
| 2003 | Aviso | IP em `IgnoreIp` atingiu o limite de falhas (não foi banido) |
| 3000 | Erro | Erro inesperado no serviço |
| 3001 | Erro | Auditoria de login do SQL Server desligada: nenhuma tentativa é detectada |
| 3002 | Erro | Firewall do Windows desligado em um perfil ativo |
| 3003 | Aviso | Regras do firewall diferentes do banco (a reconciliação corrige) |
| 3004 | Erro | Nenhuma instância do SQL Server configurada foi encontrada |
| 3099 | Erro | Uma checagem de saúde falhou ao rodar |

Sugestões de alerta:

- **Serviço parado ou travado:** nenhum evento 1002 nos últimos 30 min.
- **Proteção inoperante:** qualquer evento 3001, 3002 ou 3004.
- **Ataque em andamento:** muitos 2001 em pouco tempo.
- **Possível bloqueio indevido evitado:** 2003 (alguém da rede interna errando a senha repetidamente).

PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'fail2ban-mssql'; Id = 2001 } -MaxEvents 20
Get-WinEvent -FilterHashtable @{ LogName = 'fail2ban-mssql'; Level = 1, 2 } -MaxEvents 20   # erros e críticos
```

## status.json

Atualizado a cada minuto. Se `updatedAt` ficar parado por mais de alguns minutos, o serviço não está rodando.

```json
{
  "version": "0.1.0",
  "processId": 4321,
  "startedAt": "2026-12-09T13:00:00+00:00",
  "updatedAt": "2026-12-09T13:15:00+00:00",
  "dryRun": false,
  "health": "Ok",
  "counters": { "failures": 42, "ignored": 0, "bans": 1, "unbans": 0, "lastFailureAt": "...", "activeBans": 1 },
  "activeBans": [ { "ip": "203.0.113.5", "bannedAt": "...", "expiresAt": "...", "banCount": 1, "reason": "login 'sa'" } ],
  "healthChecks": [ { "name": "Firewall do Windows", "status": "Ok", "message": "...", "checkedAt": "..." } ]
}
```

Resumo legível pelo próprio executável:

```powershell
.\Fail2BanMssql.Service.exe status
```

## Checagens de saúde

Rodam ao iniciar e a cada `Monitoring.HealthCheckInterval` (padrão 1 h). Problemas vão para o log da aplicação, para o Visualizador de Eventos (IDs 3xxx) e para o `status.json`.

- **Auditoria de login do SQL Server**: cada instância precisa estar em "Failed logins only" ou "Both" (SSMS → Propriedades do servidor → Segurança). Sem isso, o evento 18456 não é gerado.
- **Firewall do Windows**: ligado em todos os perfis de rede ativos.
- **Regras x banco**: os IPs nas regras `Fail2BanMssql_Block_*` batem com os bans ativos.

## Autoteste

```powershell
.\Fail2BanMssql.Service.exe selftest
```

Verifica configuração, privilégios, pasta de logs, Visualizador de Eventos, banco, SQL Server e firewall, e mostra como as falhas de login das últimas 24 h deste servidor foram interpretadas (IPs, logins, instâncias). Não bloqueia ninguém. Código de saída 0 = sem falhas, 1 = alguma falha. Rode como administrador.

## Histórico

Bans encerrados há mais de `Storage.HistoryRetention` (padrão 90 dias) são apagados uma vez por dia. A contagem de reincidência por IP é mantida, então quem volta depois de meses continua recebendo ban mais longo.
