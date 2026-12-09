# fail2ban-mssql

[![build](https://github.com/tassiopereira/fail2ban-mssql/actions/workflows/build.yml/badge.svg)](https://github.com/tassiopereira/fail2ban-mssql/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/tassiopereira/fail2ban-mssql?include_prereleases)](https://github.com/tassiopereira/fail2ban-mssql/releases/latest)

Serviço Windows que monitora tentativas de login com falha no **SQL Server** e bloqueia automaticamente o IP de origem no **Firewall do Windows**, liberando o acesso depois de um tempo, no estilo do [fail2ban](https://github.com/fail2ban/fail2ban).

> Projeto independente, sem relação com o fail2ban original. Status: **em desenvolvimento (pré v0.1)**.

## Por que

Servidores SQL Server expostos à internet recebem ataques de força bruta constantes (principalmente contra `sa`). O fail2ban-mssql é:

- **Focado só em SQL Server**, leve e sem dependências (binário único .NET 10).
- **Independente do idioma**: funciona com o SQL Server em qualquer língua (português, inglês, japonês...), porque nunca lê o texto da mensagem.
- **Configurável no estilo fail2ban**: `MaxRetry`, `FindTime`, `BanTime`, ban incremental, whitelist com CIDR e dry-run.

## Como funciona

```
Event Log ──► EventLogFailureSource ──► MssqlEventParser ──► FailureTracker ──► BanManager ──► WindowsFirewallProvider
(18456)       (EventLogWatcher,          (IP, login,           (janela FindTime,   (BanTime,      (regras agrupadas
               sem polling)               sem texto traduzido)  MaxRetry por IP)    whitelist,      Fail2BanMssql_Block_NNN)
                                                                                    incremental)
                                                                                        │
                                                                                 SqliteBanStore
                                                                                        │
                                                                     UnbanWorker (reconcilia a cada minuto)
```

### Independência de idioma

O evento **18456** (falha de login) tem parâmetros estruturados:

| Parâmetro | Conteúdo | Traduzido? |
|---|---|---|
| `Data[0]` | login (`sa`, `admin`...) | não |
| `Data[1]` | motivo ("Password did not match..." / "A senha não corresponde...") | **sim, ignorado** |
| `Data[2]` | `[CLIENT: 203.0.113.5]` | o rótulo sim, o IP não |
| `Binary` | nº do erro, severidade, servidor e banco | não |

O IP é extraído por regex e validado com `IPAddress.TryParse`, sem depender do literal `CLIENT:`. Conexões locais (`<local machine>`, named pipe) são ignoradas. O *state* do erro não vem no evento do Windows (só no ERRORLOG do SQL Server), então o motivo exato da falha não é usado.

### Firewall

- Usa a API COM `HNetCfg.FwPolicy2`, muito mais rápida que `netsh`/PowerShell.
- Agrupa IPs em regras `{Prefixo}_Block_001`, `_002`... (até `MaxIpsPerRule` IPs por regra).
- **Reconciliação** é o único caminho de alteração: o serviço aplica o estado completo do SQLite e remove regras órfãs com o prefixo. Isso também acontece ao iniciar.

## Requisitos

- Windows Server 2016+ ou Windows 10+
- SQL Server com auditoria de login em **"Failed logins only"** ou **"Both"** (padrão)
- Executar como serviço com privilégios de administrador (para alterar o firewall)

## Configuração

Veja [`src/Fail2BanMssql.Service/appsettings.json`](src/Fail2BanMssql.Service/appsettings.json) e [docs/configuration.md](docs/configuration.md). O padrão vem com `"DryRun": true`: o serviço só registra o que faria até você mudar para `false`.

## Compilar e testar

```powershell
dotnet build
dotnet test
dotnet publish src/Fail2BanMssql.Service -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

## Instalação

1. Baixe o `.zip` da **[última release](https://github.com/tassiopereira/fail2ban-mssql/releases/latest)**. O executável é autocontido: não precisa instalar o .NET.
2. Extraia em uma pasta fixa, por exemplo `C:\fail2ban-mssql`.
3. Revise o `appsettings.json` (ele vem com `"DryRun": true`).
4. Em um PowerShell como administrador, na pasta extraída:

```powershell
.\Fail2BanMssql.Service.exe selftest   # confere SQL Server, firewall, logs e lê as falhas das últimas 24 h
.\install.ps1                          # instala e inicia o serviço
.\Fail2BanMssql.Service.exe status     # estado atual e bans ativos
```

Para remover: `.\install.ps1 -Uninstall`.

Comandos do executável: `selftest`, `status`, `ban <ip>`, `unban <ip>`, `version`, `help`.

Cada release traz um arquivo `.sha256` para conferir o download:

```powershell
(Get-FileHash .\fail2ban-mssql-*-win-x64.zip -Algorithm SHA256).Hash
```

## Logs e monitoramento

Tudo fica em `%ProgramData%\fail2ban-mssql`:

- `logs\fail2ban-mssql-AAAAMMDD.log`: log da aplicação (nível `Information`; use `Debug` para ver cada falha de login).
- `logs\actions-AAAAMMDD.log`: só bans e unbans, no formato do fail2ban (`NOTICE  [mssql] Ban 203.0.113.5`). JSON opcional.
- Visualizador de Eventos → *Logs de Aplicativos e Serviços* → **fail2ban-mssql**: ações e alertas com IDs fixos (2001 ban, 2002 unban, 3001 auditoria do SQL desligada...).
- `status.json`: estado atual, atualizado a cada minuto, com heartbeat a cada 15 min.

Detalhes, IDs de evento e sugestões de alerta em [docs/monitoring.md](docs/monitoring.md).

## Estrutura

```
src/
  Fail2BanMssql.Core/       domínio: tracker, ban manager, whitelist, config (sem dependência de Windows)
  Fail2BanMssql.Windows/    Event Log (watcher + parser) e Firewall do Windows (COM)
  Fail2BanMssql.Storage/    SQLite (bans, histórico, reincidência)
  Fail2BanMssql.Service/    Worker Service (Windows Service), logs, monitoramento e comandos (selftest, status, ban, unban)
  Fail2BanMssql.Cli/        CLI por named pipe (planejado para v0.2)
tests/
  fixtures/events/          XMLs de eventos 18456 em vários idiomas (contribua com os seus!)
installer/                  script de instalação do serviço
docs/                       documentação e roadmap
```

## Roadmap

Veja [docs/roadmap.md](docs/roadmap.md).

## Contribuindo

Contribuições são bem-vindas, especialmente **eventos 18456 exportados de SQL Servers em outros idiomas**. Veja [CONTRIBUTING.md](CONTRIBUTING.md).

## Licença

[MIT](LICENSE)
