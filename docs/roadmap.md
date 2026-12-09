# Roadmap

## v0.1 (MVP)

- [x] Esqueleto da solução e arquitetura
- [x] Parser do evento 18456 baseado em parâmetros estruturados (sem texto traduzido)
- [x] FailureTracker (FindTime/MaxRetry por IP), whitelist CIDR, ban incremental
- [x] Persistência em SQLite
- [x] Firewall via COM com regras agrupadas e reconciliação (falta testar em máquina real)
- [x] Deduplicar eventos entre leitura retroativa e tempo real (RecordId)
- [x] Verificar se a auditoria de login do SQL Server está habilitada e avisar
- [x] Log da aplicação e log de ações (formato fail2ban + JSON) com rotação e retenção
- [x] Log próprio no Visualizador de Eventos com IDs fixos
- [x] Heartbeat, status.json, checagens de saúde e comando `selftest`
- [x] Comandos `ban`, `unban` e `status`
- [x] Purga do histórico mantendo reincidência
- [ ] Testar bloqueio real no firewall em servidor (v0.1.0-alpha.1)
- [ ] Fixtures reais em vários idiomas (já temos pt-BR; faltam en, es, de, fr, ja, zh)

## v0.2

- [ ] CLI (`f2b-mssql`) com named pipe e ACL só para administradores (hoje os comandos acessam o banco direto)
- [ ] Comando `test-event` para validar eventos exportados

## v0.3

- [ ] Eventos adicionais: 17836, 17832 (pacotes malformados), 18452, 17806 (SSPI/Kerberos)
- [ ] Ler o state do erro (ex.: login inexistente bane mais rápido). O Event Log não traz o state; exigiria ler o ERRORLOG do SQL Server
- [ ] Notificações (webhook, e-mail)
- [ ] Instalador MSI e winget
- [ ] CI de release com binário assinado

## Depois

- [ ] Listas de bloqueio externas (AbuseIPDB)
