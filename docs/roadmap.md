# Roadmap

## v0.1 (MVP)

- [x] Esqueleto da solução e arquitetura
- [x] Parser do evento 18456 baseado em parâmetros estruturados (sem texto traduzido)
- [x] FailureTracker (FindTime/MaxRetry por IP), whitelist CIDR, ban incremental
- [x] Persistência em SQLite
- [x] Firewall via COM com regras agrupadas e reconciliação (falta testar em máquina real)
- [ ] Deduplicar eventos entre leitura retroativa e tempo real (RecordId)
- [ ] Verificar se a auditoria de login do SQL Server está habilitada e avisar
- [ ] Log em arquivo e no Event Log próprio
- [ ] Fixtures reais em vários idiomas (en, pt-BR, es, de, fr, ja, zh)
- [ ] Script de instalação testado

## v0.2

- [ ] CLI (`f2b-mssql`) com named pipe e ACL só para administradores
- [ ] Comando `test-event` para validar eventos exportados

## v0.3

- [ ] Eventos adicionais: 17836, 17832 (pacotes malformados), 18452, 17806 (SSPI/Kerberos)
- [ ] Regras por state (ex.: login inexistente bane mais rápido)
- [ ] Notificações (webhook, e-mail)
- [ ] Instalador MSI e winget
- [ ] CI de release com binário assinado

## Depois

- [ ] Listas de bloqueio externas (AbuseIPDB)
