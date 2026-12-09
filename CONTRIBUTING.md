# Contribuindo

Obrigado pelo interesse! Issues e pull requests são bem-vindos.

## Desenvolvimento

```powershell
dotnet build
dotnet test
```

- O código de domínio fica em `Fail2BanMssql.Core` e não deve depender de APIs do Windows.
- Todo código novo de parsing precisa de teste com fixture.
- Nunca use o texto formatado da mensagem do evento (`FormatDescription()`): ele muda com o idioma.

## Contribuindo com eventos de outros idiomas

As fixtures atuais são **sintéticas**. Eventos reais ajudam muito, principalmente de SQL Server em idiomas diferentes do inglês.

1. Abra o **Visualizador de Eventos** → *Logs do Windows* → *Aplicativo*.
2. Encontre um evento **18456** da origem `MSSQLSERVER` (ou `MSSQL$NOME`).
3. Aba **Detalhes** → **Modo XML** → copie o XML.
4. **Anonimize**: troque o IP por um da faixa de documentação (`203.0.113.x`, `198.51.100.x` ou `2001:db8::x`), o nome do computador e logins reais.
5. Salve em `tests/fixtures/events/18456-<idioma>-<motivo>.xml` e abra um PR, dizendo a versão do SQL Server.

Pelo PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 18456 } -MaxEvents 1 | ForEach-Object { $_.ToXml() }
```

## Publicando uma versão (mantenedores)

1. Atualize `docs/roadmap.md` e, se quiser, a `<Version>` em `Directory.Build.props` (a versão da tag tem prioridade no build).
2. Crie e envie a tag:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

O workflow `.github/workflows/release.yml` roda os testes, publica o executável único win-x64 e cria a GitHub Release com o `.zip` e o `.sha256`. Tags com sufixo (ex.: `v0.1.0-beta.1`) viram pre-release.
