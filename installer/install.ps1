#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Instala (ou reinstala) o fail2ban-mssql como serviço do Windows.
.DESCRIPTION
    Roda o selftest (que também cria o log "fail2ban-mssql" no Visualizador de Eventos),
    registra o serviço com reinício automático em caso de falha e o inicia.
.EXAMPLE
    .\install.ps1
.EXAMPLE
    .\install.ps1 -BinaryPath C:\fail2ban-mssql\Fail2BanMssql.Service.exe
.EXAMPLE
    .\install.ps1 -Uninstall
#>
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot 'Fail2BanMssql.Service.exe'),
    [string]$ServiceName = 'fail2ban-mssql',
    [switch]$SkipSelfTest,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force }
    sc.exe delete $ServiceName | Out-Null
    Write-Host "Serviço '$ServiceName' removido."
}

if ($Uninstall) {
    Write-Host ""
    Write-Host "As regras do firewall continuam ativas. Para removê-las:"
    Write-Host "  Get-NetFirewallRule -DisplayName 'Fail2BanMssql_Block_*' | Remove-NetFirewallRule"
    Write-Host "Logs, banco e status ficam em $env:ProgramData\fail2ban-mssql. Para remover o log do Visualizador de Eventos:"
    Write-Host "  Remove-EventLog -LogName 'fail2ban-mssql'"
    return
}

if (-not (Test-Path $BinaryPath)) {
    throw "Executável não encontrado: $BinaryPath. Informe -BinaryPath."
}
$fullPath = (Resolve-Path $BinaryPath).Path

if (-not $SkipSelfTest) {
    & $fullPath selftest
    if ($LASTEXITCODE -ne 0) {
        throw "O selftest encontrou falhas. Corrija e rode de novo (ou use -SkipSelfTest para instalar mesmo assim)."
    }
}

New-Service -Name $ServiceName `
    -BinaryPathName "`"$fullPath`"" `
    -DisplayName 'fail2ban-mssql' `
    -Description 'Bloqueia no Firewall do Windows IPs com falhas de login repetidas no SQL Server.' `
    -StartupType Automatic | Out-Null

# Reinicia automaticamente em caso de falha.
sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null

Start-Service -Name $ServiceName
Write-Host ""
Write-Host "Serviço '$ServiceName' instalado e iniciado."
Write-Host "  Status:  & '$fullPath' status"
Write-Host "  Logs:    $env:ProgramData\fail2ban-mssql\logs"
Write-Host "  Eventos: Visualizador de Eventos > Logs de Aplicativos e Serviços > fail2ban-mssql"
Write-Host "Revise 'DryRun' no appsettings.json: enquanto for true, nada é bloqueado."
