#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Instala (ou reinstala) o fail2ban-mssql como serviço do Windows.
.EXAMPLE
    .\install.ps1 -BinaryPath C:\fail2ban-mssql\Fail2BanMssql.Service.exe
.EXAMPLE
    .\install.ps1 -Uninstall
#>
param(
    [string]$BinaryPath,
    [string]$ServiceName = 'fail2ban-mssql',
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
    Write-Host "As regras do firewall com o prefixo configurado continuam ativas. Remova-as com:"
    Write-Host "  Get-NetFirewallRule -DisplayName 'Fail2BanMssql_Block_*' | Remove-NetFirewallRule"
    return
}

if (-not $BinaryPath -or -not (Test-Path $BinaryPath)) {
    throw "Informe -BinaryPath com o caminho do Fail2BanMssql.Service.exe."
}

$fullPath = (Resolve-Path $BinaryPath).Path
New-Service -Name $ServiceName `
    -BinaryPathName "`"$fullPath`"" `
    -DisplayName 'fail2ban-mssql' `
    -Description 'Bloqueia no Firewall do Windows IPs com falhas de login repetidas no SQL Server.' `
    -StartupType Automatic | Out-Null

# Reinicia automaticamente em caso de falha.
sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null

Start-Service -Name $ServiceName
Write-Host "Serviço '$ServiceName' instalado e iniciado. Lembre-se de revisar DryRun no appsettings.json."
