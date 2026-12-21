<#
.SYNOPSIS
  Registra rdp:// per l'utente corrente, cosi' i link RDP di KeyWard aprono
  Connessione Desktop remoto. Senza diritti di amministratore.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-KeyWardRdp.ps1             # installa o aggiorna
  powershell -ExecutionPolicy Bypass -File .\Install-KeyWardRdp.ps1 -Uninstall  # rimuove
  powershell -ExecutionPolicy Bypass -File .\Install-KeyWardRdp.ps1 -Status     # mostra chi gestisce rdp://

.NOTES
  Nessuna pausa e codice di uscita 0/1: va bene anche per Intune (contesto Utente).
  Solo HKCU e %LOCALAPPDATA%: in contesto Sistema punterebbero al profilo sbagliato.
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [Parameter(ParameterSetName = 'Status')][switch]$Status
)
$ErrorActionPreference = 'Stop'

$target  = Join-Path $env:LOCALAPPDATA 'KeyWard'
$handler = Join-Path $target 'keyward-rdp.ps1'
$key     = 'HKCU:\Software\Classes\rdp'
$system  = [Environment]::GetFolderPath('System')

function Show-Status {
    foreach ($hive in 'HKCU', 'HKLM') {
        $cmd = "${hive}:\Software\Classes\rdp\shell\open\command"
        $value = if (Test-Path $cmd) { (Get-Item $cmd).GetValue('') } else { '(nessuno)' }
        Write-Output "$hive -> $value"
    }
    Write-Output ("Script KeyWard: " + $(if (Test-Path $handler) { $handler } else { 'assente' }))
    Write-Output 'HKCU vince su HKLM. Se HKCU non punta a keyward-rdp.ps1, i link vanno a un altro programma.'
}

if ($Status) { Show-Status; exit 0 }

if ($Uninstall) {
    Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $target -Recurse -Force -ErrorAction SilentlyContinue
    Write-Output 'Rimosso. I link rdp:// tornano a scaricare il file .rdp.'
    exit 0
}

try {
    New-Item $target -ItemType Directory -Force | Out-Null
    Copy-Item (Join-Path $PSScriptRoot 'keyward-rdp.ps1') $handler -Force
    # Resti delle versioni precedenti (VBScript, deprecato da Microsoft).
    Remove-Item (Join-Path $target 'keyward-rdp.vbs') -Force -ErrorAction SilentlyContinue

    # conhost --headless: lo script gira senza alcuna finestra, anche quando il
    # terminale predefinito e' Windows Terminal (che ignora -WindowStyle Hidden).
    $command = '"{0}\conhost.exe" --headless "{0}\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{1}" "%1"' -f $system, $handler

    New-Item "$key\shell\open\command" -Force | Out-Null
    Set-Item $key -Value 'URL:RDP Protocol'
    New-ItemProperty $key -Name 'URL Protocol' -Value '' -Force | Out-Null
    New-Item "$key\DefaultIcon" -Force | Out-Null
    Set-Item "$key\DefaultIcon" -Value "$system\mstsc.exe,0"
    Set-Item "$key\shell\open\command" -Value $command

    Write-Output 'Fatto. I link rdp:// di KeyWard ora aprono direttamente la connessione.'
    Write-Output 'Al primo click il browser chiede conferma: accetta e spunta l''opzione per non chiederlo piu''.'
    exit 0
} catch {
    Write-Error "Installazione non riuscita: $_"
    exit 1
}
