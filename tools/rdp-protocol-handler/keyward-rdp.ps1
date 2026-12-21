# Handler per i link rdp:// di KeyWard.
#
# Riceve l'URL dal browser, lo valida, costruisce un file .rdp temporaneo e
# avvia mstsc. Serve perche' Windows non sa da solo cosa fare con rdp://:
# mstsc.exe non registra nessun handler di protocollo.
#
# SICUREZZA. L'URL arriva da una credenziale del vault, quindi e' testo scritto
# da un collega e va trattato come non fidato. Un file .rdp puo' contenere
# direttive che eseguono programmi alla connessione (alternate shell) o che
# espongono i dischi locali all'host remoto (drivestoredirect). Quindi:
#   - dall'URL si leggono SOLO host, porta, utente e dominio;
#   - ogni valore e' validato con espressioni regolari strette;
#   - niente Invoke-Expression, niente concatenazione in una riga di comando:
#     i valori finiscono solo dentro un file .rdp, uno per riga, dopo la
#     rimozione dei caratteri di controllo;
#   - qualunque cosa non superi la validazione interrompe l'esecuzione.

#   - l'URL arriva come UN solo argomento posizionale (Install-KeyWardRdp.ps1
#     registra "%1" dopo -File): qualunque token in piu' vuol dire una riga di
#     comando manomessa e lo script non parte (CmdletBinding rifiuta gli extra).
[CmdletBinding()]
param([Parameter(Position = 0, Mandatory = $true)][string]$Url)

$ErrorActionPreference = 'Stop'

function Fail([string]$message) {
    [void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
    [System.Windows.Forms.MessageBox]::Show($message, 'KeyWard - RDP', 'OK', 'Warning')
    exit 1
}

# Toglie i caratteri di controllo: senza questo un CR/LF nell'URL potrebbe
# aprire una riga nuova nel .rdp e iniettare una direttiva.
function Clean([string]$value, [int]$maxLen = 256) {
    if ($null -eq $value) { return '' }
    $stripped = ($value -replace '[\x00-\x1F\x7F]', '').Trim()
    if ($stripped.Length -gt $maxLen) { $stripped = $stripped.Substring(0, $maxLen) }
    return $stripped
}

$raw = Clean $Url 2048
if ($raw -notmatch '^(?i)rdp://') { Fail "Non e' un link RDP:`n$raw" }
# Windows aggiunge una / in fondo all'URL prima di passarlo all'handler.
$body = $raw.Substring(6).TrimEnd('/')
if ([string]::IsNullOrWhiteSpace($body)) { Fail 'Link RDP vuoto.' }

$hostName = ''
$port = 3389
$user = ''
$domain = ''

if ($body -match '=[sib]:') {
    # Forma Microsoft: full%20address=s:host:3389&username=s:utente
    foreach ($pair in $body.Split('&')) {
        $eq = $pair.IndexOf('=')
        if ($eq -le 0) { continue }
        try {
            $key = [System.Uri]::UnescapeDataString($pair.Substring(0, $eq)).Trim().ToLowerInvariant()
            $val = [System.Uri]::UnescapeDataString($pair.Substring($eq + 1))
        } catch { continue }
        if ($val -match '^[sibSIB]:') { $val = $val.Substring(2) }
        switch ($key) {
            'full address' { $address = Clean $val }
            'fulladdress'  { $address = Clean $val }
            'username'     { $user = Clean $val 128 }
            'domain'       { $domain = Clean $val 64 }
        }
    }
    if (-not $address) { Fail "Link RDP senza indirizzo:`n$raw" }
} else {
    # Forme semplici: host, host:porta, utente@host[:porta]
    $authority = ($body -split '[/?#]')[0]
    $at = $authority.LastIndexOf('@')
    if ($at -gt 0) {
        # L'utente e' percent-encoded: DOMINIO\utente arriva come DOMINIO%5Cutente.
        $rawUser = $authority.Substring(0, $at)
        try { $rawUser = [System.Uri]::UnescapeDataString($rawUser) } catch { }
        $user = Clean $rawUser 128
        $address = Clean $authority.Substring($at + 1)
    } else {
        $address = Clean $authority
    }
}

# Separazione host/porta, IPv6 fra parentesi quadre incluso.
if ($address -match '^\[(?<h>[0-9A-Fa-f:.]+)\](:(?<p>\d{1,5}))?$') {
    $hostName = '[' + $Matches['h'] + ']'
    if ($Matches['p']) { $port = [int]$Matches['p'] }
} elseif ($address -match '^(?<h>[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)(:(?<p>\d{1,5}))?$') {
    $hostName = $Matches['h']
    if ($Matches['p']) { $port = [int]$Matches['p'] }
} else {
    Fail "Indirizzo non valido:`n$address"
}

if ($port -lt 1 -or $port -gt 65535) { Fail "Porta non valida: $port" }
# L'utente puo' contenere DOMINIO\utente o utente@dominio, niente altro.
if ($user -and $user -notmatch '^[A-Za-z0-9._\-\\@ ]+$') { Fail "Nome utente non valido: $user" }
if ($domain -and $domain -notmatch '^[A-Za-z0-9._-]+$') { Fail "Dominio non valido: $domain" }

$lines = @("full address:s:${hostName}:${port}")
if ($domain) { $lines += "domain:s:$domain" }
if ($user)   { $lines += "username:s:$user" }
# La password non puo' stare qui: il campo 'password 51:b:' vuole un blob DPAPI
# legato a utente e macchina. Windows la chiede, si incolla da KeyWard.
$lines += @(
    'prompt for credentials:i:1',
    'authentication level:i:2',
    'screen mode id:i:2',
    'redirectclipboard:i:1',
    'audiomode:i:0'
)

# NON usare $args: e' una variabile automatica di PowerShell.
$target = "$hostName" + ":" + $port
$tmp = $null

# Un file .rdp non firmato fa comparire a ogni avvio l'avviso "Impossibile
# identificare l'autore di questa connessione remota". Serve solo per portare
# utente e dominio: senza quelli si passa direttamente /v:, che imposta la
# destinazione senza file e quindi senza avviso.
if ($user -or $domain) {
    $tmp = Join-Path $env:TEMP ("keyward-" + [guid]::NewGuid().ToString('N') + '.rdp')
    # Unicode (UTF-16LE): la stessa codifica che mstsc usa quando salva un .rdp.
    Set-Content -Path $tmp -Value ($lines -join "`r`n") -Encoding Unicode
    # Il percorso va fra virgolette: con -ArgumentList array PowerShell 5.1 non
    # le aggiunge, e un profilo utente con uno spazio nel nome spezzerebbe
    # l'argomento in due. /v: accompagna comunque il file: se per qualsiasi
    # ragione non venisse letto, mstsc si aprirebbe senza destinazione — che e'
    # il modo peggiore di fallire, perche' sembra funzionare.
    $mstscArgs = @("`"$tmp`"", "/v:$target")
} else {
    $mstscArgs = @("/v:$target")
}

try {
    # Niente WaitForExit: mstsc deve vivere per conto suo. Aspettarlo terrebbe
    # in piedi questo script per tutta la connessione.
    Start-Process -FilePath 'mstsc.exe' -ArgumentList $mstscArgs
    if ($tmp) {
        # mstsc legge il file all'avvio; si cancella appena possibile per non
        # lasciare in giro nome host e utente.
        Start-Sleep -Seconds 5
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
} finally {
    if ($tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}
