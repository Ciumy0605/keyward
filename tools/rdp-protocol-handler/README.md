# Apertura automatica dei link RDP

Con questo installato, il pulsante **Apri sessione** di KeyWard avvia direttamente
Connessione Desktop remoto. Senza, lo stesso pulsante scarica un file `.rdp` da aprire a mano.

## Perché serve

Una pagina web non può avviare `mstsc.exe`: nessun sito può eseguire un programma locale. L'unico
modo perché un link apra la sessione è che Windows sappia gestire lo schema `rdp://` — e di suo non
lo sa, perché `mstsc.exe` non registra alcun handler.

Alcuni browser offrono in alternativa una spunta *"apri sempre i file di questo tipo"* sui download,
che ottiene lo stesso risultato senza installare nulla. Non è disponibile ovunque: Microsoft Edge,
per esempio, non la propone.

## Installazione

Da PowerShell, nella cartella:

```powershell
powershell -ExecutionPolicy Bypass -File .\Install-KeyWardRdp.ps1
```

Al primo link RDP il browser chiede conferma: accettare e spuntare l'opzione per non richiederla.

Scrive in `HKEY_CURRENT_USER`, quindi **non servono diritti di amministratore** e vale solo per
l'utente che lo esegue. `keyward-rdp.ps1` viene copiato in `%LOCALAPPDATA%\KeyWard`. Rilanciarlo
aggiorna un'installazione precedente, anche quella con VBScript.

| Opzione | Cosa fa |
|---|---|
| *(nessuna)* | installa o aggiorna |
| `-Uninstall` | rimuove; i link tornano a scaricare il file `.rdp` |
| `-Status` | mostra quale programma gestisce oggi `rdp://` |

## Cosa aspettarsi al click

| Credenziale | Cosa succede |
|---|---|
| senza username | mstsc si apre e connette direttamente |
| con username | mstsc mostra prima l'avviso *«Impossibile identificare l'autore di questa connessione remota»* |

L'avviso non è un errore: compare perché il file `.rdp` che trasporta lo username non è firmato
digitalmente. Premere **Connetti** per proseguire. Senza username il file non viene creato e
l'avviso non compare.

Se mstsc si apre con il campo **Computer vuoto**, il link non è arrivato a questo handler: lanciare
lo script con `-Status`, e se HKCU non punta a `keyward-rdp.ps1`, reinstallare.

## Perché il registro chiama `conhost.exe --headless`

Chiamare `powershell.exe` direttamente non va bene: da Windows 11 il terminale predefinito è
Windows Terminal, che **ignora `-WindowStyle Hidden`**, e accanto alla sessione RDP resterebbe una
finestra di console vuota. `conhost.exe --headless` dà allo script una console senza finestra,
qualunque sia il terminale predefinito. Le versioni precedenti passavano da VBScript
(`wscript.exe`), che Microsoft ha deprecato e sta togliendo da Windows.

Lo script non aspetta la chiusura di `mstsc`: la sessione remota vive per conto suo e l'handler esce
subito dopo averla avviata.

## Distribuzione a tutto il team

### Intune: app Win32

Impacchettare questa cartella con `IntuneWinAppUtil.exe`, indicando `Install-KeyWardRdp.ps1` come
file di setup, poi configurare:

| Campo | Valore |
|---|---|
| Comando di installazione | `powershell.exe -ExecutionPolicy Bypass -File .\Install-KeyWardRdp.ps1` |
| Comando di disinstallazione | `powershell.exe -ExecutionPolicy Bypass -File .\Install-KeyWardRdp.ps1 -Uninstall` |
| Comportamento di installazione | **Utente** (non Sistema) |
| Rilevamento | File: percorso `%LOCALAPPDATA%\KeyWard`, file `keyward-rdp.ps1`, «Il file o la cartella esiste» |
| Codice di uscita | `0` = riuscito |

Lo script non chiede niente e non si ferma ad aspettare un tasto. Il comportamento **deve** essere
«Utente»: l'handler si registra in `HKEY_CURRENT_USER` e in `%LOCALAPPDATA%`, che in contesto
Sistema puntano al profilo sbagliato. Assegnare a gruppi di **utenti**, non di dispositivi.

### Prerequisiti verificati

L'handler richiede che PowerShell possa eseguire script. Su una macchina gestita conviene
controllare prima:

```powershell
Get-ExecutionPolicy -List          # MachinePolicy e UserPolicy devono essere Undefined
$ExecutionContext.SessionState.LanguageMode   # deve essere FullLanguage
Get-AppLockerPolicy -Effective     # nessuna regola che blocchi gli script
```

Se una GPO imposta l'execution policy a livello di macchina o utente, quella **prevale** sul
`-ExecutionPolicy Bypass` della chiave di registro. Con AppLocker o Constrained Language Mode lo
script non parte.

### Distribuzione a livello di macchina

Replicare le stesse chiavi sotto `HKEY_LOCAL_MACHINE\Software\Classes\rdp`, con lo script in un
percorso **non scrivibile dagli utenti** (per esempio `%ProgramFiles%\KeyWard`). Il vincolo non è
formale: se un utente può sostituire quello script, può far eseguire codice arbitrario a chiunque
clicchi un link RDP.

## Sicurezza

L'URL arriva da una credenziale del vault: è testo scritto da un collega e va trattato come non
fidato. Un file `.rdp` può contenere direttive che eseguono programmi alla connessione
(`alternate shell`) o che espongono i dischi locali all'host remoto (`drivestoredirect`).

`keyward-rdp.ps1` quindi:

- legge dall'URL **solo** host, porta, utente e dominio, scartando ogni altro parametro;
- valida ogni valore con espressioni regolari strette e si ferma al primo che non passa;
- rimuove i caratteri di controllo, così un CR/LF nell'URL non può aprire una riga nuova nel `.rdp`
  e iniettare una direttiva;
- non usa `Invoke-Expression` né costruisce righe di comando concatenando i valori.

L'URL arriva allo script come un solo argomento dopo `-File`, quindi non può diventare un'opzione
di PowerShell. Se una virgoletta nell'URL lo spezzasse in più argomenti, lo script rifiuta di partire.

La password non viene mai scritta nel file: il campo `password 51:b:` richiede un blob DPAPI legato
a utente e macchina. Windows la chiede all'avvio e si incolla da KeyWard, che l'ha già copiata negli
appunti.
