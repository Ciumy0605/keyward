<div align="center">

<img src="frontend/public/icon.svg" alt="" width="76" height="76" />

# KeyWard

**La cassaforte condivisa del team: credenziali, note e documenti.**
Il server custodisce, non legge.

[Prova in 5 minuti](#prova-in-5-minuti) · [Crittografia](CRITTOGRAFIA.md) · [Sicurezza](SECURITY.md) · Licenza [MIT](LICENSE)

</div>

---

Credenziali, note e file condivisi dal team, cifrati **nel browser** prima di partire. Il backend
riceve solo testo cifrato: un dump completo del database non restituisce nemmeno una password.

Un solo team (staff interno), due ruoli — `admin` e `technician` — più un super-admin fisso.
Nello spirito di Passbolt, con note più ricche e una UX mobile che non fa rimpiangere il desktop.
Self-hosted e gratuito, licenza MIT: chiunque può usarlo, modificarlo e redistribuirlo, mantenendo l'avviso di copyright. L'interfaccia è in italiano.

> *English: KeyWard is a self-hosted, end-to-end encrypted password manager for teams
> (FastAPI + React + a Chromium extension). The UI is in Italian. Quick start below:
> `bash init.sh && docker compose up -d --build` in `deploy/onprem`.*

> **Il nome.** *KeyWard* è la **ward** della serratura: la sporgenza che lascia girare la chiave
> giusta e blocca tutte le altre. Più *keyword*, che è quello che il prodotto custodisce.

## Indice

- [Prova in 5 minuti](#prova-in-5-minuti)
- [Come funziona](#come-funziona)
- [Architettura](#architettura)
- [Crittografia](#crittografia)
- [Modello di accesso](#modello-di-accesso)
- [Sviluppo locale](#sviluppo-locale)
- [Estensione Chrome](#estensione-chrome)
- [Deploy](#deploy)
- [Struttura del repo](#struttura-del-repo)
- [Note](#note)

## Prova in 5 minuti

Serve solo [Docker](https://docs.docker.com/get-docker/) (con Compose) e circa 3 GB di RAM libera.

```bash
git clone https://github.com/Ciumy0605/keyward.git
cd keyward/deploy/onprem
bash init.sh                  # crea .env con segreti casuali e stampa email e password dell'admin
docker compose up -d --build  # il primo avvio scarica e compila: qualche minuto
```

Apri **https://localhost**: il certificato è autofirmato, il browser avvisa una volta. Accedi con
l'email e la password stampate da `init.sh`.

Le email (inviti, codici di verifica) **non partono**: finiscono nel log, da leggere con
`docker compose logs -f backend`. Per usarla davvero, in `.env`:

| Variabile | A cosa serve |
|---|---|
| `PUBLIC_URL` | l'indirizzo https che gli utenti aprono, scritto nei link delle email |
| `TLS_DIR` | cartella con `fullchain.pem` e `privkey.pem` (senza: autofirmato) |
| `EMAIL_TRANSPORT` | `smtp` (qualsiasi server, `SMTP_*`) o `graph` (Microsoft 365, `GRAPH_*`) |

Poi `docker compose up -d`. Backup e ripristino: `backup.sh` e `restore.sh` nella stessa cartella.

Note:
- Su Windows `init.sh` gira in Git Bash. Le porte 80 e 443 devono essere libere
  (altrimenti `HTTP_PORT`/`HTTPS_PORT` e `PUBLIC_URL=https://localhost:PORTA`).
- Il database è SQL Server 2022 Express (gratuito, 10 GB per database): l'immagine Microsoft
  richiede di accettarne la [EULA](https://go.microsoft.com/fwlink/?linkid=857698), già impostata
  nel compose. Su Mac con chip Apple serve l'emulazione Rosetta di Docker Desktop.
- Per fermare tutto: `docker compose down` (i dati restano nei volumi; `down -v` li cancella).

## Come funziona

```
password ──► chiave del vault ──► chiave privata RSA ──► [chiave del gruppo] ──► item-key ──► dati
  (tu)          (PBKDF2)              (nel browser)          (opzionale)          (AES)     (in chiaro)
```

Ogni anello apre il successivo, e **il primo non lascia mai il tuo dispositivo**. Il server vede la
catena solo dal terzo anello in poi, e solo in forma sigillata.

Condividere non significa alzare un flag di permesso: significa **consegnare una copia della
item-key**, sigillata con la chiave pubblica del destinatario. Da cui una proprietà scomoda ma
onesta — revocare vuol dire *cancellare* quella copia, non nasconderla.

## Architettura

| Componente | Stack | Deploy |
|---|---|---|
| `backend/` | FastAPI + SQLAlchemy | container Docker |
| `frontend/` | React + Vite + Tailwind + Zustand | file statici serviti da nginx |
| `browser-extension/` | Chromium MV3 (Chrome, Edge), vanilla JS + Web Crypto | Load unpacked |
| DB | SQL Server (Express nel container, o Azure SQL) | nessun SQLite, di proposito |
| File allegati | disco locale o Azure Blob Storage | solo ciphertext opaco |

## Crittografia

Dettaglio completo e ragionato in **[CRITTOGRAFIA.md](CRITTOGRAFIA.md)**. In sintesi:

| Scopo | Algoritmo | Parametri |
|---|---|---|
| Password di accesso | Argon2id | default della libreria, sale per utente |
| Chiave del vault dalla password | PBKDF2-HMAC-SHA-256 | 600.000 iterazioni → chiave 256 bit |
| Chiavi personali e di gruppo | RSA-OAEP | 2048 bit, SHA-256 |
| Contenuti | AES-256-GCM | IV 12 byte casuale, tag 128 bit |
| Item-key | Random crittografico | 256 bit, una per elemento |
| Secondo fattore | TOTP (RFC 6238) | 6 cifre, 30 secondi |
| Import KeePass | KDBX 4 (Argon2 via WebAssembly) | tutto nel browser |

Punti fermi:

- **Nessuna passphrase separata.** La chiave del vault deriva dalla password di login — un solo
  segreto, due usi che non si incontrano mai (il server ne vede solo l'impronta Argon2id).
- **La chiave privata sta sul server solo cifrata**, e vive in chiaro unicamente nella memoria della
  scheda del browser. Mai su disco, mai in `localStorage`.
- **Condivisione = ri-wrapping** della item-key. Nessuna decifratura lato server, mai.
- **Rimuovere un membro da un gruppo ruota la chiave del gruppo** — revoca crittografica vera, non
  un permesso tolto. Più membri rimossi insieme = **una sola rotazione**.
- **Cifrati i contenuti, non i metadati.** Alberatura, proprietà, condivisioni e audit log sono in
  chiaro. La ricerca è quindi interamente client-side: il server non può cercare ciò che non legge.

## Modello di accesso

- **Gli admin accedono a tutto**, per continuità operativa (auto-share + endpoint di reconcile).
  Scelta esplicita, non un buco: un vault di team che perde le credenziali con chi se ne va non
  serve a niente.
- **Un super-admin fisso** non eliminabile, non declassabile, non disattivabile (bootstrap da env).
- **La proprietà può stare su un gruppo**: i diritti seguono allora il proprietario corrente del
  gruppo, letto live. Cambiare proprietario al gruppo sposta i diritti su tutto ciò che possiede,
  senza toccare una riga.
- **Reset password ⇒ re-enroll.** La vecchia chiave privata è irrecuperabile per disegno: si genera
  una coppia nuova e gli item rientrano via pending-share evasi dagli altri client (in pratica
  sempre, grazie all'auto-share admin). Il **cambio volontario**, invece, è solo un ri-wrap: nessuna
  perdita.

## Sviluppo locale

Servono Python 3.12+, Node 20+, il driver
[ODBC 18 per SQL Server](https://learn.microsoft.com/sql/connect/odbc/download-odbc-driver-for-sql-server)
e un SQL Server: il più semplice è un container.

```bash
docker run -d --name keyward-sql -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='Dev-Passw0rd!' \
  -p 127.0.0.1:1433:1433 mcr.microsoft.com/mssql/server:2022-latest

# Backend
cd backend
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env    # poi DATABASE_URL, SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD
uvicorn app.main:app --reload --port 8000

# Frontend
cd frontend
npm install
npm run dev        # http://localhost:5173 — proxy /api → :8000
```

Esempio di `DATABASE_URL` per il container sopra (il database `keyward` va creato una volta,
per esempio con `sqlcmd`):

```
mssql+pyodbc://sa:Dev-Passw0rd!@127.0.0.1:1433/keyward?driver=ODBC+Driver+18+for+SQL+Server&Encrypt=yes&TrustServerCertificate=yes
```

Con `EMAIL_TRANSPORT=console` (il default di `.env.example`) inviti e codici finiscono nel
terminale di uvicorn.

Test backend (su un database `vault_test` che viene svuotato):

```bash
cd backend
pip install pytest httpx cryptography
TEST_ODBC='Driver={ODBC Driver 18 for SQL Server};Server=127.0.0.1,1433;Uid=sa;Pwd=Dev-Passw0rd!;Encrypt=yes;TrustServerCertificate=yes' pytest tests -q
```

## Registrazione con approvazione

Dal login, **Registrati** permette di inviare email e password (almeno 10 caratteri).
La richiesta è conservata separatamente dagli utenti: non consente login né accesso
al vault. Solo il super-admin corrente riceve la notifica. Tutti gli amministratori
possono approvare o rifiutare la richiesta in **Utenti → Richieste di registrazione**,
dopo il login.

L'approvazione crea un account **User** con la password scelta. Approvazione e rifiuto
inviano un'email di esito al candidato; nessuna email contiene password. La decisione
resta salvata anche se il server di posta non risponde: il pannello mostra l'errore e
permette **Riprova email**, senza ripetere la decisione o creare un secondo account.
Le richieste scadono dopo 30 giorni (`REGISTRATION_RETENTION_DAYS`) e sono rimosse
dalla pulizia giornaliera. L'hash della password viene eliminato dalla richiesta
appena esaminata. Il limite pubblico predefinito è 5 richieste/minuto e 30/ora per IP
(`REGISTRATION_RATE_LIMIT`). Richieste duplicate ricevono la stessa risposta generica
e non sostituiscono password né provocano nuove notifiche.

## Estensione per il browser

1. `chrome://extensions` (o `edge://extensions`) → **Modalità sviluppatore** → *Carica estensione
   non pacchettizzata* → cartella `browser-extension/`.
2. Nel popup, l'indirizzo del sito KeyWard (lo stesso che apri nel browser), poi login o riuso della
   sessione del sito → password per sbloccare.
3. Badge sui campi password → autofill.

Con il certificato autofirmato della prova, apri prima il sito nello stesso browser e accetta
l'avviso: l'estensione usa la stessa connessione.

La chiave privata esiste solo per la durata di un singolo sblocco e non viene mai persistita. Le
credenziali decifrate stanno in `chrome.storage.session` — memoria, azzerata alla chiusura del
browser — con auto-lock a tempo che si riarma a ogni uso. Serve a sopravvivere allo spegnimento del
service worker MV3 senza toccare il disco.

**Limiti v1:** sola lettura e autofill, niente MFA nell'estensione.

## Deploy

`deploy/onprem/`: Docker Compose con SQL Server, backend e nginx, come nella prova sopra, più
`backup.sh`/`restore.sh`. Per la produzione: un certificato vero in `TLS_DIR`, `PUBLIC_URL`, e un
trasporto email reale. Variabili del backend in
[`backend/.env.example`](backend/.env.example).

## Struttura del repo

```
backend/           FastAPI — API, modelli, accesso, audit
  app/routers/     auth, items, shares, groups, users, associations
  app/access.py    fonte di verità su proprietà e permessi
  tests/           pytest
frontend/          React + Vite
  src/crypto/      vaultCrypto.ts — tutta la crittografia client-side
  src/store/       Zustand: vault, filtri, reauth, import
browser-extension/ Chromium MV3
deploy/onprem/     Docker Compose, nginx, backup/restore
tools/             gestore del protocollo rdp:// per Windows
```

## Note

> [!NOTE]
> **Il rename a KeyWard è solo di facciata, di proposito.** Cookie (`vault_session`), tabelle
> (`vault_items`), rotte (`/api/vault/…`) e chiavi `localStorage` conservano il vecchio prefisso:
> sono identificatori tecnici, non il marchio.

Vulnerabilità: vedi [SECURITY.md](SECURITY.md). Licenza: [MIT](LICENSE), © 2026 Ciumy0605.
