# Come funziona la crittografia di KeyWard

Documento divulgativo. Spiega il modello di sicurezza del sito a parole, senza riferimenti al codice.
Destinatari: chi deve capire cosa il sistema protegge, da chi, e a quali condizioni.

---

## 1. L'idea di fondo: il server non sa niente

KeyWard è una cassaforte *a conoscenza zero* per credenziali, note e documenti. Significa una
cosa sola, ma pesante: **il server
non è mai in grado di leggere le password che custodisce**. Non "non le legge per policy", non "le
legge solo se autorizzato": non ne ha materialmente i mezzi.

Tutta la crittografia avviene dentro il browser dell'utente. Quando salvi una credenziale, il
browser la cifra *prima* di spedirla. Quello che viaggia sulla rete e quello che finisce nel
database sono byte indistinguibili da rumore casuale. Il server li riceve, li archivia, li
ridistribuisce a chi ha diritto — e non ha modo di aprirli.

La conseguenza pratica, e va detta subito: **se un amministratore di sistema con accesso completo al
database facesse un dump di tutto, otterrebbe un archivio inutile.** Nessuna password, nessuna nota,
nessun file leggibile. Questa è la garanzia principale che il prodotto offre.

L'altra faccia della medaglia arriva più avanti, al punto 8: se il server non può leggere, il server
non può nemmeno recuperare. Chi dimentica la propria password perde l'accesso ai propri dati, e
nessuno — nemmeno il fornitore — può rimediare.

---

## 2. Due password che non vanno confuse

Il punto che genera più fraintendimenti. Nel sistema esistono due password con due destini
completamente diversi.

**La password di accesso** è quella che digiti nella schermata di login. Serve a dimostrare al
server che sei tu — ma **al server non arriva**. Il browser (o l'estensione) ne ricava prima una
*chiave di accesso*, con PBKDF2-SHA256 a 600.000 iterazioni e un sale legato al tuo indirizzo email,
e manda solo quella. Il server non conserva nemmeno la chiave di accesso: ne conserva un'*impronta*
calcolata con Argon2, un algoritmo progettato apposta per essere lento e costoso da attaccare.
L'impronta è a senso unico, e la chiave di accesso a sua volta: dall'impronta non si torna alla
chiave, dalla chiave non si torna alla password se non provando password a una a una, al costo di
600.000 iterazioni per tentativo.

**La stessa password è anche la chiave del tuo vault.** La password viene macinata dal browser una
seconda volta — con un sale diverso, casuale, e senza mai lasciare il dispositivo — per ricavarne la
chiave che apre il vault. Le due derivazioni non hanno nulla in comune: la chiave di accesso che il
server riceve non apre niente.

Fino a ottobre 2026 non era così: il login mandava al server la password stessa, e chi avesse
controllato il server, o letto il traffico dopo la terminazione TLS, avrebbe potuto usarla per aprire
il vault. Gli account creati prima passano al nuovo schema al primo accesso, senza che l'utente se ne
accorga: in quell'unica occasione il browser invia ancora la password, perché il server possa
sostituire la vecchia impronta. La invia **solo se il server risponde che l'account è ancora
vecchio**: per un account già passato al nuovo schema un errore di battitura non manda niente in
chiaro. Per non rivelare quali indirizzi sono registrati, a un indirizzo inesistente il server dà
una risposta inventata, ma sempre la stessa. Non c'è scadenza: un account vecchio passa al nuovo
schema al suo primo accesso, quando che sia, e nessuno deve mai reimpostare la password.

Un unico segreto, quindi, con due usi separati e due percorsi che non si incontrano mai.

E poi ci sono **le credenziali che custodisci dentro il vault** — l'account del cliente, il router,
il gestionale. Sono il *contenuto* protetto, non la chiave. Quando in questo documento si parla di
"le credenziali", si intendono queste.

---

## 3. La catena delle chiavi

Il cuore del sistema. Serve a risolvere un problema che sembra insolubile: come faccio a condividere
un segreto con un collega, se il server che fa da tramite non può conoscere quel segreto?

La risposta è una catena a quattro anelli, dove ogni anello apre il successivo.

**Primo anello — la tua password.** La conosci solo tu. Il browser la trasforma in una chiave
attraverso una funzione deliberatamente lenta: seicentomila passaggi di calcolo, più un valore
casuale unico per ogni utente che impedisce di precalcolare tabelle di password comuni. La lentezza
è la difesa: chi volesse provare milioni di password a tentativi deve pagare quel costo a ogni
tentativo, e diventa economicamente insostenibile.

**Secondo anello — la tua coppia di chiavi personale.** Alla prima attivazione dell'account, il
browser genera una coppia di chiavi asimmetriche: una pubblica e una privata. La pubblica è come un
lucchetto aperto che distribuisci a chiunque — chiunque può chiuderlo, solo tu puoi riaprirlo. Sta
sul server in chiaro, ed è giusto così: serve agli altri per cifrare *verso di te*. La privata è
l'unica cosa che apre quei lucchetti, e viene messa al sicuro chiudendola dentro la chiave ricavata
dalla tua password. Il server custodisce la privata in questa forma sigillata, e senza la tua
password è per lui un blocco opaco.

**Terzo anello — la chiave dell'oggetto.** Ogni singolo elemento del vault — ogni credenziale, ogni
nota, ogni file — ha una propria chiave casuale, generata sul momento e diversa da tutte le altre.
È questa chiave, e solo questa, a cifrare il contenuto. Chiavi separate per elementi separati:
compromettere un elemento non dice niente sugli altri.

**Quarto anello — il contenuto.** Cifrato con la chiave dell'oggetto, con un algoritmo che oltre a
nascondere il contenuto lo *autentica*: se qualcuno alterasse anche un solo byte del dato cifrato,
la decifratura fallirebbe invece di produrre un risultato manomesso. Non è solo segretezza, è anche
integrità.

Il collegamento tra il terzo anello e il secondo è il trucco che fa funzionare tutto. La chiave
dell'oggetto **non viene mai salvata in chiaro**. Viene chiusa dentro il lucchetto pubblico di ogni
persona autorizzata, e ogni copia così sigillata viene archiviata separatamente. Se una credenziale
è condivisa con cinque colleghi, sul server esistono cinque pacchetti diversi che contengono la
stessa chiave, ognuno apribile da una sola persona.

Condividere, in questo sistema, non è alzare un permesso in una tabella: **è consegnare una copia
della chiave.** È una differenza che torna, con conseguenze concrete, al punto 9.

---

## 4. Cosa è cifrato e cosa no

Distinzione onesta e importante da capire bene, perché definisce il limite reale della protezione.

**È cifrato il contenuto.** Di una credenziale: il titolo, il nome utente, la password, l'indirizzo
del sito, le note. Tutto insieme, in un unico blocco sigillato. Di una nota o di un file: il corpo,
i byte veri.

**Non è cifrata la struttura.** Il server sa che esiste un elemento, sa di che tipo è (credenziale,
nota, file), sa in quale cartella sta, chi lo ha creato, chi ne è proprietario, con chi è condiviso,
quando è stato modificato l'ultima volta, quanto è grande. Sa gli indirizzi email degli utenti, i
loro nomi, i loro ruoli, i nomi dei gruppi. Il registro delle attività — chi ha fatto cosa, quando,
da quale indirizzo di rete — è in chiaro per definizione, perché deve poter essere consultato e
verificato.

In gergo: **contenuti protetti, metadati visibili.** Chi avesse accesso al database non leggerebbe
una password, ma vedrebbe che l'utente Rossi ha condiviso qualcosa con l'utente Bianchi mercoledì.
È un compromesso comune a quasi tutti i prodotti di questa categoria, e va conosciuto per quello che
è, non nascosto.

Una conseguenza operativa che si nota subito usando il prodotto: **la ricerca funziona solo sul
dispositivo.** Il server non può cercare dentro dati che non sa leggere, quindi è il browser a
scaricare tutto, decifrare tutto e filtrare localmente. Non è una scelta di comodo: è l'unica
architettura possibile una volta accettata la premessa.

---

## 5. Dove finiscono fisicamente i dati

**Le credenziali stanno nel database.** Sempre, senza eccezioni. Il blocco cifrato che contiene
utente, password, indirizzo e note è un campo di testo su una riga di tabella, accanto alle copie
sigillate della chiave, una per ogni avente diritto.

**I contenuti voluminosi** — i file allegati, i corpi delle note lunghe — possono stare altrove.
Se l'archiviazione esterna (lo storage a oggetti del cloud) è configurata, ci finiscono; altrimenti
restano anche loro nel database. La regola non guarda la dimensione né il tipo: o è attiva per tutti
i contenuti, o per nessuno.

Anche quando un file va nell'archiviazione esterna, **il file resta per metà nel database**: là fuori
ci sono solo i byte cifrati sotto un nome che non dice nulla del contenuto; nome del file, posizione
nell'alberatura e chiavi restano nel database. L'archiviazione esterna presa da sola è un mucchio di
byte senza nome e senza chiave.

Da cui una nota pratica per chi gestisce i backup: **il backup del database è il backup delle
credenziali.** L'archiviazione esterna da sola non basta a ricostruire nulla, e — vale la pena
ripeterlo — nessuno dei due, né insieme, serve a qualcosa senza le password degli utenti.

**I segreti dell'infrastruttura** (le stringhe di connessione al database e allo storage, le
credenziali della posta) non stanno né nel database né nello storage: vivono nelle impostazioni
d'ambiente della piattaforma di hosting, fuori dal codice e fuori dai dati.

---

## 6. I gruppi: una cassaforte condivisa

Condividere elemento per elemento con dieci persone significherebbe rifare tutto da capo a ogni
assunzione. I gruppi risolvono aggiungendo un livello: **un gruppo ha una propria coppia di chiavi**,
esattamente come una persona.

Gli elementi si condividono con il gruppo, cioè la chiave dell'oggetto viene sigillata con il
lucchetto del gruppo. La chiave privata del gruppo, a sua volta, viene sigillata con il lucchetto
personale di ogni membro. La catena si allunga di un anello: la tua password apre la tua chiave
privata, che apre la chiave privata del gruppo, che apre le chiavi degli elementi del gruppo.

Aggiungere un membro è economico: basta consegnargli la chiave del gruppo, e vede tutto il resto.

**Toglierlo, invece, costa.** Ed è qui che l'onestà del modello si vede meglio. Chi ha già ricevuto
la chiave privata del gruppo l'ha *avuta*: potrebbe averla copiata, e nessuna regola scritta sul
server può cancellare qualcosa dalla memoria di qualcun altro. L'unico rimedio vero è una
**rotazione**: si genera una coppia di chiavi nuova per il gruppo, la si riconsegna solo a chi resta,
e si risigillano con la chiave nuova tutte le chiavi degli elementi del gruppo. Chi è uscito resta
con una chiave che non apre più niente.

Due dettagli progettuali che vale la pena conoscere:

Togliere più persone in una volta comporta **una sola rotazione, non una per persona**. Non è
un'ottimizzazione: farne una per ciascuno significherebbe, a ogni giro, consegnare la chiave
appena creata anche a chi sta uscendo nello stesso lotto.

Un membro **invitato ma mai attivato** non ha mai ricevuto la chiave del gruppo, quindi rimuoverlo
non richiede alcuna rotazione: non c'è niente da revocare.

---

## 7. Condividere con chi non è ancora entrato

Cifrare verso qualcuno richiede il suo lucchetto pubblico. Ma un collega appena invitato, che non ha
ancora attivato l'account, non ha ancora una coppia di chiavi — e non può averla, perché la chiave
nasce dalla sua password, che ancora non esiste.

Il sistema registra allora **l'intenzione, non la chiave**: una condivisione in attesa. Nessun
segreto viene messo da parte, perché non ci sarebbe modo di proteggerlo. Quando la persona attiva
l'account e genera le proprie chiavi, l'intenzione si trasforma in una consegna vera.

Lo stesso accade per un membro invitato in un gruppo: risulta in attesa finché non ha una chiave a
cui consegnare quella del gruppo.

---

## 8. Password dimenticata: il prezzo della conoscenza zero

Il punto in cui il modello mostra il conto, e va spiegato agli utenti *prima*, non dopo.

Se il server non può leggere il vault, il server non può nemmeno ripararlo. La tua chiave privata è
sigillata con la tua password. Se la dimentichi, quel sigillo non si apre più. Nessun
amministratore, nessun tecnico, nessun fornitore ha una scorciatoia — perché una scorciatoia
sarebbe esattamente ciò che il prodotto promette di non avere.

Da qui, tre percorsi diversi che è essenziale non confondere:

**Il cambio volontario**, fatto da dentro, conoscendo la password attuale, non perde niente. Il
browser apre la chiave privata con la vecchia password e la risigilla con la nuova, poi manda al
server il nuovo sigillo. Il vault resta intatto: la chiave privata è la stessa, cambia solo il
lucchetto che la protegge. Il server accetta il cambio solo se il browser gli consegna anche la
chiave risigillata — altrimenti creerebbe di sua mano un account che non può più aprire i propri
dati — e un codice di 6 cifre inviato via email: la sola password, se rubata, non basta a
prendersi l'account. Al cambio si chiudono tutte le altre sessioni.

**Il recupero via email**, fatto da fuori proprio perché la password vecchia non c'è più, da solo
**non può salvare il vault**: il sigillo vecchio non è apribile da nessuno. Per questo esiste il
**codice di recupero**. Al primo sblocco il browser genera un codice casuale di 32 caratteri (160
bit), sigilla con esso una seconda copia della stessa chiave privata — stesso formato e stessa
derivazione da 600.000 iterazioni della password — e lo mostra **una volta sola**: il server conserva
solo la copia sigillata, il codice non lo vede mai e non lo vede nessun amministratore. Dopo un reset,
chi inserisce il codice riapre la chiave di prima e la risigilla con la password nuova: il vault torna
com'era, **elementi nascosti compresi**, senza nuove chiavi né ricondivisioni. Un codice nuovo si può
generare in ogni momento dalle Impostazioni, con la password e un codice ricevuto via email, e
quello vecchio smette di funzionare. Il recupero via email stesso passa da un codice di 6 cifre
inserito sulla pagina "Password dimenticata", non più da un link.

Senza il codice si recupera l'*accesso al sito*, non i *dati*: alla prossima apertura del vault il
browser genera una coppia di chiavi nuova, gli elementi che erano stati condivisi con te ti vengono
ricondivisi dai client di chi li possiede, e **ciò di cui eri l'unico detentore — gli elementi
nascosti per primi — è perso davvero.** L'app lo dice chiaramente, invece di mostrarli "in arrivo".

**La rotazione periodica obbligata dalla policy** non esiste, e non è una dimenticanza. Nel contesto
di un password manager a conoscenza zero, i cambi forzati a scadenza spingono verso password più
deboli e prevedibili, e ogni giro è un'occasione in più di perdere il vault. La linea seguita —
coerente con le raccomandazioni odierne — è: una password lunga, un secondo fattore, e il cambio
quando c'è un motivo.

Il consiglio operativo che discende da tutto questo: **le cose importanti non devono avere un solo
detentore.** Un elemento condiviso con un gruppo sopravvive alla perdita della password di un
singolo. Un elemento personale, no.

---

## 9. Nascondere non è revocare

La distinzione più delicata del sistema, e vale la pena leggerla due volte.

Nascondere un elemento agisce sulla *visibilità*: sparisce dall'elenco. Ma se la chiave di
quell'elemento è già stata consegnata a qualcuno — e condividere significa esattamente consegnare
una chiave — **quella persona continua ad avere la chiave.** Il contenuto cifrato è sempre lì, e la
sua copia sigillata della chiave lo apre ancora.

Revocare sul serio è un'altra operazione: **eliminare la copia della chiave** di quella persona.
Solo così l'accesso finisce davvero.

Il sistema lo fa per ogni elemento nascosto. Per gli elementi nascosti con versioni precedenti a
questa regola, che possono aver lasciato in giro chiavi già consegnate, c'è una bonifica: un report
più un pulsante di revoca, riservati al super-amministratore.

Lezione generale, valida oltre questo caso: in un sistema a conoscenza zero **non esistono revoche
retroattive gratuite.** Ciò che è stato consegnato è stato consegnato. Si può togliere la chiave per
il futuro, non disfare il passato — e chi abbia copiato il contenuto mentre aveva accesso lo ha
comunque.

---

## 10. La sessione, e cosa resta acceso

Il login e la crittografia sono due mondi separati, e restano separati anche mentre lavori.

Dopo il login il server rilascia un gettone di sessione, di cui conserva solo un'impronta. Viaggia in
un cookie che il codice della pagina non può leggere, e ogni operazione che modifica qualcosa
richiede in più una prova che la richiesta arrivi davvero dal sito e non da una pagina malevola
aperta in un'altra scheda.

**Ma quel gettone non apre niente.** Autentica, non decifra. La chiave privata del vault vive
altrove: **solo nella memoria della scheda del browser**, ricavata dalla password al momento dello
sblocco, mai scritta su disco, mai messa nell'archivio locale del browser. Chiudi la scheda e
sparisce. Per aprire in fretta un vault di migliaia di elementi, le loro chiavi vengono aperte in
parallelo da alcuni *worker* della stessa pagina: la chiave privata passa a loro in memoria, non
lascia mai la scheda, e i worker vengono chiusi al blocco del vault. Chi rubasse il cookie di sessione potrebbe muoversi nell'applicazione, ma vedrebbe elenchi
di blocchi cifrati.

Le operazioni più sensibili — rivelare una password, esportare — chiedono di **ridigitare la password
in quel momento**, con una finestra di validità breve e legata alla scheda. Difende dal caso più
banale e più frequente: la postazione lasciata sbloccata.

**L'estensione per il browser** segue le stesse regole con un vincolo in più. La chiave privata esiste
solo per la durata di una singola operazione di sblocco e non viene conservata da nessuna parte. Le
credenziali decifrate restano in un'area di memoria che il browser azzera alla chiusura, con blocco
automatico a tempo che si riarma a ogni uso. La ragione tecnica è che il componente di fondo
dell'estensione viene spento e riacceso dal browser di continuo: senza quell'area, ogni compilazione
automatica richiederebbe di ridigitare la password. Il punto fermo, comunque, è che **niente di tutto
questo tocca il disco.**

---

## 11. Importazione ed esportazione

Due punti dove i dati, per forza di cose, attraversano il confine.

**Importare da un file KeePass**: il file viene aperto dentro il browser, con la sua password, usando
la crittografia sua propria (KDBX ha un derivatore di chiave moderno, eseguito qui in WebAssembly per
tenere l'operazione veloce e locale). Le credenziali estratte vengono subito ricifrate secondo il
modello di Vault e caricate. **Il file originale e la sua password non lasciano mai il dispositivo.**

**Esportare**: l'operazione più pericolosa dell'intero prodotto, e non c'è modo di renderla dolce.
L'archivio prodotto contiene **le password in chiaro**, in tabelle leggibili con qualunque foglio di
calcolo — è il senso stesso dell'esportazione, perché serve a portare i dati altrove. Nel momento in
cui quel file tocca il disco, tutte le garanzie descritte in questo documento **finiscono**: non le
protegge più la crittografia del vault, ma solo la sicurezza fisica di quel file e di quel computer.

Per questo l'esportazione è protetta dalla ridigitazione della password ed è tracciata nel registro
delle attività. Ma la difesa vera è procedurale, non tecnica: **esporta solo se ti serve davvero, e
cancella il file appena hai finito.**

---

## 12. Gli algoritmi, in dettaglio

Fin qui si è parlato di "sigillare", "lucchetti" e "macinare la password". Qui sotto gli stessi
meccanismi con i nomi propri e i parametri effettivi, per chi deve valutarli o certificarli.

Nessun algoritmo è stato inventato per questo progetto: sono tutti standard pubblici, implementati
dalle librerie crittografiche della piattaforma (Web Crypto API nel browser, argon2 lato server).
Regola d'oro rispettata: **non si scrive crittografia propria.**

### Password di accesso

**Argon2id**, vincitore della Password Hashing Competition e oggi la raccomandazione di riferimento
per le password. Parametri: quelli predefiniti della libreria — 3 iterazioni, 64 MiB di memoria, 4
thread paralleli, impronta da 32 byte, sale casuale da 16 byte per utente. Il costo in memoria è la
parte che conta: rende sconveniente l'attacco con schede grafiche o hardware dedicato, che è invece
la debolezza dei vecchi algoritmi basati solo sul numero di iterazioni.

Lunghezza minima imposta: 10 caratteri.

### Derivazione della chiave del vault dalla password

**PBKDF2 con HMAC-SHA-256, 600.000 iterazioni**, sale casuale da 16 byte, in uscita una chiave
AES-GCM a 256 bit. Il numero di iterazioni segue la raccomandazione OWASP corrente per questa
combinazione.

Scelta consapevole di usare qui PBKDF2 invece di Argon2: gira nel browser, e PBKDF2 è l'unica
funzione di derivazione nativa della Web Crypto API — cioè eseguita in codice compilato, senza
dipendenze esterne. Argon2 sarebbe crittograficamente superiore, ma nel browser richiederebbe di
importare una libreria WebAssembly e farla girare a ogni sblocco. È il compromesso classico dei
password manager che vivono nel browser.

### Chiavi personali e di gruppo

**RSA-OAEP, modulo da 2048 bit, esponente pubblico 65537, funzione di hash SHA-256.** OAEP è lo
schema di riempimento moderno, immune alle debolezze del vecchio PKCS#1 v1.5.

Formati: chiave pubblica esportata in SPKI, chiave privata in PKCS#8, entrambe codificate in Base64
per il trasporto.

Uso esclusivo: **incapsulare chiavi**, mai cifrare dati. RSA su dati arbitrari sarebbe sbagliato e
comunque limitato dalla dimensione del modulo.

### Contenuti

**AES-256 in modalità GCM.** IV casuale da 12 byte, generato nuovo a ogni cifratura, tag di
autenticazione da 128 bit.

GCM è cifratura *autenticata*: protegge insieme segretezza e integrità. Alterare anche un solo bit
del testo cifrato fa fallire la decifratura invece di produrre un plaintext manomesso. È quello che
rende impossibile a un server ostile modificare silenziosamente il contenuto di una credenziale.

Il vincolo critico di GCM è che **lo stesso IV non va mai riusato con la stessa chiave**: qui non
succede, perché ogni cifratura genera un IV nuovo e ogni elemento ha una chiave propria.

### Chiavi degli elementi

**32 byte casuali** (256 bit) da generatore crittografico del sistema operativo — nel browser
`crypto.getRandomValues`, sul server il modulo `secrets` di Python. Mai derivate, mai riusate tra
elementi.

### Incapsulamento ibrido

Per consegnare a una chiave pubblica dati più grandi del modulo RSA, si usa lo schema standard:
**AES-256-GCM per i dati, RSA-OAEP per la chiave AES**, i due pezzi viaggiano insieme.

### Sessioni

Gettone da **32 byte casuali** codificati URL-safe (256 bit di entropia). Nel database solo la sua
impronta **SHA-256** — qui SHA-256 nudo è corretto, perché il segreto è già casuale e ad alta
entropia: non c'è niente da indovinare, quindi non serve una funzione lenta. Stessa logica per i
gettoni di invito e di reimpostazione password.

Protezione CSRF con schema **double-submit cookie**. Cookie di sessione con flag HttpOnly, e in
produzione Secure e SameSite=None (l'estensione chiama l'API da un'altra origine).

### Secondo fattore

**TOTP secondo RFC 6238**, la variante standard usata da Google Authenticator, Authy e simili:
HMAC-SHA-1, codice a 6 cifre, finestra da 30 secondi, tolleranza di una finestra avanti e indietro
per lo sfasamento degli orologi. SHA-1 qui è lo standard del protocollo e non è un problema: le
debolezze note di SHA-1 riguardano le collisioni, che non hanno alcun ruolo in HMAC.

### Importazione da KeePass

Formato **KDBX 4**, gestito dalla libreria kdbxweb interamente nel browser. La derivazione della
chiave è **Argon2** (KDBX 4 usa Argon2d come predefinito, ma il formato ammette anche Argon2i e
Argon2id, e sono supportate tutte e tre), eseguita in **WebAssembly** tramite hash-wasm. La
cifratura interna del file è quella prevista dal formato: AES-256 o ChaCha20.

### Trasporto

**TLS** gestito dalla piattaforma di hosting. Vale la pena notare che è uno strato *aggiuntivo*: i
dati che ci passano dentro sono già cifrati. Un TLS compromesso esporrebbe i metadati, non i
contenuti.

### Tabella riassuntiva

| Scopo | Algoritmo | Parametri |
|---|---|---|
| Password di accesso | Argon2id | 3 iterazioni, 64 MiB, 4 thread, sale 16 byte |
| Chiave del vault dalla password | PBKDF2-HMAC-SHA-256 | 600.000 iterazioni, sale 16 byte → chiave 256 bit |
| Chiavi personali e di gruppo | RSA-OAEP | 2048 bit, esponente 65537, SHA-256 |
| Contenuti | AES-256-GCM | IV 12 byte casuale, tag 128 bit |
| Chiavi degli elementi | Random crittografico | 256 bit |
| Dati grandi verso una chiave pubblica | AES-256-GCM + RSA-OAEP | schema ibrido |
| Gettoni di sessione e invito | Random 256 bit, impronta SHA-256 | — |
| Secondo fattore | TOTP (RFC 6238) | HMAC-SHA-1, 6 cifre, 30 secondi |
| Import KeePass | KDBX 4: Argon2 + AES-256/ChaCha20 | secondo il file, in WebAssembly |
| Trasporto | TLS | gestito dalla piattaforma |

### Cosa non c'è

Nessun algoritmo obsoleto in ruoli che contano: niente MD5, niente SHA-1 fuori da TOTP, niente DES o
3DES, niente RC4, niente AES in modalità ECB o CBC senza autenticazione, niente RSA con
riempimento PKCS#1 v1.5.

Nessuna crittografia artigianale, nessuna chiave scritta nel codice, nessun valore casuale generato
da funzioni non crittografiche.

---

## 13. In sintesi

| Cosa | Come è protetto | Dove sta |
|---|---|---|
| Password di accesso | Impronta a senso unico, algoritmo lento apposta | Database |
| Chiave pubblica personale | In chiaro (è pubblica per disegno) | Database |
| Chiave privata personale | Sigillata con la password dell'utente | Database |
| Credenziali del vault | Cifrate con la chiave dell'elemento | **Database** |
| Chiavi degli elementi | Sigillate una volta per ogni avente diritto | Database |
| File e note lunghe | Cifrati con la chiave dell'elemento | Archiviazione esterna se configurata, altrimenti database |
| Struttura, utenti, registro | **Non cifrati** | Database |
| Segreti dell'infrastruttura | Impostazioni della piattaforma | Fuori da database e storage |

**Cosa ferma questo sistema:** il furto del database, un amministratore infedele, un fornitore cloud
curioso, un intercettatore sulla rete. Tutti costoro ottengono byte opachi.

**Cosa non ferma:** chi prende il controllo del server mentre è in funzione, perché è il server
a consegnare al browser il codice della pagina: una versione modificata potrebbe catturare la
password al login successivo (è il limite di ogni gestore di password usato via web, e si
contiene con aggiornamenti, accessi al server ristretti e registri tenuti altrove); un computer
compromesso mentre il vault è sbloccato; una password debole o riutilizzata altrove; un archivio esportato e dimenticato in una cartella; una persona che aveva
legittimamente accesso e ha copiato ciò che vedeva.

Il perimetro finisce dove finisce il controllo della crittografia — e comincia quello delle
procedure, che valgono quanto la matematica.
