import { Link } from "react-router-dom";
import { ArrowLeft, ShieldCheck } from "lucide-react";

/**
 * Privacy page: what data KeyWard keeps, where, for how long, and how it is
 * protected. Public route, so it can be read before login too.
 *
 * It describes what the code does. Who answers for the data depends on who
 * runs the installation, so the page names no one.
 */
const UPDATED = "21 dicembre 2026";
const VERSION = "2.1";

function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <section id={id} className="scroll-mt-6">
      <h2 className="mb-3 mt-8 border-b border-slate-200 pb-2 text-lg font-bold dark:border-slate-800">
        {title}
      </h2>
      <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
        {children}
      </div>
    </section>
  );
}

export default function LegalPage() {
  return (
    <div className="mx-auto min-h-dvh w-full max-w-3xl px-4 py-8 sm:px-6">
      <div className="mb-6 flex items-center justify-between">
        <Link to="/" className="inline-flex items-center gap-2 text-sm text-accent-600 hover:underline">
          <ArrowLeft size={16} /> Torna al vault
        </Link>
        <span className="text-xs text-slate-400">
          v{VERSION} · agg. {UPDATED}
        </span>
      </div>

      <div className="mb-6 flex items-center gap-3">
        <span className="flex h-11 w-11 items-center justify-center rounded-2xl bg-accent-600/10 text-accent-600">
          <ShieldCheck size={24} />
        </span>
        <div>
          <h1 className="text-xl font-bold">Privacy</h1>
          <p className="text-sm text-slate-500">Come KeyWard tratta i dati, cookie compresi</p>
        </div>
      </div>

      <nav className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-accent-600">
        <a href="#in-breve" className="hover:underline">In breve</a>
        <a href="#dati" className="hover:underline">Dati trattati</a>
        <a href="#funzionalita" className="hover:underline">Funzionalità</a>
        <a href="#conservazione" className="hover:underline">Per quanto tempo</a>
        <a href="#dove" className="hover:underline">Dove vanno i dati</a>
        <a href="#diritti" className="hover:underline">I tuoi dati</a>
        <a href="#audit" className="hover:underline">Log</a>
        <a href="#cookie" className="hover:underline">Cookie</a>
        <a href="#sicurezza" className="hover:underline">Sicurezza</a>
      </nav>

      <Section id="in-breve" title="In breve">
        <p>
          KeyWard è un gestore di credenziali, note e documenti per un team. Questa pagina descrive
          quali dati personali degli utenti l'applicazione tratta e come li protegge.
        </p>
        <p>
          Il contenuto del vault (credenziali, note, file) viene cifrato sul dispositivo
          dell'utente con una chiave derivata dalla sua password. Il server conserva solo testo
          cifrato: chi gestisce il server, e i suoi fornitori, non possono leggerlo in chiaro.
        </p>
      </Section>

      <Section id="dati" title="Dati trattati">
        <ul className="list-disc space-y-1 pl-5">
          <li><strong>Account:</strong> indirizzo email, nome visualizzato, ruolo (Amministratore o User), stato dell'account (attivo o disattivato, enrollato).</li>
          <li><strong>Richieste di registrazione:</strong> email del candidato, hash della password scelta, data della richiesta, esito e data della decisione, identificativo dell'amministratore che decide e stato delle notifiche email. Prima dell'approvazione il candidato non è un utente attivo.</li>
          <li><strong>Autenticazione:</strong> hash della password (mai in chiaro), eventuale segreto per l'autenticazione a due fattori (MFA), tentativi di accesso e stato di blocco, codici di verifica inviati via email. Dei codici resta solo un'impronta crittografica, con il numero di tentativi errati.</li>
          <li><strong>Chiavi del vault:</strong> la chiave pubblica dell'utente e la sua chiave privata, cifrata con la password. Se l'utente ha generato un codice di recupero, c'è anche una seconda copia della chiave privata, cifrata con quel codice. Il server non conosce né la password né il codice, e non può aprire nessuna delle due copie.</li>
          <li><strong>Dati tecnici:</strong> indirizzo IP, user-agent del browser, data e ora degli accessi e delle operazioni.</li>
          <li><strong>Log delle attività (audit):</strong> le azioni compiute nell'applicazione (creazione, modifica, condivisione ed eliminazione di elementi, accessi), con utente, data e ora, indirizzo IP e, quando l'azione riguarda un altro utente o un gruppo, il destinatario (nome ed email dell'utente, nome del gruppo).</li>
          <li><strong>Metadati del vault:</strong> proprietario (un utente o un gruppo), gruppo di appartenenza, condivisioni e permessi (lettura, o lettura e scrittura), indicatore "nascosto", dimensioni e date. Titoli, username, password, note e file sono cifrati e il server non li legge.</li>
        </ul>
      </Section>

      <Section id="funzionalita" title="Funzionalità che trattano dati">
        <ul className="list-disc space-y-1 pl-5">
          <li><strong>Account e ruoli:</strong> invito via email, due ruoli (Amministratore e User) e un unico super-admin protetto. Un amministratore può disattivare e riattivare un account e forzare il reset della password: il link per sceglierne una nuova arriva solo all'utente via email e l'amministratore non lo vede mai. Dopo il reset il vault si recupera con il codice di recupero dell'utente; senza codice viene ricreato. Ogni operazione sensibile chiede una conferma esplicita. Declassare un amministratore a User ne chiude le sessioni aperte, come la disattivazione.</li>
          <li><strong>Conferma via email delle operazioni sensibili:</strong> cambio della password, reset di una password dimenticata, sostituzione del codice di recupero e attivazione o disattivazione dell'MFA chiedono, oltre alla password, un codice di 6 cifre inviato all'email dell'utente. Promuovere o invitare un amministratore e passare il ruolo di super-admin chiedono un codice inviato all'amministratore che compie l'operazione. Il codice vale 10 minuti e una sola volta. Dopo un cambio password le altre sessioni aperte dell'utente vengono chiuse.</li>
          <li><strong>Registrazione con approvazione:</strong> dalla pagina di accesso si possono inviare email e password per chiedere un account. La notifica arriva solo al super-admin corrente, ma qualunque amministratore autenticato può approvare o rifiutare. L'approvazione crea un account User senza assegnargli contenuti del vault. Il candidato riceve un'email con l'esito in entrambi i casi, e nessun messaggio contiene password.</li>
          <li><strong>Avviso di accesso in attesa:</strong> le chiavi di un nuovo amministratore può consegnarle solo il dispositivo di un utente che le possiede già. Se la consegna resta in sospeso oltre 3 minuti, il server (che controlla ogni 5 minuti) manda al solo super-admin un'email con nome ed email dell'amministratore in attesa e il numero di elementi da consegnare. Parte al massimo un'email ogni 24 ore per amministratore e l'invio finisce nell'audit. Gli amministratori che non hanno ancora fatto il primo accesso sono esclusi. L'email non contiene password né contenuti del vault.</li>
          <li><strong>Codice di recupero:</strong> al primo sblocco del vault il browser genera un codice casuale e lo mostra all'utente una sola volta; l'utente può copiarlo o scaricarlo in un file di testo. Solo quando l'utente chiude la finestra del codice il browser manda al server una copia della chiave privata cifrata con quel codice. Se la pagina viene chiusa prima, al server non arriva nulla e allo sblocco successivo viene proposto un codice nuovo. Il codice non lascia mai il dispositivo. Dopo un reset della password riapre l'intero vault, elementi nascosti compresi; senza codice, gli elementi che solo l'utente poteva aprire non si recuperano più. Dalle Impostazioni si può generare un codice nuovo, che annulla il precedente. Custodire il codice spetta all'utente; generazione e uso finiscono nell'audit.</li>
          <li><strong>Vault cifrato end-to-end:</strong> credenziali, note, file e cartelle vengono cifrati sul dispositivo dell'utente. Il server riceve e conserva solo testo cifrato.</li>
          <li><strong>Proprietà degli elementi:</strong> ogni elemento appartiene a un utente o a un gruppo. Ciò che viene creato, importato o spostato dentro una cartella condivisa prende il proprietario della cartella radice. La proprietà si può trasferire a un altro utente o a un gruppo, e le chiavi vengono cifrate di nuovo per il nuovo proprietario.</li>
          <li><strong>Condivisione:</strong> con singoli utenti o con gruppi, in sola lettura o in lettura e scrittura. Condividere una cartella condivide tutto il suo contenuto. Un elemento (o una cartella) spostato in una cartella condivisa diventa visibile anche a chi accede alla cartella di destinazione, con gli stessi permessi; gli accessi che aveva restano e nessun permesso di scrittura esistente viene ridotto. Gli elementi nascosti non si condividono. Un collegamento tra un file e una credenziale lo vede solo chi può aprire entrambi.</li>
          <li><strong>Gruppi:</strong> un gruppo può possedere elementi, e i diritti seguono il proprietario del gruppo. Quando un membro viene rimosso, la chiave del gruppo cambia.</li>
          <li><strong>Elementi nascosti:</strong> li vede solo chi li ha creati. Nemmeno gli amministratori possono aprirli: sono esclusi dall'accesso automatico legato al ruolo.</li>
          <li><strong>Accessi per utente (solo amministratori):</strong> dalla gestione utenti un amministratore vede a quali cartelle un utente può accedere, con quale permesso e perché (proprietario, ruolo di amministratore, condivisione diretta, gruppo). Il server restituisce solo identificativi e motivi. I nomi delle cartelle li decifra il browser dell'amministratore, e solo per le cartelle che lui stesso può aprire; le cartelle nascoste che non può aprire non compaiono.</li>
          <li><strong>Import ed export:</strong> import da KeePass (.kdbx), CSV e ZIP; export dei propri contenuti in ZIP o CSV. L'export decifra i dati solo sul dispositivo dell'utente, dopo aver chiesto di nuovo la password, e finisce nell'audit.</li>
          <li><strong>Autenticazione a due fattori (TOTP):</strong> l'utente può attivarla.</li>
          <li><strong>Consultazione offline (facoltativa):</strong> se l'utente la attiva dalle Impostazioni, una copia del vault resta sul suo dispositivo e si può consultare in sola lettura senza rete. Attivarla chiede ogni volta la password, come la scelta di tenere la copia dopo l'uscita e la generazione di un nuovo codice di recupero. Se i contenuti non entrano nello spazio disponibile, l'utente sceglie quali cartelle tenere: delle altre resta l'elenco, senza contenuti. Le Impostazioni mostrano lo spazio occupato e quanti contenuti sono stati esclusi. All'uscita (logout) la copia viene cancellata, a meno che l'utente non abbia scelto nelle Impostazioni di tenerla anche dopo l'uscita (opzione spenta per impostazione predefinita). In quel caso resta cifrata e si apre dalla pagina di accesso, senza rete, solo con la password. Dettagli in <a className="text-accent-600 hover:underline" href="#cookie">Cookie e archiviazione locale</a>.</li>
          <li><strong>Sessioni remote (RDP):</strong> per le credenziali di desktop remoto l'applicazione può generare un file <code>.rdp</code> o aprire il client di sistema tramite un gestore di protocollo da installare sul singolo dispositivo. Escono dall'applicazione indirizzo dell'host, porta, nome utente ed eventuale dominio. La password non viene scritta nel file.</li>
          <li><strong>Estensione per il browser (facoltativa):</strong> compila le credenziali sui siti. Dall'applicazione riceve solo le voci che corrispondono al dominio della pagina aperta, senza password. Una password viaggia solo nel momento in cui viene compilata, e solo verso una pagina del sito della credenziale o un suo riquadro (iframe), mai verso gli altri riquadri. Per compilarla su un altro sito, o in un riquadro di un altro sito inserito nella pagina, l'estensione chiede conferma. Per accorgersi di un logout o di un cambio di account, controlla periodicamente con il server a chi appartiene la sessione attiva. I dati decifrati restano nella memoria volatile dell'estensione e vengono cancellati al blocco automatico (dopo 20 minuti di inattività), al blocco manuale, quando il sistema operativo blocca lo schermo, quando la sessione sul sito finisce e quando sul sito entra un altro account. Una password copiata negli appunti dall'estensione viene tolta dopo circa 30 secondi, se è ancora lì.</li>
          <li><strong>Audit log:</strong> registra le azioni con utente, data e ora, indirizzo IP e destinatario (l'utente o il gruppo interessato). Gli amministratori possono consultarlo, cercarlo anche per nome o email dell'autore o del destinatario, filtrarlo ed esportarlo in CSV, destinatario compreso.</li>
        </ul>
      </Section>

      <Section id="conservazione" title="Per quanto tempo">
        <ul className="list-disc space-y-1 pl-5">
          <li><strong>Account:</strong> finché l'account esiste; poi i dati vengono cancellati o anonimizzati.</li>
          <li><strong>Richieste di registrazione:</strong> 30 giorni dalla richiesta nella configurazione standard, poi la pulizia giornaliera le cancella; scadute, non si possono più approvare. Alla decisione l'hash della password esce dalla richiesta: se approvata resta solo nell'account creato, se rifiutata nessun account viene creato. Una richiesta già decisa viene cancellata quando lo stesso indirizzo ne presenta una nuova; solo una richiesta ancora in attesa ne blocca un'altra. Gli eventi di richiesta e decisione seguono la conservazione dei log di audit.</li>
          <li><strong>Copia della chiave protetta dal codice di recupero:</strong> finché esiste l'account. Viene sostituita quando si genera un codice nuovo o si ricrea il vault, e cancellata con l'account.</li>
          <li><strong>Log di audit:</strong> 90 giorni, poi la pulizia giornaliera li cancella.</li>
          <li><strong>Sessioni:</strong> scadono 12 ore dopo l'ultimo uso e comunque 7 giorni dopo l'accesso, quando serve autenticarsi di nuovo. Finiscono anche al logout.</li>
          <li><strong>Copia offline sul dispositivo</strong> (se attivata): scade 7 giorni dopo l'ultimo aggiornamento e viene cancellata. Viene cancellata anche al logout (salvo la scelta di tenerla dopo l'uscita), al primo accesso di un altro account sullo stesso dispositivo, quando si spegne la funzione e quando l'account viene disattivato.</li>
          <li><strong>Token di invito e di reset:</strong> valgono 48 ore e 60 minuti.</li>
          <li><strong>Codici di verifica via email:</strong> valgono 10 minuti. La loro impronta, che serve a limitare i tentativi errati, viene cancellata dalla pulizia giornaliera un giorno dopo l'emissione, e comunque con l'account.</li>
        </ul>
      </Section>

      <Section id="dove" title="Dove vanno i dati">
        <p>
          Tutti i dati restano sul server di questa installazione di KeyWard: database e file
          allegati, questi ultimi solo cifrati.
        </p>
        <p>
          Escono solo le email di servizio (invito, richiesta di registrazione ed esito, reset
          della password, codici di verifica, notifiche sui gruppi, avviso al super-admin di un
          amministratore in attesa), verso il servizio di posta configurato sul server. Il
          servizio riceve l'indirizzo del destinatario e il testo del messaggio, che può contenere
          il nome o l'email di un altro utente: il candidato alla registrazione, l'amministratore
          in attesa, i membri di un gruppo. Password e contenuti del vault non vengono mai inviati
          per email.
        </p>
        <p>I dati non vengono diffusi né usati per decisioni automatizzate.</p>
      </Section>

      <Section id="diritti" title="I tuoi dati">
        <p>
          I contenuti del vault si possono esportare in qualsiasi momento in ZIP o CSV, dalle
          Impostazioni; la decifratura avviene solo sul tuo dispositivo. Per i dati di account e
          per i log di audit rivolgiti agli amministratori di KeyWard.
        </p>
        <p>
          Per un reclamo sul trattamento dei dati personali puoi rivolgerti al Garante per la
          protezione dei dati personali (www.garanteprivacy.it).
        </p>
      </Section>

      <Section id="audit" title="Log delle attività">
        <p>
          L'applicazione registra le operazioni per sicurezza, per sapere chi ha avuto accesso a
          quali dati e per scoprire usi impropri. Solo gli amministratori possono leggere i log,
          filtrarli ed esportarli in CSV. Trascorso il periodo di conservazione indicato sopra, i
          log vengono cancellati in automatico.
        </p>
      </Section>

      <Section id="cookie" title="Cookie e archiviazione locale">
        <p>L'applicazione usa solo cookie e memorie locali tecnici, necessari al funzionamento:</p>
        <ul className="list-disc space-y-1 pl-5">
          <li>Cookie di sessione e cookie anti-CSRF, per l'autenticazione e la sicurezza.</li>
          <li>Archiviazione di sessione del browser (sessionStorage), che tiene il vault sbloccato durante la sessione e sparisce alla chiusura della scheda.</li>
          <li>Archiviazione locale persistente (localStorage), solo per preferenze e impostazioni tecniche: tema, stato della barra laterale, filtri della vista scelti dall'utente (per account), impostazioni della consultazione offline e un'impronta crittografica non reversibile delle email degli account entrati dal dispositivo con lo schema di autenticazione aggiornato, così la password non viene più inviata nella forma vecchia. Non contiene contenuti del vault né password.</li>
          <li>
            Copia offline del vault (IndexedDB), solo se l'utente la attiva dalle Impostazioni. I
            contenuti del vault restano cifrati e si leggono solo con la password. L'elenco degli
            utenti e dei gruppi (nomi ed email) resta invece in chiaro, per mostrare condivisioni e
            proprietà senza rete. Lo spazio per i contenuti è limitato: se il vault non ci sta, sul
            dispositivo restano solo i contenuti delle cartelle scelte dall'utente. La copia scade
            dopo 7 giorni e viene cancellata al logout, quando si spegne la funzione o si
            disattiva l'account, al primo accesso di un altro account sullo stesso dispositivo,
            oppure quando l'utente lo chiede dalle Impostazioni. Nelle Impostazioni l'utente può
            anche scegliere di tenerla dopo il logout, per consultarla senza rete: resta cifrata
            (con l'elenco di utenti e gruppi descritto sopra), si apre solo con la password e
            scade comunque dopo 7 giorni. La funzione è spenta per impostazione predefinita ed è
            meglio non attivarla su dispositivi condivisi.
          </li>
        </ul>
        <p>
          Non ci sono cookie di profilazione, di analisi di terze parti o di tracciamento, quindi
          secondo le Linee guida del Garante non serve alcun banner di consenso.
        </p>
      </Section>

      <Section id="sicurezza" title="Misure di sicurezza">
        <ul className="list-disc space-y-1 pl-5">
          <li>Cifratura end-to-end dei contenuti del vault, con chiave derivata dalla password (PBKDF2 a 600.000 iterazioni, RSA-OAEP a 2048 bit).</li>
          <li>Codice di recupero di 160 bit casuali, generato sul dispositivo. La copia della chiave che protegge è cifrata con lo stesso schema (PBKDF2 a 600.000 iterazioni, AES-GCM) e il server la restituisce solo durante un reset della password.</li>
          <li>Autenticazione a due fattori (TOTP), protezione CSRF, limiti di frequenza sulle richieste e blocco dell'account, che si toglie quando l'utente imposta una nuova password.</li>
          <li>Requisiti minimi per le nuove password (almeno 10 caratteri, né ripetitive né banali), controllati nel browser al momento della scelta.</li>
          <li>Codice via email, monouso e con tentativi limitati, per le operazioni che una password rubata non deve bastare a compiere: cambio o reset della password, sostituzione del codice di recupero, attivazione o disattivazione dell'MFA, promozione o invito di un amministratore, passaggio del ruolo di super-admin.</li>
          <li>Cifratura in transito (HTTPS con HSTS).</li>
          <li>Cookie di sessione HttpOnly e Secure, protetti dal token anti-CSRF.</li>
          <li>Blocco automatico del vault dopo 45 minuti di inattività: la chiave di decifratura sparisce dalla memoria, così i contenuti tornano illeggibili anche per chi ha il dispositivo davanti, e l'interfaccia chiude tutte le sezioni (vault, gruppi, utenti, log, impostazioni) finché non si reinserisce la password. La sessione di rete resta valida fino alla sua scadenza (vedi Per quanto tempo) o al logout.</li>
          <li>Quando un utente viene cancellato, i suoi log di audit vengono anonimizzati: autore ed email spariscono dai dettagli, e nome ed email del destinatario, che si leggono dall'account al momento della consultazione, non compaiono più. Vengono cancellate anche le richieste di registrazione legate al suo indirizzo.</li>
          <li>Token anti-CSRF legato alla singola sessione; codici TOTP validi una sola volta; controllo che una sessione ripristinata appartenga davvero all'account che dichiara.</li>
          <li>Le anteprime dei file allegati sono isolate e limitate ai tipi attesi, così un file non può eseguire codice dentro l'applicazione.</li>
          <li>Il modulo di accesso risponde sempre allo stesso modo e non rivela se un'email corrisponde a un account esistente, disattivato o bloccato.</li>
          <li>L'indirizzo IP nei log viene letto dal punto attendibile della catena di proxy, così il client non può falsificarlo.</li>
          <li>Le esportazioni CSV sono protette dall'iniezione di formule nei fogli di calcolo.</li>
          <li>Le dipendenze del server si installano da un file di blocco con hash verificati, così un pacchetto alterato a monte viene rifiutato.</li>
          <li>Le risposte di errore per dati non validi non riportano i valori inviati, password comprese. Sono attivi gli header di isolamento tra origini (COOP e CORP) e i Trusted Types nella Content-Security-Policy.</li>
        </ul>
      </Section>

      <p className="mt-10 text-center text-xs text-slate-400">
        KeyWard · Documento v{VERSION} · Ultimo aggiornamento {UPDATED}
      </p>
    </div>
  );
}
