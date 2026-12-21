# Sicurezza

KeyWard custodisce password: una vulnerabilità conta più di un bug qualsiasi.

## Segnalare una vulnerabilità

**Non aprire una issue pubblica.** Usa la segnalazione privata di GitHub:
scheda **Security** del repository → **Report a vulnerability**.

Indica la versione (commit), come riprodurre il problema e cosa permette a chi
lo sfrutta. Una prima risposta arriva di solito entro una settimana.

## Cosa conta

- Qualsiasi modo in cui il server, o chi lo controlla, possa leggere contenuti
  del vault in chiaro (il modello è zero-knowledge: vedi [CRITTOGRAFIA.md](CRITTOGRAFIA.md)).
- Accesso a elementi, gruppi o funzioni di amministrazione senza averne diritto.
- Problemi dell'estensione per il browser che espongano credenziali a un sito
  diverso da quello della credenziale.

Non sono vulnerabilità di KeyWard: un'installazione con `EMAIL_TRANSPORT=console`
(scrive link e codici nel log, per scelta), un certificato autofirmato usato
in produzione, o un server già compromesso a livello di sistema operativo.

## Verifiche fatte

Il codice è stato sottoposto ad analisi statica, dinamica e delle dipendenze con HCL AppScan, e i
rilievi sono stati corretti. Non sostituisce un test di penetrazione indipendente, che non è stato
fatto.

## Versioni supportate

Solo l'ultima versione su `main`.
