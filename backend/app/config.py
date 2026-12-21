"""Application configuration loaded from environment variables.

The app runs EXCLUSIVELY on SQL Server (Azure SQL in production, a local
SQL Server container in development/tests): either DATABASE_URL (full
SQLAlchemy URL) or AZURE_SQL_CONNECTION_STRING (raw ODBC connection string)
is required. There is no SQLite fallback anywhere — the app refuses to
start rather than degrade to a different engine.
"""
from functools import lru_cache
from urllib.parse import quote_plus, urlparse

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: str = "development"  # "development" | "production"

    # Database
    database_url: str = ""
    azure_sql_connection_string: str = ""

    # Session / security
    session_secret: str = "dev-only-secret-change-me"
    # Idle window: a session stays alive this long after its last use, not this
    # long after sign-in (see security.renew_session).
    session_ttl_hours: int = 12
    # Hard ceiling measured from sign-in, whatever the activity. Re-authenticate
    # after this no matter what.
    session_absolute_max_hours: int = 7 * 24
    login_max_failures: int = 8
    login_lockout_minutes: int = 15
    # Quanti proxy NOSTRI stanno davanti all'app. Decide quale voce di
    # X-Forwarded-For è il client vero: un proxy accoda alla catena, quindi le
    # voci in testa le ha scritte il chiamante e solo quelle in coda sono
    # attendibili. 1 = solo App Service (l'ultima voce è il client); 2 = un
    # gateway davanti a SWA (la penultima).
    #
    # ATTENZIONE ALLA DIREZIONE IN CUI SI SBAGLIA — non è simmetrica:
    #
    #   TROPPO BASSO  → si legge la voce scritta da un proxy interno. L'IP
    #                   risulta costante e inutile, ma resta NON falsificabile.
    #                   È la degradazione innocua.
    #   TROPPO ALTO   → l'indice scavalca le voci scritte dai proxy e finisce
    #                   in quelle mandate dal CHIAMANTE. L'indirizzo registrato
    #                   torna a essere scelto da chi fa la richiesta, che è
    #                   esattamente il difetto che questa impostazione esiste
    #                   per chiudere. Nessun controllo runtime può accorgersene:
    #                   una voce falsificata è indistinguibile da una vera.
    #
    # Nel dubbio, LASCIARE 1.
    #
    # Come si misura, senza contare a mano. Un browser NON manda
    # X-Forwarded-For, quindi la catena che arriva contiene solo le voci
    # aggiunte dai proxy: `chain_length` di GET /api/audit/forwarded È il numero
    # di hop. Catena di una voce sola = 1, e non c'è niente da cambiare.
    #
    # ECCEZIONE, e riguarda le reti aziendali: se il proxy in uscita
    # dell'azienda aggiunge un X-Forwarded-For suo, per Azure quella voce l'ha
    # mandata il chiamante. Misurando da lì `chain_length` è gonfiato e porta ad
    # alzare questo numero, cioè nella direzione pericolosa. Se `chain[0]` non è
    # il proprio IP pubblico, o se la catena dall'ufficio è più lunga di quella
    # da una connessione domestica o da un hotspot, vale la misura fatta FUORI
    # dalla rete aziendale.
    #
    # Controllo rapido senza chiamare niente: la colonna IP della pagina Audit
    # sulla propria riga di login è già `resolved_client_ip`. Se è il proprio IP
    # pubblico, il valore è giusto.
    trusted_proxy_hops: int = 1
    # GDPR storage limitation: audit logs older than this are purged daily.
    audit_retention_days: int = 90

    # URLs
    frontend_url: str = "http://localhost:5173"
    # Address the app is published on. Every link the app sends out points here,
    # whatever FRONTEND_URL happens to say: a stale app setting used to put the
    # old hostname into invitations and password resets, and a browser scopes
    # the session cookie per hostname — so an emailed link landed people on an
    # address where they were not signed in. Overridable, for a deployment that
    # lives somewhere else.
    public_url: str = ""

    # Bootstrap super-admin (created at startup if missing)
    superadmin_email: str = "superadmin@vault.local"
    superadmin_password: str = ""
    superadmin_name: str = "Super Admin"

    # Azure Blob storage for encrypted file content (optional; falls back to
    # storing the ciphertext in the DB when not configured). Only already-
    # encrypted bytes are ever written — the blob never holds plaintext.
    azure_storage_connection_string: str = ""
    blob_container: str = "vault-content"
    # On-premises alternative to Azure Blob: a directory on the server (a
    # mounted volume). Takes precedence over the connection string when both
    # are set. Same object names as the container, see storage.py.
    local_storage_dir: str = ""

    # Email transport, chosen explicitly: "graph" (Microsoft 365, OAuth2
    # client-credentials), "smtp" (any mail server, TLS required) or "console"
    # (messages written to the backend log: for trying KeyWard out, never for
    # real users — the log then holds invitation and reset links).
    # Never a fallback from one to another: a missing setting of the chosen
    # transport means no mail and an error naming it. A silent fallback once
    # sent company invitations from a personal mailbox, into spam.
    email_transport: str = "graph"
    graph_tenant_id: str = ""
    graph_client_id: str = ""
    graph_client_secret: str = ""
    # Mailbox the app sends from (Graph: the mailbox the app is allowed to send
    # as; SMTP: the From address, which the server must accept for the account).
    mail_sender: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    # "starttls" (port 587) or "ssl" (port 465). No unencrypted option.
    smtp_security: str = "starttls"

    # Tokens
    invite_token_ttl_hours: int = 48
    reset_token_ttl_minutes: int = 60

    # Rate limits (slowapi syntax), keyed on the CLIENT IP. A whole office
    # reaches the app through one NAT address, so an allowance sized for one
    # person locks out the team: 15 people signing in at 9am spent most of
    # their attempts on 429s. What actually stops someone guessing a password
    # is per-account, not per-IP — login_max_failures / login_lockout_minutes
    # above — and that is deliberately left untouched. These caps are here to
    # blunt a single host spraying the whole user list, so they are sized for
    # a busy office rather than a single browser, and are configurable so an
    # unusually large site can raise them without a code change.
    login_rate_limit: str = "60/minute"
    activate_rate_limit: str = "20/minute"
    forgot_password_rate_limit: str = "20/minute"
    reset_password_rate_limit: str = "20/minute"
    # Emailing a verification code (verification.py), per client IP.
    verification_code_rate_limit: str = "10/minute;40/hour"
    registration_rate_limit: str = "5/minute;30/hour"
    registration_retention_days: int = Field(default=30, ge=1, le=365)

    # Responses at or above this size are gzipped; 0 turns compression off.
    # The vault listing halves (3.35 MB -> 1.65 MB on a 2500-item vault) for
    # about 70 ms of CPU, which is worth it for anyone reaching the app over a
    # real network and a waste for a client on the same host. If the App Service
    # ever becomes CPU-bound before it becomes bandwidth-bound, set this to 0
    # and compress at the edge instead.
    gzip_min_size: int = 8192

    # Payload caps (CIPHERTEXT sizes, not the original file). AES-GCM output is
    # base64'd inside a JSON envelope, so a plaintext file arrives ~4/3 larger:
    # the 10 MB client cap becomes ~13.4 MB on the wire. These leave headroom
    # above that — lowering them below it silently rejects uploads the UI
    # advertises as allowed.
    max_content_bytes: int = 14 * 1024 * 1024  # per-item encrypted content cap
    max_request_bytes: int = 18 * 1024 * 1024  # whole request body cap

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    @property
    def site_url(self) -> str:
        """Base address to put in anything the app sends out.

        PUBLIC_URL, which production requires (validate_production): a
        forgotten or outdated FRONTEND_URL once mailed people a link to an old
        hostname, where — cookies being per hostname — they were not signed in.
        Development follows FRONTEND_URL, where localhost is configured.
        """
        if self.public_url:
            return self.public_url.rstrip("/")
        return (self.frontend_url or "").rstrip("/")

    def resolve_database_url(self) -> str:
        url = ""
        if self.database_url:
            url = self.database_url
        elif self.azure_sql_connection_string:
            url = "mssql+pyodbc:///?odbc_connect=" + quote_plus(
                self.azure_sql_connection_string
            )
        if not url:
            raise RuntimeError(
                "FATAL: DATABASE_URL or AZURE_SQL_CONNECTION_STRING is required "
                "(SQL Server only — no fallback engine)."
            )
        if url.startswith("sqlite"):
            raise RuntimeError("FATAL: SQLite is not supported in any environment.")
        return url

    def validate_production(self) -> None:
        if not self.is_production:
            return
        problems = []
        if not (self.database_url or self.azure_sql_connection_string):
            problems.append("missing database configuration (DATABASE_URL)")
        if not self.public_url.startswith("https://"):
            problems.append("PUBLIC_URL must be the https address users open (it goes into every emailed link)")
        if self.session_secret == "dev-only-secret-change-me":
            problems.append("SESSION_SECRET still has its development default")
        # console writes reset links and verification codes into the log: fine
        # for a trial on this machine, an account-takeover path anywhere else.
        if self.email_transport.strip().lower() == "console" and urlparse(self.public_url).hostname not in (
            "localhost", "127.0.0.1", "::1",
        ):
            problems.append("EMAIL_TRANSPORT=console is only allowed with a localhost PUBLIC_URL (use smtp or graph)")
        if problems:
            raise RuntimeError("FATAL production misconfiguration: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()
