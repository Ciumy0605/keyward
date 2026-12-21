"""Diagnose and test email delivery, using the app's own sending code.

Run it with no address to only report which transport is active and why; give
it an address to actually send. Deliberately built on `app.emailer` rather than
on a parallel implementation: a test that sends through a transport of its own
proves nothing about what the application does.

    cd backend
    .venv/Scripts/python.exe tools/test_email.py                 # diagnose only
    .venv/Scripts/python.exe tools/test_email.py you@example.com # send a test

Configuration comes from the environment and from backend/.env, exactly as the
app reads it. To test the production setup, export the same values the server
uses (never copy secrets into a file that git can see).

No database is touched and no secret is printed.
"""
import base64
import json
import sys
from pathlib import Path

# Windows consoles still default to a legacy codepage, which turns the accents
# in this output into mojibake and can abort the script outright.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except AttributeError:  # pragma: no cover - very old interpreters
    pass

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import get_settings  # noqa: E402
from app import emailer  # noqa: E402


def _mask(value: str) -> str:
    return f"set ({len(value)} char)" if value else "MANCANTE"


def diagnose() -> bool:
    """Print what the app would do with this configuration. True if it can send."""
    s = get_settings()
    transport = s.email_transport.strip().lower()

    print("=" * 62)
    print("CONFIGURAZIONE EMAIL")
    print("=" * 62)
    print(f"  environment      : {s.environment}")
    print(f"  EMAIL_TRANSPORT  : {transport}")
    print(f"  MAIL_SENDER      : {s.mail_sender or 'MANCANTE'}")
    if transport == "graph":
        print(f"    GRAPH_TENANT_ID    : {_mask(s.graph_tenant_id)}")
        print(f"    GRAPH_CLIENT_ID    : {_mask(s.graph_client_id)}")
        print(f"    GRAPH_CLIENT_SECRET: {_mask(s.graph_client_secret)}")
    elif transport == "smtp":
        print(f"    SMTP_HOST          : {s.smtp_host or 'MANCANTE'}:{s.smtp_port} ({s.smtp_security})")
        print(f"    SMTP_USERNAME      : {s.smtp_username or '(nessuno)'}")
        print(f"    SMTP_PASSWORD      : {_mask(s.smtp_password)}")
    print()

    missing = emailer._missing_settings()
    if missing:
        print("  ==> NESSUN INVIO POSSIBILE: manca " + ", ".join(missing) + ".")
        return False
    if transport == "console":
        print("  ==> console: le email finiscono nel log, nessun invio reale.")
    else:
        print(f"  ==> TRASPORTO ATTIVO: {transport}, mittente {s.mail_sender}")
    return True


def _token_claims(token: str) -> dict:
    """Read the (unverified) claims of the app-only token.

    Not a security check — the token is ours and Microsoft signed it. It is the
    only way to see which permissions were actually granted WITHOUT sending
    anything: a client-credentials token is issued whatever permissions the app
    has, and `roles` lists exactly the application permissions an admin has
    consented to. Missing Mail.Send here and a wrong mailbox both surface as the
    same 403 at send time, which is why they get told apart before that.
    """
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def check_graph_token() -> bool:
    """Acquire the app-only token on its own, so a credential problem is not
    reported as a send problem."""
    print()
    print("-- Token Graph (client credentials) --")
    try:
        token = emailer._graph_token()
    except Exception as exc:  # noqa: BLE001
        text = str(exc)
        print(f"  FALLITO: {text}")
        if "invalid_client" in text or "AADSTS7000215" in text:
            print("  → il client secret è errato o scaduto.")
        elif "AADSTS900023" in text or "tenant" in text.lower():
            print("  → tenant id errato.")
        elif "unauthorized_client" in text:
            print("  → l'app non è autorizzata su questo tenant.")
        return False
    print("  OK: token ottenuto (credenziali valide).")

    try:
        claims = _token_claims(token)
    except Exception:  # noqa: BLE001
        print("  (claims del token non leggibili: salto il controllo permessi)")
        return True

    roles = claims.get("roles") or []
    print(f"  app        : {claims.get('app_displayname')} / {claims.get('appid')}")
    print(f"  tenant     : {claims.get('tid')}")
    print(f"  permessi   : {', '.join(roles) if roles else 'NESSUNO'}")
    if "Mail.Send" not in roles:
        print()
        print("  ⚠ Mail.Send NON è tra i permessi concessi: l'invio fallirà con 403.")
        print("    Serve il permesso di tipo APPLICAZIONE (non delegato) su Microsoft")
        print("    Graph, con consenso amministratore concesso sul tenant.")
        return False
    print("  → Mail.Send concesso: resta solo la casella (MAIL_SENDER).")
    return True


def explain_send_error(exc: Exception) -> None:
    text = str(exc)
    print(f"  FALLITO: {text}")
    hints = [
        ("ErrorAccessDenied", "manca il consenso admin su Mail.Send (application) "
                              "o l'Application Access Policy non copre questa casella."),
        ("ErrorInvalidUser", "MAIL_SENDER non corrisponde a una casella del tenant."),
        ("ResourceNotFound", "MAIL_SENDER non esiste."),
        ("MailboxNotEnabled", "l'account MAIL_SENDER non ha una casella (serve licenza "
                              "o una shared mailbox vera)."),
    ]
    for needle, why in hints:
        if needle in text:
            print(f"  → {why}")
            return


def main() -> int:
    can_send = diagnose()
    is_graph = can_send and get_settings().email_transport.strip().lower() == "graph"
    to = sys.argv[1] if len(sys.argv) > 1 else ""

    if is_graph and not check_graph_token():
        return 1

    if not to:
        print()
        print("Nessun destinatario indicato: nessun invio.")
        print("Per provare davvero:  python tools/test_email.py indirizzo@dominio")
        return 0

    print()
    print(f"-- Invio di prova a {to} --")
    try:
        emailer._send(
            to,
            "KeyWard — prova di invio",
            "Messaggio di prova inviato da KeyWard.\n\n"
            "Se lo stai leggendo, il trasporto configurato funziona.\n"
            "Controlla se è arrivato in Posta in arrivo o in Posta indesiderata.",
            None,
        )
    except Exception as exc:  # noqa: BLE001
        explain_send_error(exc)
        return 1
    print("  OK: il server ha accettato il messaggio.")
    print()
    print("Accettato non vuol dire consegnato: guarda nella casella, e")
    print("controlla ANCHE la posta indesiderata prima di dire che funziona.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
