"""Email delivery (invites, password resets, verification codes).

The transport is chosen explicitly with EMAIL_TRANSPORT:

- "graph": Microsoft Graph (OAuth2 client-credentials). Needs
  graph_tenant_id/client_id/client_secret and mail_sender; sends via
  POST /users/{mail_sender}/sendMail. The From is the mailbox itself.
- "smtp": any mail server over TLS (STARTTLS or implicit TLS, certificate
  verified). Needs smtp_host and mail_sender; username/password if the server
  asks for them.
- "console": the message is written to the backend log. For trying KeyWard out
  only: invitation and reset links end up in the log.

A missing setting of the chosen transport raises EmailDeliveryError naming it,
and nothing is sent. There is no fallback from one transport to another: an old
SMTP fallback that took over in silence sent company invitations from a
personal Gmail account, which receiving servers cannot tell from spoofing.

Email bodies never contain passwords or vault content, only links and codes.
Messages are sent as multipart text + branded HTML.
"""
import json
import logging
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from html import escape

from .config import get_settings

logger = logging.getLogger("vault.email")

_BRAND = "#0d1b2e"
_ACCENT = "#059669"

_GRAPH_BASE = "https://graph.microsoft.com/v1.0"
_TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
# Cached app-only token: (access_token, expiry_epoch). Client-credentials tokens
# last ~1h; we refresh a minute early rather than per send.
_token_cache: dict[str, tuple[str, float]] = {}


class EmailDeliveryError(Exception):
    pass


def _graph_configured() -> bool:
    s = get_settings()
    return bool(s.graph_tenant_id and s.graph_client_id and s.graph_client_secret and s.mail_sender)


def _graph_token() -> str:
    s = get_settings()
    cached = _token_cache.get(s.graph_client_id)
    if cached and cached[1] > time.time():
        return cached[0]
    data = urllib.parse.urlencode(
        {
            "client_id": s.graph_client_id,
            "client_secret": s.graph_client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }
    ).encode()
    req = urllib.request.Request(
        _TOKEN_URL.format(tenant=urllib.parse.quote(s.graph_tenant_id, safe="")),
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read())
    except urllib.error.HTTPError as exc:  # noqa: PERF203
        # Entra explains itself here (AADSTS7000222 = secret expired, 7000215 =
        # wrong secret, 700016 = unknown app...). This used to travel only in
        # the exception, which every caller swallowed: an expired secret
        # stopped all email and left no trace in the logs.
        reason = _graph_error(exc.read().decode(errors="replace"))
        logger.error("GRAPH TOKEN FAILED code=%s %s", exc.code, reason)
        raise EmailDeliveryError(f"Token Microsoft rifiutato ({exc.code}): {reason}") from exc
    except Exception as exc:  # noqa: BLE001
        logger.error("GRAPH TOKEN FAILED error=%s", exc)
        raise EmailDeliveryError(f"Token Microsoft non ottenuto: {exc}") from exc
    token = payload.get("access_token")
    if not token:
        raise EmailDeliveryError("Graph token response had no access_token")
    ttl = int(payload.get("expires_in", 3600))
    _token_cache[s.graph_client_id] = (token, time.time() + ttl - 60)
    return token


def _send_graph(to: str, subject: str, text_body: str, html_body: str | None) -> None:
    s = get_settings()
    token = _graph_token()
    message = {
        "subject": subject,
        # Prefer the branded HTML; fall back to plain text.
        "body": {"contentType": "HTML" if html_body else "Text", "content": html_body or text_body},
        "toRecipients": [{"emailAddress": {"address": to}}],
    }
    body = json.dumps({"message": message, "saveToSentItems": False}).encode()
    req = urllib.request.Request(
        # Byte-for-byte the URL that has always worked: quote() turns "@" into
        # %40 with or without safe="", and safe="" also encodes "/".
        f"{_GRAPH_BASE}/users/{urllib.parse.quote(s.mail_sender, safe='')}/sendMail",
        data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()  # 202 Accepted, empty body
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        logger.error("GRAPH EMAIL FAILED to=%s subject=%s code=%s body=%s", to, subject, exc.code, detail)
        raise EmailDeliveryError(f"Invio rifiutato da Microsoft ({exc.code}): {_graph_error(detail)}") from exc
    except Exception as exc:  # noqa: BLE001
        logger.error("GRAPH EMAIL FAILED to=%s subject=%s error=%s", to, subject, exc)
        raise EmailDeliveryError(str(exc)) from exc


def _graph_error(body: str) -> str:
    """The human part of an Entra / Graph error body, without trace ids.

    Token errors look like {"error": "invalid_client", "error_description":
    "AADSTS7000222: ..."}; Graph errors like {"error": {"code": ...,
    "message": ...}}. Neither carries a secret."""
    try:
        data = json.loads(body)
    except ValueError:
        return body[:300]
    err = data.get("error")
    if isinstance(err, dict):
        return f"{err.get('code', '')}: {err.get('message', '')}".strip(": ")[:500]
    desc = data.get("error_description") or ""
    # Entra appends "Trace ID: ... Correlation ID: ... Timestamp: ..." lines.
    desc = desc.split("\r\n")[0].split(" Trace ID:")[0]
    return f"{err or ''}: {desc}".strip(": ")[:500]


def _shell(title: str, preheader: str, intro: str, action_html: str, footer: str) -> str:
    """The branded frame every email shares; `action_html` is the part that
    differs (a button with its link, or a code)."""
    safe_intro = escape(intro).replace("\n", "<br>")
    safe_footer = escape(footer).replace("\n", "<br>")
    return f"""\
<!doctype html>
<html lang="it"><body style="margin:0;padding:0;background:#f1f5f9;">
  <div style="display:none;max-height:0;overflow:hidden;">{escape(preheader)}</div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f5f9;padding:24px 0;">
    <tr><td align="center">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0"
             style="max-width:480px;background:#ffffff;border-radius:16px;overflow:hidden;
                    box-shadow:0 4px 24px rgba(15,23,42,.08);font-family:system-ui,-apple-system,'Segoe UI',sans-serif;">
        <tr><td style="background:{_BRAND};padding:28px 32px;">
          <span style="color:#fff;font-size:18px;font-weight:700;letter-spacing:.2px;">🔐 KeyWard</span>
        </td></tr>
        <tr><td style="padding:32px;">
          <h1 style="margin:0 0 12px;font-size:20px;color:#0f172a;">{escape(title)}</h1>
          <p style="margin:0 0 24px;font-size:14px;line-height:1.6;color:#475569;">{safe_intro}</p>
          {action_html}
        </td></tr>
        <tr><td style="padding:20px 32px;border-top:1px solid #e2e8f0;">
          <p style="margin:0;font-size:12px;line-height:1.6;color:#94a3b8;">{safe_footer}</p>
        </td></tr>
      </table>
      <p style="margin:16px 0 0;font-size:11px;color:#cbd5e1;">KeyWard — credenziali, note e documenti del team</p>
    </td></tr>
  </table>
</body></html>"""


def _html_shell(title: str, intro: str, button_label: str, link: str, footer: str) -> str:
    button = f"""<table role="presentation" cellpadding="0" cellspacing="0"><tr>
            <td style="border-radius:10px;background:{_ACCENT};">
              <a href="{escape(link)}" style="display:inline-block;padding:13px 26px;color:#fff;
                 font-size:14px;font-weight:600;text-decoration:none;border-radius:10px;">{escape(button_label)}</a>
            </td>
          </tr></table>
          <p style="margin:24px 0 0;font-size:12px;line-height:1.6;color:#94a3b8;
                    word-break:break-all;">Se il pulsante non funziona, copia questo link:<br>
            <a href="{escape(link)}" style="color:{_ACCENT};">{escape(link)}</a></p>"""
    return _shell(title, title, intro, button, footer)


def _missing_settings() -> list[str]:
    """Settings the chosen transport needs and does not have."""
    s = get_settings()
    transport = s.email_transport.strip().lower()
    if transport == "graph":
        if _graph_configured():
            return []
        need = (
            ("GRAPH_TENANT_ID", s.graph_tenant_id),
            ("GRAPH_CLIENT_ID", s.graph_client_id),
            ("GRAPH_CLIENT_SECRET", s.graph_client_secret),
            ("MAIL_SENDER", s.mail_sender),
        )
    elif transport == "smtp":
        need = (("SMTP_HOST", s.smtp_host), ("MAIL_SENDER", s.mail_sender))
        if s.smtp_security not in ("starttls", "ssl"):
            return ["SMTP_SECURITY (starttls o ssl)"]
    elif transport == "console":
        need = ()
    else:
        return ["EMAIL_TRANSPORT (graph, smtp o console)"]
    return [name for name, value in need if not value]


def _send_smtp(to: str, subject: str, text_body: str, html_body: str | None) -> None:
    s = get_settings()
    msg = EmailMessage()
    msg["From"] = s.mail_sender
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    tls = ssl.create_default_context()  # verifies the server certificate
    try:
        if s.smtp_security == "ssl":
            server = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=15, context=tls)
        else:
            server = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15)
            server.starttls(context=tls)
        with server:
            if s.smtp_username:
                server.login(s.smtp_username, s.smtp_password)
            server.send_message(msg)
    except Exception as exc:  # noqa: BLE001
        logger.error("SMTP EMAIL FAILED to=%s subject=%s error=%s", to, subject, exc)
        raise EmailDeliveryError(f"Invio SMTP non riuscito: {exc}") from exc


def _send(to: str, subject: str, text_body: str, html_body: str | None = None) -> None:
    missing = _missing_settings()
    if missing:
        logger.error("EMAIL NOT SENT (missing: %s) to=%s subject=%s", ", ".join(missing), to, subject)
        raise EmailDeliveryError("Trasporto email non configurato: manca " + ", ".join(missing))
    transport = get_settings().email_transport.strip().lower()
    if transport == "console":
        logger.warning("EMAIL (EMAIL_TRANSPORT=console, non inviata)\nTo: %s\nSubject: %s\n\n%s", to, subject, text_body)
    elif transport == "smtp":
        _send_smtp(to, subject, text_body, html_body)
    else:
        _send_graph(to, subject, text_body, html_body)


def send_invite(to: str, token: str, ttl_hours: int) -> None:
    settings = get_settings()
    link = f"{settings.site_url}/activate?token={token}"
    intro = (
        "Sei stato invitato su KeyWard, la cassaforte condivisa del team: credenziali, "
        "note e documenti, cifrati end-to-end. "
        "Attiva il tuo account e imposta la tua password personale per iniziare."
    )
    footer = f"Il link scade tra {ttl_hours} ore. Se non ti aspettavi questo invito, ignora l'email."
    text = f"Sei stato invitato a KeyWard.\n\nAttiva il tuo account:\n{link}\n\n{footer}"
    _send(to, "Invito a KeyWard", text, _html_shell("Attiva il tuo account", intro, "Attiva account", link, footer))


def send_group_access_pending(to: str, group_name: str, member_names: list[str]) -> None:
    """One or more members were added to a group by someone who doesn't hold the
    group key.

    The key exists only inside the members, so the server cannot hand it over:
    a member who has it must open the vault once, and their client shares it
    automatically. This nudges them to do it instead of leaving the new members
    waiting indefinitely. Contains no secret — only names and a link.

    Takes the whole batch: adding five people sends one email listing five, not
    five emails."""
    settings = get_settings()
    link = settings.site_url
    n = len(member_names)
    who = member_names[0] if n == 1 else ", ".join(member_names)
    subject_who = "Accesso in attesa" if n == 1 else f"{n} accessi in attesa"
    verb = "è stato aggiunto" if n == 1 else "sono stati aggiunti"
    intro = (
        f"{who} {verb} al gruppo \"{group_name}\", ma non "
        f"{'può' if n == 1 else 'possono'} ancora accedere a ciò che è condiviso con il gruppo.\n\n"
        "La chiave del gruppo è cifrata e vive solo nei membri: il server non la possiede. "
        "Ti basta accedere al vault e sbloccarlo — l'accesso verrà completato automaticamente."
    )
    footer = "Se non ti aspettavi questa richiesta, verifica con chi gestisce il gruppo."
    text = (
        f"{who} {verb} al gruppo \"{group_name}\" ed "
        f"{'è' if n == 1 else 'sono'} in attesa di accesso.\n\n"
        f"Accedi al vault per completarlo:\n{link}\n\n{footer}"
    )
    _send(
        to,
        f"{subject_who} nel gruppo {group_name}",
        text,
        _html_shell(subject_who, intro, "Apri il vault", link, footer),
    )


def send_registration_request(to: str, candidate_email: str) -> None:
    link = f"{get_settings().site_url}/users#registrazioni"
    intro = (
        f"{candidate_email} ha richiesto la registrazione a KeyWard. "
        "Accedi come amministratore per approvare o rifiutare la richiesta. "
        "Il candidato non può accedere prima della tua approvazione."
    )
    footer = "La password del candidato non viene mai inclusa nelle email."
    _send(to, "KeyWard: richiesta di registrazione", f"{intro}\n\n{link}\n\n{footer}",
          _html_shell("Nuova richiesta di registrazione", intro, "Esamina richiesta", link, footer))


def send_registration_decision(to: str, approved: bool) -> None:
    link = f"{get_settings().site_url}/login"
    title = "Registrazione approvata" if approved else "Registrazione rifiutata"
    intro = (
        "Un amministratore ha approvato la tua registrazione a KeyWard. "
        "Puoi accedere con l'email e la password scelte durante la registrazione."
        if approved else
        "Un amministratore ha rifiutato la tua richiesta di registrazione a KeyWard. "
        "La richiesta non ha creato un account e non consente l'accesso al sistema."
    )
    footer = "Se non hai richiesto la registrazione, puoi ignorare questa email."
    _send(to, f"KeyWard: {title.lower()}", f"{intro}\n\n{link}\n\n{footer}",
          _html_shell(title, intro, "Vai al login", link, footer))


def send_admin_access_waiting(to: str, admin_label: str, waiting_count: int) -> None:
    link = f"{get_settings().site_url}/"
    elementi = "1 elemento" if waiting_count == 1 else f"{waiting_count} elementi"
    intro = (
        f"{admin_label} è amministratore di KeyWard ma non può ancora aprire {elementi}. "
        "Le chiavi può consegnarle solo un amministratore collegato: il server non le possiede. "
        "Apri KeyWard: il tuo browser completa l'accesso da solo, non devi fare altro."
    )
    footer = "Questa email non contiene password né contenuti del vault."
    _send(to, "KeyWard: un amministratore attende l'accesso", f"{intro}\n\n{link}\n\n{footer}",
          _html_shell("Un amministratore attende l'accesso", intro, "Apri KeyWard", link, footer))


def send_password_reset(to: str, token: str, ttl_minutes: int) -> None:
    settings = get_settings()
    link = f"{settings.site_url}/reset-password?token={token}"
    intro = (
        "È stata richiesta la reimpostazione della tua password. "
        "Imposta una nuova password tramite il pulsante qui sotto."
    )
    footer = (
        f"Il link scade tra {ttl_minutes} minuti. Se non hai richiesto tu il reset, ignora questa email.\n"
        "Al primo accesso ti verrà chiesto il codice di recupero: con quello ritrovi tutto il vault. "
        "Senza, gli elementi che solo tu potevi aprire non saranno recuperabili."
    )
    text = f"Reimposta la password di KeyWard.\n\n{link}\n\n{footer}"
    _send(to, "Reimposta la password di KeyWard", text,
          _html_shell("Nuova password", intro, "Imposta password", link, footer))


def _code_shell(title: str, intro: str, code: str, footer: str) -> str:
    """The code in place of the button: these emails carry nothing to click,
    so a forwarded or spoofed one has no link to lure with."""
    block = f"""<p style="margin:0;padding:16px 0;text-align:center;background:#f1f5f9;border-radius:10px;
                    font-family:ui-monospace,Consolas,monospace;font-size:32px;font-weight:700;
                    letter-spacing:8px;color:#0f172a;">{escape(code)}</p>"""
    return _shell(title, f"{title}: {code}", intro, block, footer)


def send_verification_code(
    to: str, code: str, action: str, ttl_minutes: int, password_forgotten: bool = False
) -> None:
    """`action` completes "Per confermare ..." (e.g. "il cambio della password").
    `password_forgotten`: that code is asked for with just the address, so an
    unrequested one says nothing about the password."""
    intro = (
        f"Per confermare {action} su KeyWard inserisci questo codice nella pagina che "
        "te lo ha chiesto."
    )
    if password_forgotten:
        if_not_you = (
            "Se non hai chiesto tu il reset, puoi ignorare questa email: senza il codice "
            "nessuno può cambiare la tua password."
        )
    else:
        if_not_you = (
            "Se non hai chiesto tu questa operazione, qualcuno conosce la tua password: "
            "cambiala e avvisa un amministratore."
        )
    footer = (
        f"Il codice scade tra {ttl_minutes} minuti e vale una sola volta. Non comunicarlo a "
        "nessuno: KeyWard non te lo chiederà mai per email o telefono.\n"
        + if_not_you
    )
    text = f"Codice di verifica KeyWard: {code}\n\n{intro}\n\n{footer}"
    _send(to, f"KeyWard: codice di verifica {code}", text,
          _code_shell("Codice di verifica", intro, code, footer))
