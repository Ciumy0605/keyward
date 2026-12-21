"""Password hashing, tokens, sessions, CSRF, TOTP."""
import base64
import hashlib
import hmac
import re
import secrets
import time
from datetime import timedelta

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from fastapi import Request, Response
from sqlalchemy.orm import Session as DbSession

from .audit import client_ip
from .config import get_settings
from .models import Session as SessionModel, User, utcnow

_hasher = PasswordHasher()

MIN_PASSWORD_LENGTH = 10

SESSION_COOKIE = "vault_session"
CSRF_COOKIE = "vault_csrf"
CSRF_HEADER = "x-csrf-token"

# Steps of clock drift tolerated on either side of the current one.
TOTP_VALID_WINDOW = 1


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password_hash:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


# Hash di un valore casuale, calcolato una volta all'avvio. Serve a far pagare
# il costo di Argon2 anche quando non c'è nessun hash da verificare: senza,
# un'email inesistente riceve la risposta in un millesimo del tempo di una
# esistente, e la differenza si misura senza strumenti particolari.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))


def burn_password_time(password: str) -> None:
    """Consuma lo stesso tempo di una verifica vera, e scarta il risultato.

    Da chiamare su ogni percorso di login che fallisce PRIMA di arrivare a
    `verify_password`, così il tempo di risposta non distingue un account
    inesistente da uno esistente con la password sbagliata."""
    verify_password(password, _DUMMY_HASH)


# ---------- Login secret: derived on the client, never the password ----------
#
# The password does two jobs in KeyWard: it proves who you are to the server,
# and it unlocks your private key in the browser. Sending the password itself
# to log in meant the server — or anything reading the traffic after TLS
# terminates — saw the very secret that decrypts the vault.
#
# Scheme 2 splits the two. The client derives an *auth key* from the password
# and sends only that; the server stores Argon2(auth key) as before. The vault
# key is still derived from the password with its own random salt, so the auth
# key opens nothing: turning it back into the password means brute-forcing
# 600 000 PBKDF2 rounds per guess.
#
# The client-side derivation MUST stay byte-for-byte identical in
# frontend/src/crypto/vaultCrypto.ts (deriveAuthKey) and in
# browser-extension/crypto.js — change one and nobody can log in.
#
# Scheme 1 is the old one: Argon2 of the password. Accounts move from 1 to 2 on
# their next successful login. Clients that still send the plain password
# (an extension not yet updated, a cached page) keep working: the server
# derives the auth key itself for them.
AUTH_SCHEME_LEGACY = 1
AUTH_SCHEME_DERIVED = 2
AUTH_KDF_ITERATIONS = 600_000
_AUTH_SALT_PREFIX = "keyward-auth-v2|"
_AUTH_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")  # base64 of 32 bytes


def derive_auth_key(email: str, password: str) -> str:
    salt = hashlib.sha256((_AUTH_SALT_PREFIX + email.strip().lower()).encode()).digest()
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, AUTH_KDF_ITERATIONS, 32)
    return base64.b64encode(key).decode()


def is_auth_key(value: str) -> bool:
    return bool(_AUTH_KEY_RE.match(value or ""))


def check_secret(
    user, secret: str, scheme: int, legacy_password: str | None = None
) -> tuple[bool, str | None]:
    """Does `secret` prove `user`'s identity? Returns (ok, auth key to store).

    The second value is set when the account should move to scheme 2 on
    success; the caller stores it only once the whole operation succeeds.

    Cost is kept the same on every path of a given request scheme, so the
    response time says neither whether the account exists nor which scheme it
    is on: scheme-2 requests always pay one Argon2, scheme-1 requests always
    pay the PBKDF2 derivation plus one Argon2.
    """
    if scheme == AUTH_SCHEME_DERIVED:
        if not is_auth_key(secret):
            burn_password_time(secret)
            return False, None
        if user.auth_scheme == AUTH_SCHEME_DERIVED:
            return verify_password(secret, user.password_hash), None
        # Old hash, new client: only the password itself can prove the account,
        # once, and then the account moves to the auth key.
        if legacy_password is None:
            burn_password_time(secret)
            return False, None
        # The key stored from now on must be the one this very password derives:
        # a caller-chosen key would replace the owner's credential with the
        # password alone, skipping the mailbox code change-password requires.
        if verify_password(legacy_password, user.password_hash) and hmac.compare_digest(
            secret, derive_auth_key(user.email, legacy_password)
        ):
            return True, secret
        return False, None
    derived = derive_auth_key(user.email, secret)
    if user.auth_scheme == AUTH_SCHEME_DERIVED:
        return verify_password(derived, user.password_hash), None
    if verify_password(secret, user.password_hash):
        return True, derived
    return False, None


def burn_secret_time(secret: str, scheme: int, email: str = "") -> None:
    """burn_password_time for a request of the given scheme, at its full cost."""
    if scheme != AUTH_SCHEME_DERIVED:
        derive_auth_key(email, secret)
    burn_password_time(secret)


def new_secret_hash(email: str, secret: str, scheme: int) -> str:
    """The hash to store for a newly chosen secret — always scheme 2."""
    key = secret if scheme == AUTH_SCHEME_DERIVED else derive_auth_key(email, secret)
    return hash_password(key)


def new_secret_error(secret: str, scheme: int) -> str | None:
    """Validation of a newly chosen secret. With scheme 2 the server never sees
    the password, so the length policy is enforced by the client; here only the
    shape of the auth key can be checked."""
    if scheme == AUTH_SCHEME_DERIVED:
        return None if is_auth_key(secret) else "Credenziale in formato non valido."
    return validate_password_policy(secret)


def validate_password_policy(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"La password deve avere almeno {MIN_PASSWORD_LENGTH} caratteri."
    return None


def verify_totp(user: User, code: str | None) -> bool:
    """Check a TOTP code and burn the timestep it came from.

    A code is valid for its whole tolerance window (~90s at ±1 step), so
    accepting it more than once lets anyone who observed it — phishing proxy,
    a glance over the shoulder, clipboard malware — reuse it while it lasts.
    RFC 6238 §5.2 requires a single use, so the accepted step is recorded on
    the user and any step at or before it is refused from then on.

    Mutates `user`; the caller commits (every call site already does on the
    success path).
    """
    if not user.mfa_secret or not code:
        return False
    supplied = code.strip()
    totp = pyotp.TOTP(user.mfa_secret)
    current = int(time.time()) // totp.interval
    for offset in range(-TOTP_VALID_WINDOW, TOTP_VALID_WINDOW + 1):
        step = current + offset
        if not hmac.compare_digest(totp.at(step * totp.interval), supplied):
            continue
        if user.mfa_last_timestep is not None and step <= user.mfa_last_timestep:
            return False  # already used (or older than) the last accepted code
        user.mfa_last_timestep = step
        return True
    return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: DbSession, user: User, request: Request) -> tuple[str, str]:
    """Create a DB-backed session; returns (raw_token, csrf_token)."""
    settings = get_settings()
    raw = new_token()
    csrf = new_token()
    db.add(
        SessionModel(
            user_id=user.id,
            token_hash=hash_token(raw),
            csrf_token=csrf,
            expires_at=utcnow() + timedelta(hours=settings.session_ttl_hours),
            ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:400],
        )
    )
    db.commit()
    return raw, csrf


def get_session(db: DbSession, raw_token: str) -> SessionModel | None:
    if not raw_token:
        return None
    sess = (
        db.query(SessionModel)
        .filter(SessionModel.token_hash == hash_token(raw_token))
        .first()
    )
    if not sess or sess.expires_at < utcnow():
        return None
    return sess


def renew_session(db: DbSession, sess: SessionModel) -> bool:
    """Slide a session's expiry forward, up to a ceiling fixed at sign-in.

    The window used to be absolute: it started at login and was never touched
    again, so someone working without a break was signed out mid-task once the
    TTL ran out, and reopening a tab the morning after always landed on the
    login form. Renewal only kicks in past the halfway mark, which keeps this
    to at most one write per half-window rather than one per request.

    Returns whether the expiry moved, so the caller can refresh the cookie —
    otherwise the browser would still drop it at the original time.
    """
    settings = get_settings()
    now = utcnow()
    ttl = timedelta(hours=settings.session_ttl_hours)
    if sess.expires_at - now > ttl / 2:
        return False
    ceiling = sess.created_at + timedelta(hours=settings.session_absolute_max_hours)
    target = min(now + ttl, ceiling)
    if target <= sess.expires_at:
        return False  # at the ceiling: let it run out and force a fresh login
    sess.expires_at = target
    db.commit()
    return True


def destroy_session(db: DbSession, raw_token: str) -> None:
    db.query(SessionModel).filter(
        SessionModel.token_hash == hash_token(raw_token)
    ).delete()
    db.commit()


def destroy_user_sessions(db: DbSession, user_id: int) -> None:
    db.query(SessionModel).filter(SessionModel.user_id == user_id).delete()
    db.commit()


def destroy_other_sessions(db: DbSession, user_id: int, keep_session_id: int | None) -> int:
    """Every session of the user but `keep_session_id`. Not committed: it goes
    with the change that calls for it."""
    q = db.query(SessionModel).filter(SessionModel.user_id == user_id)
    if keep_session_id is not None:
        q = q.filter(SessionModel.id != keep_session_id)
    return q.delete(synchronize_session=False)


def _session_cookie_options() -> dict:
    settings = get_settings()
    max_age = settings.session_ttl_hours * 3600
    if settings.is_production:
        # SameSite=None + Secure: the browser extension calls the API cross-site.
        common = {"secure": True, "samesite": "none", "max_age": max_age, "path": "/"}
    else:
        common = {"secure": False, "samesite": "lax", "max_age": max_age, "path": "/"}
    return common


def set_csrf_cookie(response: Response, csrf_token: str, max_age: int | None = None) -> None:
    common = _session_cookie_options()
    if max_age is not None:
        common["max_age"] = max(1, max_age)
    # CSRF cookie readable by JS (double-submit pattern).
    response.set_cookie(CSRF_COOKIE, csrf_token, httponly=False, **common)


def set_session_cookies(response: Response, raw_token: str, csrf_token: str) -> None:
    response.set_cookie(SESSION_COOKIE, raw_token, httponly=True, **_session_cookie_options())
    set_csrf_cookie(response, csrf_token)


def clear_session_cookies(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
