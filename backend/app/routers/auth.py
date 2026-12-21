import hashlib
import hmac
import logging
from datetime import timedelta

import pyotp
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from ..audit import client_ip, log_event
from ..config import get_settings
from ..database import get_db
from ..deps import get_current_user, limiter
from .. import verification
from ..verification import EmailCodeError
from ..emailer import EmailDeliveryError, send_verification_code
from ..models import ROLE_ADMIN, EmailToken, RegistrationRequest, User, VaultUserKey, utcnow
from ..registration import notify_registration, registration_cutoff
from ..schemas import (
    ActivateRequest,
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    MfaDisableRequest,
    MfaEnableRequest,
    MfaSetupRequest,
    MfaSetupResponse,
    ResetPasswordRequest,
    RegisterRequest,
    UserOut,
    VerificationCodeRequest,
)
from ..security import (
    SESSION_COOKIE,
    AUTH_SCHEME_DERIVED,
    burn_secret_time,
    check_secret,
    clear_session_cookies,
    create_session,
    destroy_other_sessions,
    destroy_session,
    destroy_user_sessions,
    hash_password,
    hash_token,
    new_token,
    set_csrf_cookie,
    set_session_cookies,
    new_secret_error,
    new_secret_hash,
    verify_totp,
)

logger = logging.getLogger("vault.auth")
router = APIRouter(prefix="/api/auth", tags=["auth"])


def _user_out(db: DbSession, user: User) -> UserOut:
    out = UserOut.model_validate(user)
    out.enrolled = db.get(VaultUserKey, user.id) is not None
    return out


@router.post("/register", status_code=202)
@limiter.limit(lambda: get_settings().registration_rate_limit)
def register(
    request: Request,
    body: RegisterRequest,
    background_tasks: BackgroundTasks,
    db: DbSession = Depends(get_db),
):
    policy_error = new_secret_error(body.password, body.scheme)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)
    email = str(body.email).lower()
    # Pay the same hashing cost for duplicates. Neither the response nor a
    # replacement password reveals or changes an existing account/request.
    password_hash = new_secret_hash(email, body.password, body.scheme)
    result = {"message": "Se l'indirizzo può essere registrato, la richiesta sarà esaminata dagli amministratori. Riceverai l'esito via email."}
    # Every early return below answers exactly like a success, on purpose: the
    # caller must not learn whether the address exists. The server log is the
    # one place that says which branch was taken — without it a registration
    # that "produces nothing" cannot be told apart from a broken one. No email
    # in these lines: the reason is enough to diagnose, the address is personal.
    if db.query(User).filter(User.email == email).first():
        logger.info("Registration ignored: an account with this email already exists")
        return result
    db.query(RegistrationRequest).filter(
        RegistrationRequest.email == email,
        RegistrationRequest.created_at < registration_cutoff(),
    ).delete(synchronize_session=False)
    # A request that has already been decided does not block a new one. An
    # approved one with no account left is a leftover of a deleted user; a
    # rejected one used to silence the address for the whole retention window,
    # so whoever was turned down once could never be reconsidered — and since
    # the answer is always "request received", nobody could tell. Only a
    # request still waiting for a decision blocks: one at a time per address.
    db.query(RegistrationRequest).filter(
        RegistrationRequest.email == email,
        RegistrationRequest.status != "pending",
    ).delete(synchronize_session=False)
    existing = db.query(RegistrationRequest).filter(RegistrationRequest.email == email).first()
    if existing:
        logger.info(
            "Registration ignored: request %s for this email is already %s",
            existing.id, existing.status,
        )
        db.commit()
        return result
    candidate = RegistrationRequest(
        email=email, password_hash=password_hash, auth_scheme=AUTH_SCHEME_DERIVED
    )
    db.add(candidate)
    try:
        db.flush()
        log_event(db, "registration_requested", target_type="registration", target_id=candidate.id, request=request)
        db.commit()
    except IntegrityError:
        db.rollback()
        # Two submissions racing on the unique email is the expected cause;
        # anything else (a schema drift, a constraint) must not stay invisible.
        logger.warning("Registration not stored: integrity error", exc_info=True)
        return result
    background_tasks.add_task(notify_registration, candidate.id)
    return result


def _legacy_hint(email: str, user: User | None) -> bool:
    """Would a retry with the old password help this login? Told to the client
    with a failed scheme-2 login, so it sends the plain password ONLY for an
    account still on the old hash — never for one already moved, where a typo
    used to hand the server an almost-right password.

    Must not tell who is registered: for an address with no account the answer
    is made up, but always the same for that address (HMAC with the server
    secret), so asking twice gives nothing and a made-up answer looks exactly
    like a real one. What a real account reveals is only its own scheme, to
    someone who already knows it exists.
    """
    if user is not None and user.password_hash:
        return user.auth_scheme != AUTH_SCHEME_DERIVED
    mac = hmac.new(
        get_settings().session_secret.encode(),
        b"keyward-legacy-hint|" + email.strip().lower().encode(),
        hashlib.sha256,
    ).digest()
    return bool(mac[0] & 1)


def _login_denied(body: LoginRequest, user: User | None) -> JSONResponse:
    """The one answer to every failed login: same status, same `detail` as
    always (older clients compare it), plus `legacy` for scheme-2 requests."""
    content: dict = {"detail": "Credenziali non valide."}
    if body.scheme == AUTH_SCHEME_DERIVED:
        content["legacy"] = _legacy_hint(body.email, user)
    return JSONResponse(status_code=401, content=content)


def _count_login_failure(db: DbSession, user: User, request: Request) -> None:
    """One failed login (wrong secret or wrong TOTP) toward the account lockout."""
    settings = get_settings()
    user.failed_login_count += 1
    if user.failed_login_count >= settings.login_max_failures:
        user.locked_until = utcnow() + timedelta(minutes=settings.login_lockout_minutes)
        user.failed_login_count = 0
        log_event(db, "login_lockout", user.id, request=request)
    db.commit()


@router.post("/login", response_model=LoginResponse)
@limiter.limit(lambda: get_settings().login_rate_limit)
def login(
    request: Request,
    body: LoginRequest,
    response: Response,
    db: DbSession = Depends(get_db),
):
    settings = get_settings()
    user = db.query(User).filter(User.email == body.email.lower()).first()

    # ENUMERAZIONE. `forgot-password` è scritto apposta per non far capire se un
    # indirizzo esiste; il login lo raccontava su tre canali diversi.
    #
    #   - 403 "Account disattivato" e 429 "Account bloccato" erano risposte
    #     diverse dal 401 generico, e arrivavano PRIMA della verifica della
    #     password: bastava provare un indirizzo per sapere se c'era;
    #   - per un utente inesistente si usciva senza passare da Argon2, quindi la
    #     risposta tornava in un tempo diverso.
    #
    # Ora l'ordine è: paga sempre il costo dell'hash, verifica la password, e
    # solo A QUEL PUNTO racconta lo stato dell'account. Chi conosce la password
    # è già dentro: dirgli che l'account è bloccato o disattivato non rivela
    # niente che non sappia. Chi non la conosce riceve sempre lo stesso 401.
    if not user or not user.password_hash:
        burn_secret_time(body.password, body.scheme, body.email)
        return _login_denied(body, user)

    # BLOCCO. Finché dura, la risposta è sempre la stessa: lo stesso 401 di una
    # password sbagliata e di un indirizzo che non esiste, e senza guardare la
    # password.
    #
    # La versione precedente verificava prima la password e rispondeva 429 solo
    # a chi l'aveva indovinata. Sembrava un miglioramento (il titolare capisce
    # perché non entra, un estraneo non scopre che l'account esiste) ma
    # trasformava la finestra di blocco in un oracolo: durante quei 15 minuti i
    # tentativi non vengono contati, quindi chi aveva fatto scattare il blocco
    # apposta poteva provare password a raffica e leggere nella differenza fra
    # 401 e 429 quale fosse quella giusta, per poi usarla a blocco scaduto. Il
    # blocco serve proprio a rendere improduttivo il tentare: non può essere il
    # momento in cui si scopre di avere indovinato.
    #
    # Non contare i tentativi durante il blocco resta corretto — senza oracolo
    # non danno informazione, e contarli permetterebbe a un estraneo di tenere
    # bloccato un account per sempre.
    if user.locked_until and user.locked_until > utcnow():
        burn_secret_time(body.password, body.scheme, body.email)
        return _login_denied(body, user)

    ok, upgrade_to = check_secret(user, body.password, body.scheme, body.legacy_password)
    if not ok:
        # A client on scheme 2 asks twice for an account it has not seen
        # migrate: first the auth key alone, then — on 401 — the auth key plus
        # the password. One wrong password must count as one failure, so only
        # the half of the pair that check_secret cannot test is not counted: the
        # auth key alone on an old hash. On a migrated account legacy_password is
        # ignored and the key IS tested, so exempting it there made every guess
        # free (real clients never send the retry: the hint says legacy:false).
        probe = (
            body.scheme == AUTH_SCHEME_DERIVED
            and user.auth_scheme != AUTH_SCHEME_DERIVED
            and body.legacy_password is None
        )
        if not probe:
            _count_login_failure(db, user, request)
        return _login_denied(body, user)

    # Da qui in giù la password è corretta.
    if not user.is_active:
        log_event(db, "login_denied_inactive", user.id, request=request)
        db.commit()
        raise HTTPException(status_code=403, detail="Account disattivato.")

    if user.mfa_enabled:
        if not body.totp_code:
            return LoginResponse(mfa_required=True)
        if not verify_totp(user, body.totp_code):
            # A wrong second factor counts like a wrong password: otherwise a
            # stolen password allowed unlimited guessing of the six digits.
            log_event(db, "login_mfa_failed", user.id, request=request)
            _count_login_failure(db, user, request)
            raise HTTPException(status_code=401, detail="Codice MFA non valido.")

    user.failed_login_count = 0
    user.locked_until = None
    if upgrade_to:
        user.password_hash = hash_password(upgrade_to)
        user.auth_scheme = AUTH_SCHEME_DERIVED
        log_event(db, "auth_scheme_upgraded", user.id, request=request)
    log_event(db, "login", user.id, request=request)
    db.commit()
    raw, csrf = create_session(db, user, request)
    set_session_cookies(response, raw, csrf)
    return LoginResponse(user=_user_out(db, user), csrf_token=csrf)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: DbSession = Depends(get_db),
):
    raw = request.cookies.get(SESSION_COOKIE, "")
    if raw:
        destroy_session(db, raw)
    clear_session_cookies(response)
    return {"ok": True}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user), db: DbSession = Depends(get_db)):
    return _user_out(db, user)


@router.get("/csrf")
def csrf(request: Request, response: Response, user: User = Depends(get_current_user)):
    sess = request.state.session
    # Restore the double-submit cookie without replacing the session cookie.
    set_csrf_cookie(response, sess.csrf_token, int((sess.expires_at - utcnow()).total_seconds()))
    response.headers["Cache-Control"] = "no-store"
    return {"csrf_token": sess.csrf_token, "user_id": user.id}


@router.get("/token-status")
def token_status(token: str, purpose: str, db: DbSession = Depends(get_db)):
    """Non-consuming check of an invite/reset link, so the page can tell the user
    up front (before typing a password) that a link is already used or expired."""
    if purpose not in ("invite", "reset"):
        return {"valid": False, "reason": "invalid"}
    row = (
        db.query(EmailToken)
        .filter(EmailToken.token_hash == hash_token(token), EmailToken.purpose == purpose)
        .first()
    )
    if not row:
        return {"valid": False, "reason": "notfound"}
    if row.used_at is not None:
        return {"valid": False, "reason": "used"}
    if row.expires_at < utcnow():
        return {"valid": False, "reason": "expired"}
    # The page derives the auth key from email + password, so it needs the
    # address. Whoever holds a valid link received it at that address.
    user = db.get(User, row.user_id)
    return {"valid": True, "email": user.email if user else None}


@router.post("/activate", response_model=LoginResponse)
@limiter.limit(lambda: get_settings().activate_rate_limit)
def activate(
    request: Request,
    body: ActivateRequest,
    response: Response,
    db: DbSession = Depends(get_db),
):
    policy_error = new_secret_error(body.password, body.scheme)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)
    token_row = (
        db.query(EmailToken)
        .filter(
            EmailToken.token_hash == hash_token(body.token),
            EmailToken.purpose == "invite",
            EmailToken.used_at.is_(None),
        )
        .first()
    )
    if not token_row or token_row.expires_at < utcnow():
        raise HTTPException(status_code=400, detail="Link di invito non valido o scaduto.")
    user = db.get(User, token_row.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="Account non disponibile.")
    # Reusing the current password is almost always a mistake — and on a reset it
    # would force a re-enroll (losing items nobody else holds a key for) for
    # nothing. No-op on activation, where there is no password yet.
    if user.password_hash and check_secret(user, body.password, body.scheme)[0]:
        raise HTTPException(
            status_code=400, detail="La nuova password deve essere diversa da quella attuale."
        )

    user.password_hash = new_secret_hash(user.email, body.password, body.scheme)
    user.auth_scheme = AUTH_SCHEME_DERIVED
    user.failed_login_count = 0
    user.locked_until = None
    token_row.used_at = utcnow()
    log_event(db, "account_activated", user.id, request=request)
    db.commit()
    raw, csrf_tok = create_session(db, user, request)
    set_session_cookies(response, raw, csrf_tok)
    return LoginResponse(user=_user_out(db, user), csrf_token=csrf_tok)


@router.post("/forgot-password")
@limiter.limit(lambda: get_settings().forgot_password_rate_limit)
def forgot_password(
    request: Request,
    body: ForgotPasswordRequest,
    background: BackgroundTasks,
    db: DbSession = Depends(get_db),
):
    """Always returns 200 with the same body — no user enumeration.

    Emails a six-digit code (verification.py) that the same page then takes
    together with the new password. A link would prove the same thing; a code
    keeps the whole reset on the page that asked for it and gives a forwarded
    or spoofed email nothing to click.

    Il corpo identico non basta da solo: l'invio della mail passa da una
    chiamata HTTP a Graph, ed eseguirlo dentro la richiesta faceva rispondere un
    indirizzo esistente qualche centinaio di millisecondi dopo di uno
    inesistente. Il corpo era indistinguibile, il cronometro no. L'invio è quindi
    un background task: parte dopo che la risposta è già uscita.

    Resta una differenza di pochi millisecondi (l'INSERT del codice per un
    account che esiste), troppo piccola per essere separata dal rumore di rete.
    """
    user = db.query(User).filter(User.email == body.email.strip().lower()).first()
    if user and user.is_active and user.password_hash:
        try:
            code = verification.issue_code(db, user, verification.PASSWORD_RESET, client_ip(request))
        except EmailCodeError:
            # Too many wrong codes today: say nothing, as for an unknown address.
            code = None
        if code is not None:
            log_event(db, "password_reset_requested", user.id, request=request)
            db.commit()

            def _send(address: str = user.email, c: str = code) -> None:
                try:
                    send_verification_code(
                        address, c, "il reset della password", verification.CODE_TTL_MINUTES,
                        password_forgotten=True,
                    )
                except EmailDeliveryError:
                    # Loud server-side error already logged; still no enumeration leak.
                    pass

            background.add_task(_send)
    return {
        "ok": True,
        "detail": "Se l'email esiste, riceverai un codice per reimpostare la password.",
    }


@router.post("/reset-password")
@limiter.limit(lambda: get_settings().reset_password_rate_limit)
def reset_password(
    request: Request,
    body: ResetPasswordRequest,
    db: DbSession = Depends(get_db),
):
    policy_error = new_secret_error(body.password, body.scheme)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)
    token_row = None
    if body.token:
        token_row = (
            db.query(EmailToken)
            .filter(
                EmailToken.token_hash == hash_token(body.token),
                EmailToken.purpose == "reset",
                EmailToken.used_at.is_(None),
            )
            .first()
        )
        if not token_row or token_row.expires_at < utcnow():
            raise HTTPException(status_code=400, detail="Link di reset non valido o scaduto.")
        user = db.get(User, token_row.user_id)
        if not user or not user.is_active:
            raise HTTPException(status_code=400, detail="Account non disponibile.")
    elif body.email and body.code:
        user = db.query(User).filter(User.email == body.email.strip().lower()).first()
        # An unknown or disabled address reads exactly like a wrong code.
        if not user or not user.is_active or not user.password_hash:
            raise EmailCodeError(verification.INVALID)
        # The code first, before anything that looks at the current password:
        # the "must differ" check below would otherwise tell anyone, with no
        # session and no code, whether a guess of the password is right. "Too
        # many attempts" is reported as a plain wrong code here, so it cannot
        # tell an existing account from an unknown one.
        try:
            verification.consume_code(
                db, user, verification.PASSWORD_RESET, body.code, client_ip(request)
            )
        except EmailCodeError:
            raise EmailCodeError(verification.INVALID)
    else:
        raise HTTPException(status_code=400, detail="Serve il link di reset oppure email e codice.")
    # Reusing the current password is almost always a mistake — and on a reset it
    # would force a re-enroll (losing items nobody else holds a key for) for
    # nothing. No-op on activation, where there is no password yet.
    if user.password_hash and check_secret(user, body.password, body.scheme)[0]:
        raise HTTPException(
            status_code=400, detail="La nuova password deve essere diversa da quella attuale."
        )

    user.password_hash = new_secret_hash(user.email, body.password, body.scheme)
    user.auth_scheme = AUTH_SCHEME_DERIVED
    # The lockout guarded the old password: kept, it refused the new one too
    # and the reset looked like it had failed.
    user.failed_login_count = 0
    user.locked_until = None
    if token_row is not None:
        token_row.used_at = utcnow()
    # The old encrypted private key can no longer be decrypted with the new
    # password: force re-enroll on next vault access.
    if db.get(VaultUserKey, user.id) is not None:
        user.needs_reenroll = True
    destroy_user_sessions(db, user.id)
    log_event(db, "password_reset_completed", user.id, request=request)
    db.commit()
    return {"ok": True}


@router.post("/change-password")
def change_password(
    request: Request,
    body: ChangePasswordRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Voluntary change: the client re-wraps the private key with the new
    password, so no re-enroll and no data loss."""
    if not check_secret(user, body.current_password, body.scheme, body.legacy_password)[0]:
        raise HTTPException(status_code=401, detail="Password attuale non corretta.")
    if check_secret(user, body.new_password, body.scheme)[0]:
        raise HTTPException(
            status_code=400, detail="La nuova password deve essere diversa da quella attuale."
        )
    policy_error = new_secret_error(body.new_password, body.scheme)
    if policy_error:
        raise HTTPException(status_code=400, detail=policy_error)

    keys = db.get(VaultUserKey, user.id)
    if keys is not None and not body.encrypted_private_key:
        raise HTTPException(
            status_code=400,
            detail="Chiave privata ri-cifrata mancante: il client deve ri-wrappare la chiave del vault.",
        )
    # The password alone is not enough: whoever stole it could otherwise lock
    # the owner out. The code proves access to the mailbox too.
    verification.consume_code(db, user, verification.PASSWORD_CHANGE, body.email_code)
    user.password_hash = new_secret_hash(user.email, body.new_password, body.scheme)
    user.auth_scheme = AUTH_SCHEME_DERIVED
    user.failed_login_count = 0
    user.locked_until = None
    if keys is not None and body.encrypted_private_key:
        keys.encrypted_private_key = body.encrypted_private_key
        if body.kdf_iterations:
            keys.kdf_iterations = body.kdf_iterations
    # Sign out everywhere else: a session opened with the old password (a
    # thief's included) does not survive the change.
    current = getattr(request.state, "session", None)
    closed = destroy_other_sessions(db, user.id, current.id if current else None)
    log_event(db, "password_changed", user.id, details=f"other_sessions_closed={closed}", request=request)
    db.commit()
    return {"ok": True}


_CODE_ACTIONS = {
    "password_change": "il cambio della password",
    "recovery_code": "la creazione di un nuovo codice di recupero",
    "mfa_enable": "l'attivazione dell'autenticazione a due fattori (MFA)",
    "mfa_disable": "la disattivazione dell'autenticazione a due fattori (MFA)",
}


@router.post("/verification-code")
@limiter.limit(lambda: get_settings().verification_code_rate_limit)
def send_code(
    request: Request,
    body: VerificationCodeRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Email the signed-in user a code for one sensitive action.

    Always to the user's OWN mailbox, also for the admin actions: the code
    proves that whoever is at the keyboard is the admin, not just someone
    holding the admin's password. The action itself checks it (verification.py)."""
    if body.purpose in _CODE_ACTIONS:
        purpose = body.purpose
        action = _CODE_ACTIONS[body.purpose]
    else:
        if user.role != ROLE_ADMIN:
            raise HTTPException(status_code=403, detail="Riservato agli amministratori.")
        if body.purpose == "admin_invite":
            if not body.target_email:
                raise HTTPException(status_code=400, detail="Indirizzo da invitare mancante.")
            purpose = verification.admin_invite_purpose(body.target_email)
            action = f"l'invito di {body.target_email.lower()} come amministratore"
        else:
            target = db.get(User, body.target_user_id) if body.target_user_id else None
            if not target:
                raise HTTPException(status_code=404, detail="Utente non trovato.")
            if body.purpose == "admin_role":
                purpose = verification.admin_role_purpose(target.id)
                action = f"la promozione ad amministratore di {target.email}"
            else:
                purpose = verification.superadmin_purpose(target.id)
                action = f"il passaggio del ruolo di super-admin a {target.email}"
    code = verification.issue_code(db, user, purpose)
    try:
        send_verification_code(user.email, code, action, verification.CODE_TTL_MINUTES)
    except EmailDeliveryError:
        # Nothing sent: keep the code the user may already have in the inbox.
        db.rollback()
        raise HTTPException(
            status_code=502,
            detail="Invio dell'email non riuscito: riprova tra poco o contatta un amministratore.",
        )
    log_event(db, "verification_code_sent", user.id, details=f"purpose={body.purpose}", request=request)
    db.commit()
    return {"ok": True, "email": user.email, "expires_in_minutes": verification.CODE_TTL_MINUTES}


# ---------- MFA ----------

@router.post("/mfa/setup", response_model=MfaSetupResponse)
def mfa_setup(
    body: MfaSetupRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Genera il segreto TOTP. Richiede la password, come la disattivazione.

    Senza, bastava una sessione: chi ne rubava una (cookie sottratto, postazione
    lasciata aperta) poteva legare l'MFA al PROPRIO authenticator e chiudere
    fuori il titolare — che al login successivo si vede chiedere un codice che
    non può generare, e che non recupera nemmeno con un reset della password,
    perché il reset non tocca `mfa_secret`. L'operazione che CREA il vincolo era
    meno protetta di quella che lo toglie."""
    ok, upgrade_to = check_secret(user, body.password, body.scheme, body.legacy_password)
    if not ok:
        raise HTTPException(status_code=401, detail="Password non corretta.")
    if user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA già attiva.")
    if upgrade_to:
        user.password_hash = hash_password(upgrade_to)
        user.auth_scheme = AUTH_SCHEME_DERIVED
    secret = pyotp.random_base32()
    user.mfa_secret = secret
    user.mfa_last_timestep = None
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="KeyWard")
    return MfaSetupResponse(secret=secret, otpauth_uri=uri)


@router.post("/mfa/enable")
def mfa_enable(
    request: Request,
    body: MfaEnableRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    if not user.mfa_secret:
        raise HTTPException(status_code=400, detail="Prima esegui il setup MFA.")
    # The mailbox confirms it too: a stolen session plus password could
    # otherwise bind MFA to the thief's authenticator and lock the owner out.
    verification.consume_code(db, user, verification.MFA_ENABLE, body.email_code)
    if not verify_totp(user, body.code):
        raise HTTPException(status_code=400, detail="Codice non valido.")
    user.mfa_enabled = True
    log_event(db, "mfa_enabled", user.id, request=request)
    db.commit()
    return {"ok": True}


@router.post("/mfa/disable")
def mfa_disable(
    request: Request,
    body: MfaDisableRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    if not user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA non attiva.")
    ok, upgrade_to = check_secret(user, body.password, body.scheme, body.legacy_password)
    if not ok:
        raise HTTPException(status_code=401, detail="Password non corretta.")
    # As for enabling: whoever turns the second factor off must also read
    # the account's mailbox.
    verification.consume_code(db, user, verification.MFA_DISABLE, body.email_code)
    if not verify_totp(user, body.code):
        raise HTTPException(status_code=400, detail="Codice non valido.")
    # Only now: consume_code commits its attempt reservation, which would also
    # have committed a hash change made before it, even on a wrong code.
    if upgrade_to:
        user.password_hash = hash_password(upgrade_to)
        user.auth_scheme = AUTH_SCHEME_DERIVED
    user.mfa_enabled = False
    user.mfa_secret = None
    # New enrolment starts from a clean slate.
    user.mfa_last_timestep = None
    log_event(db, "mfa_disabled", user.id, request=request)
    db.commit()
    return {"ok": True}
