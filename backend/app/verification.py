"""Email verification codes for sensitive actions.

A password alone no longer confirms the actions that would let someone who
stole it keep the account or widen their reach: changing the password,
resetting a forgotten one, replacing the recovery code, turning MFA on or
off, making an admin or
handing over the super-admin role. Each of them also needs a six-digit code
sent to the account's mailbox.

- The code is random (secrets), valid CODE_TTL_MINUTES, and stored only as a
  salted HMAC keyed with SESSION_SECRET: a database dump does not hand out
  codes, and six digits cannot be brute-forced offline without the key.
- One live code per (user, purpose): asking again voids the previous one.
- `purpose` carries the target where there is one ("admin_role:42"): a code
  asked for one action never confirms another.
- MAX_ATTEMPTS guesses exhaust a code; MAX_FAILURES_PER_DAY wrong guesses
  on one (user, purpose) across codes stop both issuing and checking for a
  day. Without the daily cap, requesting a new code every few seconds would
  turn five guesses per code into an online brute force of the forgotten-
  password flow, which needs no session.
- The no-session reset flow binds each code to the address that asked for it
  (`requester_ip`): a guess only ever hits a code issued to the guesser's own
  address, asking again voids only that address's codes, and the daily cap
  counts per address. Before, anyone knowing an email spent the account's
  whole daily budget with 24 requests and silently disabled the owner's
  recovery. MAX_FAILURES_PER_ACCOUNT_DAY still bounds the total across
  addresses, so spreading guesses over many addresses stays an online brute
  force of at most that many tries a day.
- Every guess reserves one attempt with an atomic UPDATE committed at once,
  and a right code is spent with a conditional UPDATE (used_at IS NULL): two
  requests racing on the same code can neither share it nor slip past the
  attempt limit.
- A right code is spent together with the action it confirms (same
  transaction): an action refused afterwards leaves it usable, at the cost of
  the one attempt it reserved.
"""
import hashlib
import hmac
import secrets
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, true, update
from sqlalchemy.orm import Session as DbSession

from .config import get_settings
from .models import User, VerificationCode, utcnow

CODE_TTL_MINUTES = 10
MAX_ATTEMPTS = 5
MAX_FAILURES_PER_DAY = 20
# Backstop across requester addresses on the no-session reset flow.
MAX_FAILURES_PER_ACCOUNT_DAY = 60

PASSWORD_CHANGE = "password_change"
PASSWORD_RESET = "password_reset"
RECOVERY_CODE = "recovery_code"
MFA_ENABLE = "mfa_enable"
MFA_DISABLE = "mfa_disable"


def admin_role_purpose(target_user_id: int) -> str:
    return f"admin_role:{target_user_id}"


def admin_invite_purpose(email: str) -> str:
    # The invited account does not exist yet: bind the code to the address.
    digest = hashlib.sha256(email.strip().lower().encode()).hexdigest()[:24]
    return f"admin_invite:{digest}"


def superadmin_purpose(target_user_id: int) -> str:
    return f"superadmin:{target_user_id}"


class EmailCodeError(HTTPException):
    """A missing, wrong, expired or exhausted code. Answered as 400 with
    `error: "email_code"` (main.py) so the client keeps its code dialog open
    instead of treating it as the action's own failure."""

    def __init__(self, detail: str):
        super().__init__(status_code=400, detail=detail)


INVALID = "Codice di verifica non valido o scaduto."
TOO_MANY = "Troppi tentativi con codici errati: riprova domani o contatta un amministratore."


def _digest(salt: str, user_id: int, purpose: str, code: str) -> str:
    key = get_settings().session_secret.encode()
    msg = f"{salt}:{user_id}:{purpose}:{code}".encode()
    return f"{salt}${hmac.new(key, msg, hashlib.sha256).hexdigest()}"


def _failures_today(db: DbSession, user_id: int, purpose: str, requester_ip: str | None = None) -> int:
    since = utcnow() - timedelta(days=1)
    q = db.query(func.coalesce(func.sum(VerificationCode.attempts), 0)).filter(
        VerificationCode.user_id == user_id,
        VerificationCode.purpose == purpose,
        VerificationCode.created_at >= since,
    )
    if requester_ip is not None:
        q = q.filter(VerificationCode.requester_ip == requester_ip)
    return int(q.scalar() or 0)


def locked_out(db: DbSession, user_id: int, purpose: str, requester_ip: str | None = None) -> bool:
    if requester_ip is None:
        return _failures_today(db, user_id, purpose) >= MAX_FAILURES_PER_DAY
    return (
        _failures_today(db, user_id, purpose, requester_ip) >= MAX_FAILURES_PER_DAY
        or _failures_today(db, user_id, purpose) >= MAX_FAILURES_PER_ACCOUNT_DAY
    )


def _same_requester(requester_ip: str | None):
    """Filter for the codes a request may touch: on the reset flow only those
    issued to its own address, elsewhere (session-bound) all of the user's."""
    return true() if requester_ip is None else VerificationCode.requester_ip == requester_ip


def issue_code(db: DbSession, user: User, purpose: str, requester_ip: str | None = None) -> str:
    """Create a new code for (user, purpose), voiding any live one (on the
    reset flow, only those of the same `requester_ip`). Not committed: the
    caller commits once the email is on its way, so a failed send leaves the
    code already in the user's inbox working. Raises EmailCodeError when the
    daily cap is reached."""
    if locked_out(db, user.id, purpose, requester_ip):
        raise EmailCodeError(TOO_MANY)
    now = utcnow()
    db.query(VerificationCode).filter(
        VerificationCode.user_id == user.id,
        VerificationCode.purpose == purpose,
        VerificationCode.used_at.is_(None),
        _same_requester(requester_ip),
    ).update({VerificationCode.used_at: now}, synchronize_session=False)
    code = f"{secrets.randbelow(1_000_000):06d}"
    db.add(
        VerificationCode(
            user_id=user.id,
            purpose=purpose,
            code_hash=_digest(secrets.token_hex(8), user.id, purpose, code),
            attempts=0,
            expires_at=now + timedelta(minutes=CODE_TTL_MINUTES),
            created_at=now,
            requester_ip=requester_ip,
        )
    )
    return code


def _normalize(code: str | None) -> str:
    return "".join(ch for ch in (code or "") if ch.isdigit())


def consume_code(
    db: DbSession, user: User, purpose: str, code: str | None, requester_ip: str | None = None
) -> None:
    """Check `code` for (user, purpose) and spend it, or raise EmailCodeError.

    Call it before the action changes anything: a guess commits the attempt it
    reserves, and with it whatever the session holds. On success the code is
    marked used in the caller's transaction, so it is spent only if the action
    commits too."""
    supplied = _normalize(code)
    if len(supplied) != 6:
        # Nothing that could be a code: no attempt spent on it.
        raise EmailCodeError(INVALID)
    if locked_out(db, user.id, purpose, requester_ip):
        raise EmailCodeError(TOO_MANY)
    row = (
        db.query(VerificationCode)
        .filter(
            VerificationCode.user_id == user.id,
            VerificationCode.purpose == purpose,
            VerificationCode.used_at.is_(None),
            _same_requester(requester_ip),
        )
        .order_by(VerificationCode.id.desc())
        .first()
    )
    now = utcnow()
    if row is None or row.expires_at < now:
        raise EmailCodeError(INVALID)
    # Reserve the attempt atomically, committed before the comparison: parallel
    # guesses each take their own, and once MAX_ATTEMPTS are taken the code
    # accepts nothing more.
    reserved = db.execute(
        update(VerificationCode)
        .where(
            VerificationCode.id == row.id,
            VerificationCode.used_at.is_(None),
            VerificationCode.attempts < MAX_ATTEMPTS,
        )
        .values(attempts=VerificationCode.attempts + 1)
    ).rowcount
    db.commit()
    salt = row.code_hash.split("$", 1)[0]
    if not reserved or not hmac.compare_digest(row.code_hash, _digest(salt, user.id, purpose, supplied)):
        raise EmailCodeError(INVALID)
    # Right code: spend it (only once, whoever races) and give the attempt back,
    # so `attempts` keeps counting wrong guesses for the daily cap.
    spent = db.execute(
        update(VerificationCode)
        .where(VerificationCode.id == row.id, VerificationCode.used_at.is_(None))
        .values(used_at=now, attempts=VerificationCode.attempts - 1)
    ).rowcount
    if not spent:
        raise EmailCodeError(INVALID)
