import hmac

from fastapi import Depends, HTTPException, Request, Response
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session as DbSession

from .audit import client_ip
from .database import get_db
from .models import ROLE_ADMIN, User
from .security import (
    CSRF_HEADER,
    SESSION_COOKIE,
    get_session,
    renew_session,
    set_session_cookies,
)


def rate_limit_key(request: Request) -> str:
    """Who a rate limit counts against.

    `get_remote_address` reads `request.client.host`, which behind App Service
    is the front-end's internal address — the SAME value for every visitor on
    Earth. Every cap in the config was therefore one shared bucket: not a
    per-client limit at all, but a lever anyone could pull to spend the whole
    application's login allowance and lock the company out.

    `client_ip` resolves the caller from the trusted end of X-Forwarded-For
    (see its docstring for why the far end), falling back to the socket address
    when the chain is missing or too short. Neither can be chosen by the caller.
    """
    return client_ip(request) or get_remote_address(request)


limiter = Limiter(key_func=rate_limit_key)

MUTATING_METHODS = {"POST", "PATCH", "PUT", "DELETE"}


def get_current_user(
    request: Request, response: Response, db: DbSession = Depends(get_db)
) -> User:
    raw = request.cookies.get(SESSION_COOKIE, "")
    sess = get_session(db, raw)
    if not sess:
        raise HTTPException(status_code=401, detail="Non autenticato.")
    # Tie the CSRF token to the session. The middleware only checks that the
    # cookie and the header carry the same value, which anyone able to write
    # the cookie can satisfy with a value of their choosing — the classic
    # "token merely duplicated in a cookie" bypass. The session's own token is
    # never attacker-controlled, so compare against that. It matters here
    # because production cookies are SameSite=None (the extension calls the API
    # cross-site), which switches off the browser's own CSRF defence.
    if request.method in MUTATING_METHODS:
        header = request.headers.get(CSRF_HEADER, "")
        if not hmac.compare_digest(header, sess.csrf_token or ""):
            raise HTTPException(status_code=403, detail="CSRF token mancante o non valido.")
    user = db.get(User, sess.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Account non attivo.")
    # Keep an in-use session alive, and carry the new expiry to the browser so
    # the cookie doesn't lapse while the server still honours it.
    if renew_session(db, sess):
        set_session_cookies(response, raw, sess.csrf_token)
    request.state.session = sess
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Riservato agli amministratori.")
    return user


def require_superadmin(user: User = Depends(require_admin)) -> User:
    if not user.is_superadmin:
        raise HTTPException(status_code=403, detail="Riservato al super-admin.")
    return user
