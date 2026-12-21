import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from .admin_waiting import CHECK_INTERVAL, notify_waiting_admins
from .bootstrap import create_schema, ensure_superadmin, purge_old_data
from .config import get_settings
from .database import SessionLocal
from .deps import limiter
from .security import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, get_session
from .verification import EmailCodeError

# Largest body accepted before the session is known: every pre-auth payload
# (login, register, reset…) is a few KB.
ANON_BODY_MAX_BYTES = 64 * 1024
from .routers import associations, audit, auth, groups, items, keys, registrations, shares, users

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("vault")

# Pre-auth endpoints: no session cookie yet, so CSRF double-submit does not
# apply (they are credential-bearing, not cookie-authenticated).
CSRF_EXEMPT_PATHS = {
    "/api/auth/login",
    "/api/auth/register",
    "/api/auth/activate",
    "/api/auth/forgot-password",
    "/api/auth/reset-password",
    "/api/auth/logout",
}


async def _daily_purge_loop():
    """Run the GDPR/hygiene purge at startup and then once every 24h."""
    while True:
        try:
            with SessionLocal() as db:
                purge_old_data(db)
        except Exception:  # noqa: BLE001
            logger.exception("purge_old_data failed")
        await asyncio.sleep(24 * 3600)


async def _admin_waiting_loop():
    """Every few minutes, email the super-admin about admins whose keys nobody
    online has delivered (see admin_waiting). The work is blocking I/O — the
    database and an email over HTTPS — so it runs off the event loop."""
    while True:
        await asyncio.sleep(CHECK_INTERVAL.total_seconds())
        try:
            await asyncio.to_thread(_notify_waiting_admins_once)
        except Exception:  # noqa: BLE001
            logger.exception("notify_waiting_admins failed")


def _notify_waiting_admins_once() -> None:
    with SessionLocal() as db:
        notify_waiting_admins(db)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.validate_production()
    create_schema()
    with SessionLocal() as db:
        ensure_superadmin(db)
    purge_task = asyncio.create_task(_daily_purge_loop())
    waiting_task = asyncio.create_task(_admin_waiting_loop())
    logger.info("Vault backend started (env=%s).", settings.environment)
    try:
        yield
    finally:
        purge_task.cancel()
        waiting_task.cancel()


settings = get_settings()

app = FastAPI(title="KeyWard", lifespan=lifespan, docs_url=None, redoc_url=None)
app.state.limiter = limiter

# ---------- CORS ----------

# Same-origin in every supported deployment (nginx or the Vite proxy serves SPA
# and /api together); these cover a frontend served from another origin.
allowed_origins = ["http://localhost:5173"]
for origin in (settings.public_url, settings.frontend_url):
    origin = origin.rstrip("/")
    if origin and origin not in allowed_origins:
        allowed_origins.append(origin)

logger.info("CORS allowed origins: %s", allowed_origins)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-CSRF-Token"],
)

app.add_middleware(SlowAPIMiddleware)

# The vault listing is a few megabytes of base64 in a repetitive JSON envelope
# and halves under gzip — measured 3.35 MB -> 1.65 MB on a 2500-item vault, for
# roughly 70 ms of CPU. See Settings.gzip_min_size for when to turn that trade
# around.
#
# On compression side channels (BREACH and friends): the guessable secrets in
# these responses are wrapped keys, which are RSA-OAEP output — an attacker
# cannot place a chosen string next to them, because everything they could
# influence is encrypted client-side and reaches the response as high-entropy
# ciphertext. The double-submit CSRF check also stops another origin driving
# the adaptive requests such an attack needs. The size floor keeps small
# replies (and the 304s the listing answers with) uncompressed.
if settings.gzip_min_size > 0:
    app.add_middleware(
        GZipMiddleware, minimum_size=settings.gzip_min_size, compresslevel=1
    )


@app.exception_handler(RateLimitExceeded)
def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Troppe richieste. Riprova più tardi."})


def _has_live_session(raw_token: str | None) -> bool:
    db = SessionLocal()
    try:
        return get_session(db, raw_token or "") is not None
    finally:
        db.close()


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Request body size cap (DoS guard on huge ciphertext uploads).
    content_length = request.headers.get("content-length")
    size = int(content_length) if content_length and content_length.isdigit() else 0
    if size > settings.max_request_bytes:
        return JSONResponse(status_code=413, content={"detail": "Payload troppo grande."})
    # FastAPI reads and parses a JSON body before any dependency runs, so the
    # 401 of get_current_user came only after up to 18 MiB of anonymous JSON was
    # parsed on the event loop (~23x that in memory). Large bodies are for
    # signed-in users only: check the session first, cheaply.
    if size > ANON_BODY_MAX_BYTES and not await run_in_threadpool(
        _has_live_session, request.cookies.get(SESSION_COOKIE)
    ):
        return JSONResponse(status_code=401, content={"detail": "Non autenticato."})

    # CSRF double-submit on every cookie-authenticated mutation.
    if request.method in ("POST", "PATCH", "PUT", "DELETE"):
        path = request.url.path
        if path not in CSRF_EXEMPT_PATHS and request.cookies.get(SESSION_COOKIE):
            cookie_token = request.cookies.get(CSRF_COOKIE, "")
            header_token = request.headers.get(CSRF_HEADER, "")
            if not cookie_token or cookie_token != header_token:
                return JSONResponse(status_code=403, content={"detail": "CSRF token mancante o non valido."})

    response = await call_next(request)
    # Baseline security headers (the frontend adds its own CSP).
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    # The SPA is served by the Static Web App with these same three; the API
    # sits on the same origin, so nothing legitimate needs it cross-origin.
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    # Not on localhost: the browser would force https on every local dev server
    # for a year (HSTS is per host, not per port).
    if settings.is_production and request.url.hostname not in ("localhost", "127.0.0.1"):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    # FastAPI's default 422 echoes every rejected value back in `input`: a
    # malformed signup or login would send the submitted password straight back
    # in the response body. The client only reads `detail` as "Dati non validi."
    # anyway, so keep where and why, never what.
    detail = [
        {"type": e.get("type"), "loc": e.get("loc"), "msg": e.get("msg")}
        for e in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(EmailCodeError)
async def email_code_exception_handler(request: Request, exc: EmailCodeError):
    # Marked so the client can tell "wrong code, try again" from the action's
    # own failure and keep its code dialog open.
    return JSONResponse(status_code=400, content={"detail": exc.detail, "error": "email_code"})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    # Generic message to the client; details only in server logs. The path is
    # percent-decoded, so %r keeps a CR/LF in it from forging a log line.
    logger.exception("Unhandled error on %s %r", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Errore interno."})


@app.get("/api/health")
def health():
    # auth_scheme: the highest login-secret scheme this server accepts
    # (security.check_secret). Clients read it so that a page deployed before
    # its backend keeps logging in the old way for those few minutes.
    return {"status": "ok", "auth_scheme": 2}


app.include_router(auth.router)
app.include_router(users.router)
app.include_router(registrations.router)
app.include_router(keys.router)
app.include_router(items.router)
app.include_router(shares.router)
app.include_router(groups.router)
app.include_router(associations.router)
app.include_router(audit.router)
