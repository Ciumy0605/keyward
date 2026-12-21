from fastapi import Request
from sqlalchemy.orm import Session as DbSession

from .config import get_settings
from .models import AuditLog


# Tetto su `trusted_proxy_hops`. Non rende sicuro un valore sbagliato — niente
# può — ma impedisce che un refuso (`10`, `100`) faccia scavalcare una catena
# lunga a piacere fino a una voce interamente scelta dal chiamante.
MAX_TRUSTED_PROXY_HOPS = 4


def _strip_port(entry: str) -> str:
    """`1.2.3.4:5678` -> `1.2.3.4`, `[::1]:443` -> `[::1]`, bare IPv6 untouched.

    Azure appends `:port` on IPv4. A bare IPv6 address has several colons and
    must survive whole; a bracketed one carries its own delimiter."""
    entry = entry.strip()
    if entry.startswith("["):
        end = entry.find("]")
        return entry[: end + 1] if end > 0 else entry
    if entry.count(":") == 1:
        return entry.split(":")[0]
    return entry


def client_ip(request: Request | None) -> str:
    """Real client IP behind Azure's reverse proxy (SWA -> App Service).

    `request.client.host` is the proxy's internal address (often a 169.254.x.x
    APIPA hop), so the address has to come out of X-Forwarded-For. WHICH entry
    is the whole question, and getting it wrong is not cosmetic.

    A proxy APPENDS to any X-Forwarded-For the client already sent (documented
    for Front Door: "If there's an existing XFF header, then Front Door appends
    the client socket IP to it"). So the FIRST entry is whatever the caller
    chose to put there — this used to read exactly that, which let anyone stamp
    an address of their choosing on every audit row they generated, and would
    have handed a free rate-limit bypass to the same header.

    The trustworthy entries are the ones at the END, written by proxies we
    control. `trusted_proxy_hops` says how many those are: with one hop the
    client is the last entry, with two (a gateway in front of SWA) the one
    before it. A chain SHORTER than configured means the request did not come
    through the expected path — the header is then ignored entirely in favour of
    the socket address, which no caller can forge.

    Il limite di questa funzione, da tenere presente: **un valore di
    `trusted_proxy_hops` più alto del numero reale di proxy riporta l'indirizzo
    sotto il controllo del chiamante**, e da qui non è rilevabile. Le voci le
    scrive tutte lo stesso header; una falsificata è identica a una vera. La
    protezione è che quel numero sia giusto, non qualcosa che questo codice
    possa verificare — per questo il default è 1 (il valore che sbaglia nella
    direzione innocua) e il tetto qui sotto impedisce che un refuso di
    configurazione scavalchi una catena arbitrariamente lunga.
    """
    if request is None:
        return ""
    socket_ip = (request.client.host if request.client else "")[:64]
    xff = request.headers.get("x-forwarded-for")
    if not xff:
        return socket_ip
    entries = [e for e in (part.strip() for part in xff.split(",")) if e]
    hops = min(MAX_TRUSTED_PROXY_HOPS, max(1, get_settings().trusted_proxy_hops))
    if len(entries) < hops:
        return socket_ip
    return _strip_port(entries[-hops])[:64]


def log_event(
    db: DbSession,
    action: str,
    user_id: int | None = None,
    target_type: str = "",
    target_id: int | None = None,
    details: str = "",
    request: Request | None = None,
) -> None:
    """Append an audit row. Never include vault secrets in `details`."""
    ip = client_ip(request)
    db.add(
        AuditLog(
            user_id=user_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details[:1000],
            ip=ip,
        )
    )
    # Committed together with the surrounding operation by the caller.
