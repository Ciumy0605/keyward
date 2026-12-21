from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session as DbSession

from ..audit import client_ip, log_event
from ..config import get_settings
from ..database import get_db
from ..deps import get_current_user, require_admin
from ..models import AuditLog, RegistrationRequest, User, VaultGroup
from ..schemas import AuditLogOut, AuditStatsOut, ExportAuditIn

router = APIRouter(prefix="/api/audit", tags=["audit"])

# Actions that count as a change to vault contents, matched by prefix so new
# item_/folder_ events are picked up without touching this list.
_VAULT_CHANGE_PREFIXES = ("item_", "items_", "folder_")


def _to_naive_utc(dt: datetime) -> datetime:
    """created_at is stored naive-UTC, so incoming filter bounds must match:
    convert aware datetimes to UTC and drop the tzinfo, leave naive ones as-is."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


@router.post("/export")
def log_export(
    body: ExportAuditIn,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Record that a user exported the vault in plaintext. Decryption happens in
    the browser, so this note is the only trace the server can keep — and an
    export of everything the user can read is exactly what must be auditable."""
    log_event(
        db,
        "vault_exported",
        user.id,
        "vault",
        None,
        f"format={body.format} items={body.items}",
        request,
    )
    db.commit()
    return {"ok": True}


@router.get("/forwarded")
def forwarded_chain(
    request: Request,
    admin: User = Depends(require_admin),
):
    """Come arriva davvero una richiesta, per tarare `TRUSTED_PROXY_HOPS`.

    Il numero di proxy davanti all'app non è deducibile dal codice e cambia se
    un giorno si mette un gateway davanti a Static Web Apps. Con questo si
    guarda la catena vera dalla produzione: un browser non manda
    X-Forwarded-For, quindi `chain` contiene solo le voci aggiunte dai proxy e
    `chain_length` è direttamente il valore da configurare. Le avvertenze sulla
    misura — reti aziendali con un proxy in uscita in testa — stanno in `hint` e
    accanto a `trusted_proxy_hops` in config.py.

    Nessun segreto: header di trasporto e indirizzi, riservato agli admin
    perché descrive la topologia interna."""
    raw = request.headers.get("x-forwarded-for", "")
    chain = [e for e in (p.strip() for p in raw.split(",")) if e]
    settings = get_settings()
    return {
        "x_forwarded_for_raw": raw,
        "chain": chain,
        "chain_length": len(chain),
        "socket_peer": request.client.host if request.client else None,
        "trusted_proxy_hops": settings.trusted_proxy_hops,
        "resolved_client_ip": client_ip(request),
        "hint": (
            "Un browser non manda X-Forwarded-For, quindi `chain` contiene solo le voci "
            "aggiunte dai proxy: `chain_length` È il valore di TRUSTED_PROXY_HOPS. "
            "ATTENZIONE se la rete da cui chiami ha un proxy in uscita che aggiunge un "
            "X-Forwarded-For suo: lì `chain_length` è gonfiato e alzare il valore lo "
            "romperebbe. Se `chain[0]` non è il tuo IP pubblico, rifai la misura da una "
            "connessione domestica o da un hotspot."
        ),
        # Alzare il valore è l'unico modo di rompere questa impostazione, e il
        # danno non si vede da nessuna parte: l'indirizzo registrato torna a
        # essere quello che il chiamante si sceglie. Chi guarda questa pagina è
        # esattamente chi sta per cambiare il numero, quindi l'avvertimento sta
        # qui.
        "warning": (
            "TRUSTED_PROXY_HOPS > 1: verifica che `resolved_client_ip` sia davvero il tuo "
            "indirizzo pubblico. Se il numero supera i proxy reali, l'IP registrato negli "
            "audit torna a essere scelto dal chiamante. Nel dubbio, riporta il valore a 1."
            if settings.trusted_proxy_hops > 1
            else None
        ),
    }


@router.get("", response_model=list[AuditLogOut])
def list_audit(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    action: list[str] | None = Query(default=None),
    user_id: list[int] | None = Query(default=None),
    since: datetime | None = None,
    until: datetime | None = None,
    q: str | None = Query(default=None, max_length=200),
    q_action: list[str] | None = Query(default=None),
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    """List audit events, most recent first. All filters are optional and apply
    across the whole history (not just the returned page), so search and the
    date range stay accurate as the admin pages through results. `action` and
    `user_id` may be repeated to match any of several values.

    `q` also finds the people involved (by name or email, as actor or target)
    and the group a row is about. `q_action` lists the actions whose label —
    the labels live in the client, AuditPage.tsx — matches `q`: OR-ed into the
    search, not a filter like `action`."""
    query = db.query(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
    if action:
        query = query.filter(AuditLog.action.in_(action))
    if user_id:
        query = query.filter(AuditLog.user_id.in_(user_id))
    if since is not None:
        query = query.filter(AuditLog.created_at >= _to_naive_utc(since))
    if until is not None:
        query = query.filter(AuditLog.created_at <= _to_naive_utc(until))
    if q:
        like = f"%{q}%"
        people = select(User.id).where(or_(User.email.ilike(like), User.display_name.ilike(like)))
        query = query.filter(
            or_(
                AuditLog.action.ilike(like),
                AuditLog.details.ilike(like),
                AuditLog.ip.ilike(like),
                AuditLog.user_id.in_(people),
                and_(AuditLog.target_type == "user", AuditLog.target_id.in_(people)),
                and_(
                    AuditLog.target_type == "group",
                    AuditLog.target_id.in_(select(VaultGroup.id).where(VaultGroup.name.ilike(like))),
                ),
                *([AuditLog.action.in_(q_action)] if q_action else []),
            )
        )
    rows = [AuditLogOut.model_validate(r) for r in query.offset(offset).limit(limit).all()]
    _label_targets(db, rows)
    return rows


def _label_targets(db: DbSession, rows: list[AuditLogOut]) -> None:
    """Name what each row is about, one query per kind of target. Items stay
    unnamed: their titles are encrypted. A deleted user has no row left, so
    their events stay anonymous, as the deletion meant them to."""

    def ids(kind: str) -> list[int]:
        return sorted({r.target_id for r in rows if r.target_type == kind and r.target_id is not None})

    labels: dict[tuple[str, int], str] = {}
    if user_ids := ids("user"):
        for uid, name, email in db.execute(
            select(User.id, User.display_name, User.email).where(User.id.in_(user_ids))
        ):
            labels["user", uid] = f"{name} ({email})" if name and name != email else email
    if group_ids := ids("group"):
        for gid, name in db.execute(
            select(VaultGroup.id, VaultGroup.name).where(VaultGroup.id.in_(group_ids))
        ):
            labels["group", gid] = name
    if reg_ids := ids("registration"):
        for rid, email in db.execute(
            select(RegistrationRequest.id, RegistrationRequest.email).where(
                RegistrationRequest.id.in_(reg_ids)
            )
        ):
            labels["registration", rid] = email
    for r in rows:
        r.target_label = labels.get((r.target_type, r.target_id))


@router.get("/stats", response_model=AuditStatsOut)
def audit_stats(
    window_hours: int = Query(default=24, ge=1, le=720),
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    """Rolling-window counts for the dashboard tiles. Computed in the database
    so it reflects the whole history, not the page the client happens to hold."""
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=window_hours)
    base = db.query(func.count(AuditLog.id)).filter(AuditLog.created_at >= since)

    vault_change = or_(*[AuditLog.action.like(f"{p}%") for p in _VAULT_CHANGE_PREFIXES])
    return AuditStatsOut(
        window_hours=window_hours,
        total=base.scalar() or 0,
        logins=base.filter(AuditLog.action == "login").scalar() or 0,
        vault_changes=base.filter(vault_change).scalar() or 0,
        exports=base.filter(AuditLog.action == "vault_exported").scalar() or 0,
    )
