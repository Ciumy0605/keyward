from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session as DbSession

from ..access import get_access
from ..audit import log_event
from ..database import get_db
from ..deps import get_current_user
from ..models import ITEM_CREDENTIAL, ITEM_FILE, User, VaultItem, VaultItemAssociation
from ..schemas import AssociationCreateRequest, AssociationOut
from ..sqlchunk import query_in

router = APIRouter(prefix="/api/vault/associations", tags=["associations"])


@router.get("", response_model=list[AssociationOut])
def list_associations(user: User = Depends(get_current_user), db: DbSession = Depends(get_db)):
    associations = db.query(VaultItemAssociation).all()
    if not associations:
        return []

    # Both ends of every link in two queries instead of two per row: this runs
    # every time a credential is opened, and the per-row lookups dominated it.
    referenced = {a.file_item_id for a in associations} | {
        a.credential_item_id for a in associations
    }
    items = {
        i.id: i
        for i in query_in(
            sorted(referenced),
            lambda c: db.query(VaultItem).filter(VaultItem.id.in_(c)).all(),
        )
    }
    reach_cache: dict[int, bool] = {}

    def reachable(item: VaultItem) -> bool:
        if item.id not in reach_cache:
            reach_cache[item.id] = get_access(db, user, item) is not None
        return reach_cache[item.id]

    out = []
    for a in associations:
        file_item = items.get(a.file_item_id)
        cred_item = items.get(a.credential_item_id)
        if file_item is None or cred_item is None:
            continue
        # BOTH sides, as for creating one. Reaching either used to be enough,
        # but the client cannot name what it cannot decrypt: the other end
        # showed up as a bare "#3053", which told the viewer that an item they
        # have no access to exists, which one, and what it hangs off. Hidden
        # items need no rule of their own any more: unreachable means unlisted.
        if not (reachable(file_item) and reachable(cred_item)):
            continue
        out.append(AssociationOut(
            id=a.id, file_item_id=a.file_item_id,
            credential_item_id=a.credential_item_id,
            status=a.status, source=a.source,
        ))
    return out


@router.post("", response_model=AssociationOut, status_code=201)
def create_association(
    request: Request,
    body: AssociationCreateRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    file_item = db.get(VaultItem, body.file_item_id)
    cred_item = db.get(VaultItem, body.credential_item_id)
    if not file_item or file_item.item_type != ITEM_FILE:
        raise HTTPException(status_code=404, detail="File non trovato.")
    if not cred_item or cred_item.item_type != ITEM_CREDENTIAL:
        raise HTTPException(status_code=404, detail="Credenziale non trovata.")
    if get_access(db, user, file_item) is None or get_access(db, user, cred_item) is None:
        raise HTTPException(status_code=403, detail="Accesso negato.")
    existing = (
        db.query(VaultItemAssociation)
        .filter(
            VaultItemAssociation.file_item_id == body.file_item_id,
            VaultItemAssociation.credential_item_id == body.credential_item_id,
        )
        .first()
    )
    if existing:
        existing.status = body.status
        existing.source = body.source
        db.commit()
        return AssociationOut(
            id=existing.id, file_item_id=existing.file_item_id,
            credential_item_id=existing.credential_item_id,
            status=existing.status, source=existing.source,
        )
    assoc = VaultItemAssociation(
        file_item_id=body.file_item_id,
        credential_item_id=body.credential_item_id,
        status=body.status,
        source=body.source,
        created_by_id=user.id,
    )
    db.add(assoc)
    log_event(db, "association_created", user.id, "item", body.file_item_id, request=request)
    db.commit()
    return AssociationOut(
        id=assoc.id, file_item_id=assoc.file_item_id,
        credential_item_id=assoc.credential_item_id,
        status=assoc.status, source=assoc.source,
    )


@router.delete("/{assoc_id}")
def delete_association(
    assoc_id: int,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    assoc = db.get(VaultItemAssociation, assoc_id)
    if not assoc:
        raise HTTPException(status_code=404, detail="Associazione non trovata.")
    file_item = db.get(VaultItem, assoc.file_item_id)
    cred_item = db.get(VaultItem, assoc.credential_item_id)
    if not file_item or not cred_item:
        raise HTTPException(status_code=404, detail="Associazione non trovata.")
    # Whoever can SEE the link can undo it, and the listing shows it only to
    # whoever reaches both ends — so nothing unlistable can be deleted (or
    # probed for) from here.
    if get_access(db, user, file_item) is None or get_access(db, user, cred_item) is None:
        raise HTTPException(status_code=403, detail="Accesso negato.")
    db.delete(assoc)
    db.commit()
    return {"ok": True}
