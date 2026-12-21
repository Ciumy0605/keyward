from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import exists, insert, literal, select
from sqlalchemy.orm import Session as DbSession

from ..access import (
    accessible_ids,
    descendant_ids,
    get_access,
    is_owner,
    item_owner_ids,
    owned_ids,
    user_group_ids,
)
from ..audit import log_event
from ..database import get_db
from ..deps import get_current_user, require_admin
from ..models import (
    PERM_WRITE,
    ROLE_ADMIN,
    User,
    VaultGroup,
    VaultGroupMember,
    VaultItem,
    VaultItemGroupKey,
    VaultItemKey,
    VaultPendingShare,
    VaultUserKey,
    utcnow,
)
from ..schemas import (
    FulfillRequest,
    ItemShareOut,
    PendingFulfillableItem,
    PendingFulfillablesOut,
    PendingGroupFulfillable,
    ItemGroupWrap,
    ShareBatchRequest,
    ShareRevokeRequest,
)
from ..sqlchunk import query_in, write_in

router = APIRouter(prefix="/api/vault", tags=["vault-shares"])


def _can_manage_shares(db: DbSession, user: User, item: VaultItem) -> bool:
    """Only the owner or an admin may share/revoke. For a group-owned item the
    owner is the group's current owner (access.is_owner)."""
    return user.role == ROLE_ADMIN or is_owner(db, user, item)


@router.post("/shares/batch")
def share_batch(
    request: Request,
    body: ShareBatchRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    if (body.user_id is None) == (body.group_id is None):
        raise HTTPException(status_code=400, detail="Specificare esattamente uno tra user_id e group_id.")
    root = db.get(VaultItem, body.root_item_id)
    if not root:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if not _can_manage_shares(db, user, root):
        raise HTTPException(status_code=403, detail="Solo il proprietario o un admin possono condividere.")

    if root.hidden:
        raise HTTPException(status_code=400, detail="Gli elementi nascosti non possono essere condivisi.")

    allowed_ids = set(descendant_ids(db, root.id)) | {root.id}
    touched_ids = {e.item_id for e in body.entries} | set(body.pending_item_ids)
    if not touched_ids.issubset(allowed_ids):
        raise HTTPException(status_code=400, detail="Item fuori dall'albero della condivisione.")
    # Hidden items are private and excluded from any share (even nested inside a
    # shared folder): they must never reach another user or an admin.
    hidden_touched = {
        r[0]
        for r in query_in(
            list(touched_ids),
            lambda c: db.query(VaultItem.id)
            .filter(VaultItem.id.in_(c), VaultItem.hidden == True)  # noqa: E712
            .all(),
        )
    }
    if hidden_touched:
        raise HTTPException(status_code=400, detail="Gli elementi nascosti non possono essere condivisi.")
    # Ownership check must hold for every touched item, not only the root.
    if user.role != ROLE_ADMIN:
        owned = owned_ids(db, user, list(touched_ids))
        if touched_ids - owned:
            raise HTTPException(status_code=403, detail="Alcuni item non ti appartengono.")

    if body.user_id is not None:
        target = db.get(User, body.user_id)
        if not target or not target.is_active:
            raise HTTPException(status_code=404, detail="Utente destinatario non trovato.")
        enrolled = db.get(VaultUserKey, target.id) is not None
        if body.entries and not enrolled:
            raise HTTPException(status_code=400, detail="Il destinatario non è enrollato: usa pending_item_ids.")
        # The rows already there, read in one go per chunk rather than one
        # SELECT per entry (500 round trips for every chunk the client sends).
        keys_by_item = {
            k.item_id: k
            for k in query_in(
                [e.item_id for e in body.entries],
                lambda c: db.query(VaultItemKey)
                .filter(VaultItemKey.item_id.in_(c), VaultItemKey.user_id == target.id)
                .all(),
            )
        }
        for entry in body.entries:
            existing = keys_by_item.get(entry.item_id)
            if existing:
                existing.wrapped_key = entry.wrapped_key
                if not (body.keep_write and existing.permission == "write"):
                    existing.permission = body.permission
                existing.auto = False  # explicit share overrides admin-auto provenance
            else:
                keys_by_item[entry.item_id] = VaultItemKey(
                    item_id=entry.item_id, user_id=target.id,
                    wrapped_key=entry.wrapped_key, permission=body.permission,
                    auto=False,
                )
                db.add(keys_by_item[entry.item_id])
        pending_by_item = {
            p.item_id: p
            for p in query_in(
                list(body.pending_item_ids),
                lambda c: db.query(VaultPendingShare)
                .filter(
                    VaultPendingShare.item_id.in_(c),
                    VaultPendingShare.target_user_id == target.id,
                )
                .all(),
            )
        }
        for item_id in body.pending_item_ids:
            existing_p = pending_by_item.get(item_id)
            if existing_p:
                if not (body.keep_write and existing_p.permission == "write"):
                    existing_p.permission = body.permission
                existing_p.auto = False
            else:
                pending_by_item[item_id] = VaultPendingShare(
                    item_id=item_id, target_user_id=target.id,
                    permission=body.permission, created_by_id=user.id, auto=False,
                )
                db.add(pending_by_item[item_id])
        log_event(db, "item_shared_user", user.id, "item", root.id,
                  f"target_user={target.id} perm={body.permission} n={len(touched_ids)}", request)
    else:
        group = db.get(VaultGroup, body.group_id)
        if not group:
            raise HTTPException(status_code=404, detail="Gruppo non trovato.")
        if body.pending_item_ids:
            raise HTTPException(status_code=400, detail="Le condivisioni gruppo non possono essere pending.")
        gkeys_by_item = {
            g.item_id: g
            for g in query_in(
                [e.item_id for e in body.entries],
                lambda c: db.query(VaultItemGroupKey)
                .filter(VaultItemGroupKey.item_id.in_(c), VaultItemGroupKey.group_id == group.id)
                .all(),
            )
        }
        for entry in body.entries:
            existing_g = gkeys_by_item.get(entry.item_id)
            if existing_g:
                existing_g.wrapped_key = entry.wrapped_key
                if not (body.keep_write and existing_g.permission == "write"):
                    existing_g.permission = body.permission
            else:
                gkeys_by_item[entry.item_id] = VaultItemGroupKey(
                    item_id=entry.item_id, group_id=group.id,
                    wrapped_key=entry.wrapped_key, permission=body.permission,
                )
                db.add(gkeys_by_item[entry.item_id])
        log_event(db, "item_shared_group", user.id, "item", root.id,
                  f"group={group.id} perm={body.permission} n={len(body.entries)}", request)

    db.commit()
    return {"ok": True}


@router.post("/shares/{item_id}/revoke")
def revoke_share(
    item_id: int,
    body: ShareRevokeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    if (body.user_id is None) == (body.group_id is None):
        raise HTTPException(status_code=400, detail="Specificare esattamente uno tra user_id e group_id.")
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if not _can_manage_shares(db, user, item):
        raise HTTPException(status_code=403, detail="Solo il proprietario o un admin possono revocare.")

    ids = [item_id] + (descendant_ids(db, item_id) if body.recursive else [])

    if body.user_id is not None:
        target = db.get(User, body.user_id)
        if target and target.role == ROLE_ADMIN:
            raise HTTPException(
                status_code=400,
                detail="Gli admin hanno accesso a tutto per policy: impossibile revocare.",
            )
        # Never revoke an owner from their own item: they would lose the key to
        # something nobody else can hand back.
        owner_ids = owned_ids(db, target, ids) if target else set()
        effective = [i for i in ids if i not in owner_ids]
        write_in(
            effective,
            lambda c: db.query(VaultItemKey)
            .filter(VaultItemKey.item_id.in_(c), VaultItemKey.user_id == body.user_id)
            .delete(synchronize_session=False),
        )
        write_in(
            effective,
            lambda c: db.query(VaultPendingShare)
            .filter(
                VaultPendingShare.item_id.in_(c),
                VaultPendingShare.target_user_id == body.user_id,
            )
            .delete(synchronize_session=False),
        )
        log_event(db, "share_revoked_user", user.id, "item", item_id, f"target={body.user_id}", request)
    else:
        # A group's key IS its title to the items it owns: revoking it would
        # strand them with an owner that can no longer decrypt them. Transfer
        # ownership elsewhere first.
        owned_by_group = query_in(
            ids,
            lambda c: db.query(VaultItem)
            .filter(VaultItem.id.in_(c), VaultItem.owner_group_id == body.group_id)
            .limit(1)
            .all(),
        )
        if owned_by_group:
            raise HTTPException(
                status_code=400,
                detail="Il gruppo è proprietario di questi elementi: trasferisci prima la proprietà.",
            )
        write_in(
            ids,
            lambda c: db.query(VaultItemGroupKey)
            .filter(VaultItemGroupKey.item_id.in_(c), VaultItemGroupKey.group_id == body.group_id)
            .delete(synchronize_session=False),
        )
        log_event(db, "share_revoked_group", user.id, "item", item_id, f"group={body.group_id}", request)

    db.commit()
    return {"ok": True}


@router.get("/items/{item_id}/shares", response_model=list[ItemShareOut])
def list_item_shares(
    item_id: int,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if get_access(db, user, item) is None:
        raise HTTPException(status_code=403, detail="Accesso negato.")

    out: list[ItemShareOut] = []
    for k in db.query(VaultItemKey).filter(VaultItemKey.item_id == item_id).all():
        u = db.get(User, k.user_id)
        if u:
            out.append(
                ItemShareOut(
                    user_id=u.id, name=u.display_name or u.email,
                    permission=k.permission, is_owner=is_owner(db, u, item),
                )
            )
    for gk in db.query(VaultItemGroupKey).filter(VaultItemGroupKey.item_id == item_id).all():
        g = db.get(VaultGroup, gk.group_id)
        if g:
            out.append(
                ItemShareOut(
                    group_id=g.id, name=g.name, permission=gk.permission,
                    is_owner=item.owner_group_id == g.id,
                )
            )
    for p in db.query(VaultPendingShare).filter(VaultPendingShare.item_id == item_id).all():
        u = db.get(User, p.target_user_id)
        if u:
            out.append(
                ItemShareOut(
                    user_id=u.id, name=u.display_name or u.email,
                    permission=p.permission, pending=True,
                )
            )
    return out


@router.get("/pending/fulfillable", response_model=PendingFulfillablesOut)
def pending_fulfillable(
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Pending grants that THIS client can fulfill because it holds the
    necessary keys. Called on vault load / poll."""
    item_shares: list[PendingFulfillableItem] = []
    my_keys = {
        k.item_id: k
        for k in db.query(VaultItemKey).filter(VaultItemKey.user_id == user.id).all()
    }
    gids = user_group_ids(db, user.id)
    my_group_keys: dict[int, VaultItemGroupKey] = {}
    if gids:
        for gk in db.query(VaultItemGroupKey).filter(VaultItemGroupKey.group_id.in_(gids)).all():
            my_group_keys.setdefault(gk.item_id, gk)

    # Only the rows this client could possibly fulfill, asked for by id instead
    # of reading every pending share in the vault and discarding most of them.
    # This runs on every single load, so the shape of it is felt on the refresh
    # button.
    fulfillable_ids = set(my_keys) | set(my_group_keys)
    pendings = (
        query_in(
            sorted(fulfillable_ids),
            lambda c: db.query(VaultPendingShare)
            .filter(VaultPendingShare.item_id.in_(c))
            .all(),
        )
        if fulfillable_ids
        else []
    )
    # The recipients' public keys in one go: a lookup per row turned a few
    # hundred pending shares into a few hundred queries.
    target_keys_by_user = {
        k.user_id: k
        for k in query_in(
            sorted({p.target_user_id for p in pendings}),
            lambda c: db.query(VaultUserKey).filter(VaultUserKey.user_id.in_(c)).all(),
        )
    }
    for pending in pendings:
        target_keys = target_keys_by_user.get(pending.target_user_id)
        if not target_keys:
            continue  # target not enrolled yet
        direct = my_keys.get(pending.item_id)
        via_group = my_group_keys.get(pending.item_id)
        if not direct and not via_group:
            continue
        item_shares.append(
            PendingFulfillableItem(
                pending_id=pending.id,
                item_id=pending.item_id,
                target_user_id=pending.target_user_id,
                target_public_key=target_keys.public_key,
                permission=pending.permission,
                my_wrapped_key=direct.wrapped_key if direct else None,
                my_group_wrap=(
                    ItemGroupWrap(group_id=via_group.group_id, wrapped_key=via_group.wrapped_key)
                    if via_group and not direct
                    else None
                ),
            )
        )

    group_members: list[PendingGroupFulfillable] = []
    my_memberships = {
        m.group_id: m
        for m in db.query(VaultGroupMember)
        .filter(
            VaultGroupMember.user_id == user.id,
            VaultGroupMember.wrapped_group_private_key.isnot(None),
        )
        .all()
    }
    if my_memberships:
        pending_members = (
            db.query(VaultGroupMember)
            .filter(
                VaultGroupMember.group_id.in_(my_memberships.keys()),
                VaultGroupMember.wrapped_group_private_key.is_(None),
            )
            .all()
        )
        for pm in pending_members:
            target_keys = db.get(VaultUserKey, pm.user_id)
            if not target_keys:
                continue
            group_members.append(
                PendingGroupFulfillable(
                    group_id=pm.group_id,
                    target_user_id=pm.user_id,
                    target_public_key=target_keys.public_key,
                    my_wrapped_group_private_key=my_memberships[pm.group_id].wrapped_group_private_key,
                )
            )

    return PendingFulfillablesOut(item_shares=item_shares, group_members=group_members)


@router.post("/pending/fulfill")
def fulfill_pending(
    request: Request,
    body: FulfillRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    fulfilled = 0
    # Every check below runs per entry exactly as before, but against data read
    # in bulk up front: done one row at a time this was four or five queries per
    # entry — 2000 statements and ~9 s for each 500-entry chunk a client sends.
    pending_ids = list(dict.fromkeys(e.pending_id for e in body.item_shares))
    pendings = {
        p.id: p
        for p in query_in(
            pending_ids,
            lambda c: db.query(VaultPendingShare).filter(VaultPendingShare.id.in_(c)).all(),
        )
    }
    p_item_ids = sorted({p.item_id for p in pendings.values()})
    p_target_ids = sorted({p.target_user_id for p in pendings.values()})
    # Ownership columns only: a file item's row carries its whole ciphertext.
    items = {
        i.id: i
        for i in query_in(
            p_item_ids,
            lambda c: db.query(
                VaultItem.id, VaultItem.owner_id, VaultItem.owner_group_id, VaultItem.hidden
            )
            .filter(VaultItem.id.in_(c))
            .all(),
        )
    }
    readable = accessible_ids(db, user, list(items.values()))
    owner_of = item_owner_ids(db, list(items.values()))
    active_targets = {
        r[0]
        for r in query_in(
            p_target_ids,
            lambda c: db.query(User.id)
            .filter(User.id.in_(c), User.is_active == True)  # noqa: E712
            .all(),
        )
    }
    enrolled_targets = {
        r[0]
        for r in query_in(
            p_target_ids,
            lambda c: db.query(VaultUserKey.user_id).filter(VaultUserKey.user_id.in_(c)).all(),
        )
    }
    # At most MAX_BATCH_ENTRIES targets next to a 900-id chunk: inside the cap.
    existing_keys = {
        (r[0], r[1])
        for r in query_in(
            p_item_ids,
            lambda c: db.query(VaultItemKey.item_id, VaultItemKey.user_id)
            .filter(VaultItemKey.item_id.in_(c), VaultItemKey.user_id.in_(p_target_ids))
            .all(),
        )
    }
    done: set[int] = set()
    for entry in body.item_shares:
        pending = pendings.get(entry.pending_id)
        if not pending or pending.id in done:
            continue
        item = items.get(pending.item_id)
        if not item or item.id not in readable:
            continue  # the fulfiller must hold access to the item
        # Everything above is about the FULFILLER. This row was written when the
        # target was entitled to the item, and it is the one place where a stored
        # intent turns into a durable key — so check the target too, at the
        # moment the key is actually handed over. Every revocation path deletes
        # these rows, but a client that fetched its list a second before one ran
        # would arrive here with a row that should no longer exist.
        if pending.target_user_id not in active_targets:
            continue
        # A hidden item belongs to its owner alone: any other grant on it is a
        # defect, which is precisely what the hidden-shares report exists to
        # find and purge. Never create one here — and drop the row, since
        # nothing will ever make it legitimate.
        if item.hidden and owner_of[item.id] != pending.target_user_id:
            done.add(pending.id)
            continue
        # A hidden item belongs to its owner alone: any other grant on it is a
        # defect, which is precisely what the hidden-shares report exists to
        # find and purge. Never create one here — and drop the row, since
        # nothing will ever make it legitimate.
        if pending.target_user_id not in enrolled_targets:
            continue
        pair = (pending.item_id, pending.target_user_id)
        if pair not in existing_keys:
            existing_keys.add(pair)
            db.add(
                VaultItemKey(
                    item_id=pending.item_id,
                    user_id=pending.target_user_id,
                    wrapped_key=entry.wrapped_key,
                    permission=pending.permission,
                    auto=pending.auto,  # preserve admin-auto provenance
                )
            )
        done.add(pending.id)
        fulfilled += 1
    write_in(
        sorted(done),
        lambda c: db.query(VaultPendingShare)
        .filter(VaultPendingShare.id.in_(c))
        .delete(synchronize_session=False),
    )

    for gm in body.group_members:
        membership = (
            db.query(VaultGroupMember)
            .filter(
                VaultGroupMember.group_id == gm.group_id,
                VaultGroupMember.user_id == gm.user_id,
                VaultGroupMember.wrapped_group_private_key.is_(None),
            )
            .first()
        )
        if not membership:
            continue
        mine = (
            db.query(VaultGroupMember)
            .filter(
                VaultGroupMember.group_id == gm.group_id,
                VaultGroupMember.user_id == user.id,
                VaultGroupMember.wrapped_group_private_key.isnot(None),
            )
            .first()
        )
        if not mine:
            continue  # only a fulfilled member can re-wrap the group key
        membership.wrapped_group_private_key = gm.wrapped_group_private_key
        fulfilled += 1

    if fulfilled:
        log_event(db, "pending_fulfilled", user.id, details=f"count={fulfilled}", request=request)
    db.commit()
    return {"ok": True, "fulfilled": fulfilled}


def _hidden_with_shares(db: DbSession) -> tuple[list[dict], list[dict]]:
    """Hidden items that still carry a grant for somebody other than their owner.

    Hiding revokes everything now, but items hidden BEFORE that rule existed kept
    their old shares: hidden, and still readable by whoever they had once been
    shared with. Returns (fixable, group_owned) — the second list cannot be
    purged, because a group-owned item's grant IS its owner's key.
    """
    hidden = db.query(VaultItem).filter(VaultItem.hidden == True).all()  # noqa: E712
    fixable: list[dict] = []
    group_owned: list[dict] = []
    for item in hidden:
        user_keys = (
            db.query(VaultItemKey)
            .filter(VaultItemKey.item_id == item.id, VaultItemKey.user_id != item.owner_id)
            .count()
        )
        group_keys = (
            db.query(VaultItemGroupKey).filter(VaultItemGroupKey.item_id == item.id).count()
        )
        pending = db.query(VaultPendingShare).filter(VaultPendingShare.item_id == item.id).count()
        if user_keys + group_keys + pending == 0:
            continue
        owner = db.get(User, item.owner_id)
        entry = {
            "item_id": item.id,
            "item_type": item.item_type,
            "owner": (owner.display_name or owner.email) if owner else "?",
            "user_keys": user_keys,
            "group_keys": group_keys,
            "pending": pending,
        }
        # Never offer to strip the key a group-owned item depends on.
        (group_owned if item.owner_group_id is not None else fixable).append(entry)
    return fixable, group_owned


@router.get("/admin/hidden-shares")
def hidden_shares_report(
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    """Read-only: which hidden items are still shared with someone. Titles stay
    encrypted server-side, so this reports ids and counts, not names."""
    fixable, group_owned = _hidden_with_shares(db)
    return {"fixable": fixable, "group_owned": group_owned}


@router.post("/admin/hidden-shares/purge")
def hidden_shares_purge(
    request: Request,
    admin: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """One-off cleanup for the items hidden before hiding started revoking:
    strips every grant except the owner's own key. Irreversible — the wrapped
    keys are gone and only a fresh share can put them back.

    Super-admin only: it deletes crypto material across other people's items.
    """
    if not admin.is_superadmin:
        raise HTTPException(
            status_code=403,
            detail="Solo il super-admin può eseguire la bonifica delle condivisioni nascoste.",
        )
    fixable, group_owned = _hidden_with_shares(db)
    ids = [e["item_id"] for e in fixable]
    if not ids:
        return {"purged_items": 0, "revoked": 0, "skipped_group_owned": len(group_owned)}

    owners = {
        i.id: i.owner_id
        for i in query_in(ids, lambda c: db.query(VaultItem).filter(VaultItem.id.in_(c)).all())
    }
    revoked = 0
    for item_id in ids:
        revoked += (
            db.query(VaultItemKey)
            .filter(VaultItemKey.item_id == item_id, VaultItemKey.user_id != owners[item_id])
            .delete(synchronize_session=False)
        )
    revoked += write_in(
        ids,
        lambda c: db.query(VaultItemGroupKey)
        .filter(VaultItemGroupKey.item_id.in_(c))
        .delete(synchronize_session=False),
    )
    revoked += write_in(
        ids,
        lambda c: db.query(VaultPendingShare)
        .filter(VaultPendingShare.item_id.in_(c))
        .delete(synchronize_session=False),
    )
    log_event(
        db, "hidden_shares_purged", admin.id, details=f"items={len(ids)} revoked={revoked}",
        request=request,
    )
    db.commit()
    return {
        "purged_items": len(ids),
        "revoked": revoked,
        "skipped_group_owned": len(group_owned),
    }


@router.post("/admin/reconcile")
def reconcile_admin(
    request: Request,
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    """Ensures EVERY active admin has (at least pending) access to every
    non-hidden item. Covering all admins (not just the caller) means a single
    admin's vault load is enough to propagate coverage to the others — the
    caller's client then fulfills those pending shares because it holds the keys.
    Called by an admin's client on vault load and after promoting a user."""
    admin_ids = [
        r[0]
        for r in db.query(User.id)
        .filter(User.role == ROLE_ADMIN, User.is_active == True)  # noqa: E712
        .all()
    ]
    # One INSERT ... SELECT per admin, decided by the database. Loading every
    # item to decide here read the whole vault — content included, 200 MB on
    # a 2600-item vault, 3.7 s and as much RAM — on every admin's vault load,
    # even when there was nothing to do.
    now = utcnow()
    created = 0
    for target_id in admin_ids:
        missing = select(
            VaultItem.id,
            literal(target_id),
            literal(PERM_WRITE),
            literal(admin.id),
            literal(True),
            literal(now),
        ).where(
            VaultItem.hidden == False,  # noqa: E712
            VaultItem.owner_id != target_id,
            ~exists().where(
                VaultItemKey.item_id == VaultItem.id, VaultItemKey.user_id == target_id
            ),
            ~exists().where(
                VaultPendingShare.item_id == VaultItem.id,
                VaultPendingShare.target_user_id == target_id,
            ),
        )
        created += db.execute(
            insert(VaultPendingShare).from_select(
                ["item_id", "target_user_id", "permission", "created_by_id", "auto", "created_at"],
                missing,
            )
        ).rowcount
    if created:
        log_event(db, "admin_reconciled", admin.id, details=f"pending_created={created}", request=request)
    db.commit()
    return {"ok": True, "pending_created": created}
