import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session as DbSession

from ..audit import log_event
from ..database import get_db
from ..deps import get_current_user
from ..emailer import EmailDeliveryError, send_group_access_pending
from ..models import (
    ROLE_ADMIN,
    User,
    VaultGroup,
    VaultGroupMember,
    VaultItemGroupKey,
    VaultItemKey,
    VaultUserKey,
)
from ..schemas import (
    GroupAddMemberRequest,
    GroupAddMembersRequest,
    GroupCreateRequest,
    GroupMemberOut,
    GroupOut,
    GroupRemoveMemberRequest,
    GroupRemoveMembersRequest,
    GroupRenameRequest,
    GroupRotationDataOut,
    GroupTransferOwnershipRequest,
    PublicKeyOut,
    ShareBatchEntry,
)
from ..sqlchunk import query_in

router = APIRouter(prefix="/api/groups", tags=["groups"])

logger = logging.getLogger("vault.groups")


def _membership(db: DbSession, group_id: int, user_id: int) -> VaultGroupMember | None:
    return (
        db.query(VaultGroupMember)
        .filter(VaultGroupMember.group_id == group_id, VaultGroupMember.user_id == user_id)
        .first()
    )


def _can_manage(db: DbSession, user: User, group: VaultGroup) -> bool:
    # Managing an existing group (add/remove members, rotate keys, delete,
    # transfer) is for admins and for the group's OWNER — a technician can own a
    # group only because an admin deliberately handed it over, so they get to run
    # it. CREATING groups stays admin-only (guarded separately).
    return user.role == ROLE_ADMIN or group.created_by_id == user.id


def _group_out(
    db: DbSession,
    group: VaultGroup,
    user: User,
    members: list[VaultGroupMember] | None = None,
    users_by_id: dict[int, User] | None = None,
) -> GroupOut:
    """`members` / `users_by_id` let list_groups read every group's members and
    their users in two queries; on its own this does one per member (N+1)."""
    if members is None:
        members = (
            db.query(VaultGroupMember)
            .filter(VaultGroupMember.group_id == group.id)
            .order_by(VaultGroupMember.id)
            .all()
        )
    member_outs: list[GroupMemberOut] = []
    my_wrap: str | None = None
    # Drives whether the client shows the management controls, so it must match
    # _can_manage exactly (admins + the group owner).
    am_manager = _can_manage(db, user, group)
    for m in members:
        u = users_by_id.get(m.user_id) if users_by_id is not None else db.get(User, m.user_id)
        if not u:
            continue
        member_outs.append(
            GroupMemberOut(
                user_id=u.id,
                display_name=u.display_name or u.email,
                email=u.email,
                pending=m.wrapped_group_private_key is None,
            )
        )
        if m.user_id == user.id:
            my_wrap = m.wrapped_group_private_key
    # Owner first, then everyone else alphabetically. There is no rank between
    # the two: managing a group is the owner's (or an admin's), and nobody
    # else's — see _can_manage.
    member_outs.sort(
        key=lambda m: (m.user_id != group.created_by_id, m.display_name.lower())
    )
    return GroupOut(
        id=group.id,
        name=group.name,
        public_key=group.public_key,
        key_version=group.key_version,
        created_by_id=group.created_by_id,
        members=member_outs,
        my_wrapped_private_key=my_wrap,
        am_manager=am_manager,
    )


@router.get("", response_model=list[GroupOut])
def list_groups(user: User = Depends(get_current_user), db: DbSession = Depends(get_db)):
    # Everyone sees all groups as directory data (name, members) so technicians
    # have full visibility. Management stays admin-only and each group's private
    # key is only ever returned wrapped for the requesting user's own membership,
    # so listing a group the user doesn't belong to leaks no secret material.
    groups = db.query(VaultGroup).order_by(VaultGroup.name).all()
    # Every membership and every member in one query each: per group and per
    # member this was ~130 queries, on every vault load of every client.
    by_group: dict[int, list[VaultGroupMember]] = {g.id: [] for g in groups}
    for m in query_in(
        sorted(by_group),
        lambda c: db.query(VaultGroupMember)
        .filter(VaultGroupMember.group_id.in_(c))
        .order_by(VaultGroupMember.id)
        .all(),
    ):
        by_group[m.group_id].append(m)
    users_by_id = {
        u.id: u
        for u in query_in(
            sorted({m.user_id for ms in by_group.values() for m in ms}),
            lambda c: db.query(User).filter(User.id.in_(c)).all(),
        )
    }
    return [_group_out(db, g, user, by_group[g.id], users_by_id) for g in groups]


@router.post("", response_model=GroupOut, status_code=201)
def create_group(
    request: Request,
    body: GroupCreateRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    # Group creation is admin-only.
    if user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Solo gli amministratori possono creare gruppi.")
    if db.get(VaultUserKey, user.id) is None:
        raise HTTPException(status_code=400, detail="Devi prima completare l'enroll del vault.")
    if db.query(VaultGroup).filter(VaultGroup.name == body.name).first():
        raise HTTPException(status_code=409, detail="Esiste già un gruppo con questo nome.")
    group = VaultGroup(name=body.name, public_key=body.public_key, created_by_id=user.id)
    db.add(group)
    db.flush()
    db.add(
        VaultGroupMember(
            group_id=group.id,
            user_id=user.id,
            wrapped_group_private_key=body.wrapped_group_private_key,
        )
    )
    log_event(db, "group_created", user.id, "group", group.id, f"name={body.name}", request)
    db.commit()
    return _group_out(db, group, user)


@router.patch("/{group_id}", response_model=GroupOut)
def rename_group(
    group_id: int,
    body: GroupRenameRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Rename a group. Same people who may run it may rename it (admins and the
    group's owner). The name is a label only: it carries no key material, so
    nothing has to be re-wrapped and every membership and share survives
    untouched."""
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Permesso negato.")
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Il nome non può essere vuoto.")
    if name == group.name:
        return _group_out(db, group, user)
    clash = (
        db.query(VaultGroup)
        .filter(VaultGroup.name == name, VaultGroup.id != group_id)
        .first()
    )
    if clash:
        raise HTTPException(status_code=409, detail="Esiste già un gruppo con questo nome.")
    previous = group.name
    group.name = name
    log_event(db, "group_renamed", user.id, "group", group_id, f"from={previous} to={name}", request)
    db.commit()
    return _group_out(db, group, user)


@router.delete("/{group_id}")
def delete_group(
    group_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Solo un manager del gruppo o un admin possono eliminarlo.")
    db.query(VaultItemGroupKey).filter(VaultItemGroupKey.group_id == group_id).delete()
    db.query(VaultGroupMember).filter(VaultGroupMember.group_id == group_id).delete()
    log_event(db, "group_deleted", user.id, "group", group_id, f"name={group.name}", request)
    db.delete(group)
    db.commit()
    return {"ok": True}


@router.post("/{group_id}/members", response_model=GroupOut)
def add_member(
    group_id: int,
    body: GroupAddMemberRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Solo un manager del gruppo o un admin possono aggiungere membri.")
    target = db.get(User, body.user_id)
    if not target or not target.is_active:
        raise HTTPException(status_code=404, detail="Utente non trovato.")
    if _membership(db, group_id, body.user_id):
        raise HTTPException(status_code=409, detail="Utente già membro del gruppo.")
    if body.wrapped_group_private_key and db.get(VaultUserKey, body.user_id) is None:
        raise HTTPException(status_code=400, detail="Utente non enrollato: la membership deve essere pending.")
    db.add(
        VaultGroupMember(
            group_id=group_id,
            user_id=body.user_id,
            wrapped_group_private_key=body.wrapped_group_private_key,
        )
    )
    log_event(db, "group_member_added", user.id, "group", group_id,
              f"member={body.user_id} pending={body.wrapped_group_private_key is None}", request)
    db.commit()
    if body.wrapped_group_private_key is None:
        _notify_owner_pending(db, group, target, actor=user)
    return _group_out(db, group, user)


@router.post("/{group_id}/members/add-batch", response_model=GroupOut)
def add_members_batch(
    group_id: int,
    body: GroupAddMembersRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Add several members at once.

    One round trip instead of one per person, and — the point of the exercise —
    ONE pending-access email listing everybody, instead of one mail per member
    landing in the owner's inbox.
    """
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Solo un manager del gruppo o un admin possono aggiungere membri.")

    seen: set[int] = set()
    pending_targets: list[User] = []
    added_ids: list[int] = []
    for entry in body.members:
        if entry.user_id in seen:
            continue
        seen.add(entry.user_id)
        target = db.get(User, entry.user_id)
        if not target or not target.is_active:
            raise HTTPException(status_code=404, detail="Utente non trovato.")
        if _membership(db, group_id, entry.user_id):
            raise HTTPException(status_code=409, detail=f"{target.display_name or target.email} è già membro del gruppo.")
        if entry.wrapped_group_private_key and db.get(VaultUserKey, entry.user_id) is None:
            raise HTTPException(status_code=400, detail="Utente non enrollato: la membership deve essere pending.")
        db.add(
            VaultGroupMember(
                group_id=group_id,
                user_id=entry.user_id,
                wrapped_group_private_key=entry.wrapped_group_private_key,
            )
        )
        added_ids.append(entry.user_id)
        if entry.wrapped_group_private_key is None:
            pending_targets.append(target)

    log_event(db, "group_members_added", user.id, "group", group_id,
              f"members={added_ids} pending={[t.id for t in pending_targets]}", request)
    db.commit()
    if pending_targets:
        _notify_owner_pending_many(db, group, pending_targets, actor=user)
    return _group_out(db, group, user)


def _notify_owner_pending_many(
    db: DbSession, group: VaultGroup, targets: list[User], actor: User
) -> None:
    """Same nudge as _notify_owner_pending, but one email for the whole batch."""
    owner_id = group.created_by_id
    if owner_id is None or owner_id == actor.id:
        return
    owner_membership = _membership(db, group.id, owner_id)
    if owner_membership is None or owner_membership.wrapped_group_private_key is None:
        return  # the owner holds no key either: the email would be pointless
    owner = db.get(User, owner_id)
    if owner is None or not owner.is_active:
        return
    names = [t.display_name or t.email for t in targets]
    try:
        send_group_access_pending(owner.email, group.name, names)
    except EmailDeliveryError:
        logger.warning(
            "Group %s: pending-access notice to owner %s not delivered", group.id, owner_id
        )


def _notify_owner_pending(
    db: DbSession, group: VaultGroup, target: User, actor: User
) -> None:
    """The adder didn't hold the group key, so the membership is pending: only a
    member's client can complete it. Nudge the owner to open the vault, otherwise
    the new member could wait forever without anyone knowing.

    Skipped when the owner can't help (not a key holder) or is the one who just
    acted. Never fatal: a failed notification must not undo the membership."""
    owner_id = group.created_by_id
    if owner_id is None or owner_id == actor.id:
        return
    owner_membership = _membership(db, group.id, owner_id)
    if owner_membership is None or owner_membership.wrapped_group_private_key is None:
        return  # the owner holds no key either: the email would be pointless
    owner = db.get(User, owner_id)
    if not owner or not owner.is_active:
        return
    try:
        send_group_access_pending(
            owner.email, group.name, [target.display_name or target.email]
        )
    except EmailDeliveryError:
        logger.warning(
            "Group %s: pending-access notice to owner %s not delivered", group.id, owner.id
        )


@router.get("/{group_id}/rotation-data", response_model=GroupRotationDataOut)
def rotation_data(
    group_id: int,
    exclude_user_id: int | None = None,
    exclude_user_ids: list[int] = Query(default=[]),
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Everything the client needs to rotate the group key when removing one or
    more members: public keys of the remaining members and the current
    group-wrapped item keys (the caller decrypts them via its group private
    key, or via its own direct item keys if it is an admin non-member).

    Removing several members is ONE rotation, not one per member: each rotation
    re-wraps every group item-key, so doing it per member would multiply the
    work and leave the group briefly rotated for a member already on the way
    out. `exclude_user_id` stays for the single-member path."""
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Permesso negato.")

    excluded = set(exclude_user_ids)
    if exclude_user_id is not None:
        excluded.add(exclude_user_id)

    remaining: list[PublicKeyOut] = []
    for m in db.query(VaultGroupMember).filter(VaultGroupMember.group_id == group_id).all():
        if m.user_id in excluded:
            continue
        keys = db.get(VaultUserKey, m.user_id)
        if keys and m.wrapped_group_private_key is not None:
            remaining.append(PublicKeyOut(user_id=m.user_id, public_key=keys.public_key))

    items = [
        ShareBatchEntry(item_id=gk.item_id, wrapped_key=gk.wrapped_key)
        for gk in db.query(VaultItemGroupKey).filter(VaultItemGroupKey.group_id == group_id).all()
    ]
    return GroupRotationDataOut(group_id=group_id, remaining_members=remaining, items=items)


@router.get("/{group_id}/my-item-keys")
def my_item_keys_for_group(
    group_id: int,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Fallback for rotation done by an admin who is not a group member: their
    own direct wrapped keys for the items shared with the group."""
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Permesso negato.")
    item_ids = [
        gk.item_id
        for gk in db.query(VaultItemGroupKey).filter(VaultItemGroupKey.group_id == group_id).all()
    ]
    mine = query_in(
        item_ids,
        lambda c: db.query(VaultItemKey)
        .filter(VaultItemKey.user_id == user.id, VaultItemKey.item_id.in_(c))
        .all(),
    )
    return {"keys": [{"item_id": k.item_id, "wrapped_key": k.wrapped_key} for k in mine]}


@router.post("/{group_id}/transfer-ownership", response_model=GroupOut)
def transfer_ownership(
    group_id: int,
    body: GroupTransferOwnershipRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Reassign group ownership to another active member. The new owner becomes
    a manager and the protected creator; the previous owner stays a normal
    member. This is the only way to change who the group's protected admin is."""
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Permesso negato.")
    new_owner = _membership(db, group_id, body.new_owner_user_id)
    if not new_owner:
        raise HTTPException(status_code=404, detail="Il nuovo proprietario deve essere un membro del gruppo.")
    if new_owner.wrapped_group_private_key is None:
        raise HTTPException(
            status_code=400,
            detail="Il nuovo proprietario deve essere un membro attivo (non in attesa di enroll).",
        )
    if group.created_by_id == body.new_owner_user_id:
        raise HTTPException(status_code=409, detail="L'utente è già il proprietario del gruppo.")
    group.created_by_id = body.new_owner_user_id
    log_event(db, "group_ownership_transferred", user.id, "group", group_id,
              f"new_owner={body.new_owner_user_id}", request)
    db.commit()
    return _group_out(db, group, user)


@router.post("/{group_id}/members/{member_id}/remove", response_model=GroupOut)
def remove_member(
    group_id: int,
    member_id: int,
    request: Request,
    body: GroupRemoveMemberRequest | None = None,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Removing a fulfilled member REQUIRES a cryptographic rotation: new group
    keypair, private key re-wrapped for every remaining fulfilled member, and
    every group item-key re-wrapped with the new public key. A pending member
    (never held the key) is removed without rotation."""
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Permesso negato.")
    membership = _membership(db, group_id, member_id)
    if not membership:
        raise HTTPException(status_code=404, detail="Membro non trovato.")

    # A group always keeps at least one administrator: the creator/owner cannot
    # be removed directly — ownership must be transferred to another member first.
    if group.created_by_id == member_id:
        raise HTTPException(
            status_code=400,
            detail="Il creatore del gruppo non può essere rimosso: trasferisci prima la proprietà a un altro membro.",
        )

    if membership.wrapped_group_private_key is None:
        db.delete(membership)
        log_event(db, "group_member_removed", user.id, "group", group_id,
                  f"member={member_id} rotation=none(pending)", request)
        db.commit()
        return _group_out(db, group, user)

    if body is None:
        raise HTTPException(
            status_code=400,
            detail="La rimozione di un membro attivo richiede la rotazione della chiave di gruppo.",
        )

    remaining = [
        m
        for m in db.query(VaultGroupMember).filter(VaultGroupMember.group_id == group_id).all()
        if m.user_id != member_id and m.wrapped_group_private_key is not None
    ]
    wrap_map = {w.user_id: w.wrapped_group_private_key for w in body.member_wraps}
    if set(wrap_map) != {m.user_id for m in remaining}:
        raise HTTPException(
            status_code=400,
            detail="Le nuove chiavi devono coprire esattamente i membri attivi rimanenti.",
        )
    group_keys = db.query(VaultItemGroupKey).filter(VaultItemGroupKey.group_id == group_id).all()
    item_wrap_map = {e.item_id: e.wrapped_key for e in body.item_wraps}
    if set(item_wrap_map) != {gk.item_id for gk in group_keys}:
        raise HTTPException(
            status_code=400,
            detail="Le item-key ri-wrappate devono coprire esattamente gli item condivisi col gruppo.",
        )

    group.public_key = body.new_public_key
    group.key_version += 1
    for m in remaining:
        m.wrapped_group_private_key = wrap_map[m.user_id]
    for gk in group_keys:
        gk.wrapped_key = item_wrap_map[gk.item_id]
    db.delete(membership)
    log_event(db, "group_member_removed", user.id, "group", group_id,
              f"member={member_id} rotation=v{group.key_version}", request)
    db.commit()
    return _group_out(db, group, user)


@router.post("/{group_id}/members/remove-batch", response_model=GroupOut)
def remove_members_batch(
    group_id: int,
    body: GroupRemoveMembersRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Remove several members with a SINGLE key rotation. Rotating once per
    member would re-wrap every group item-key once per member, and each pass
    would hand the fresh key to people already on their way out."""
    group = db.get(VaultGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Gruppo non trovato.")
    if not _can_manage(db, user, group):
        raise HTTPException(status_code=403, detail="Permesso negato.")
    if not body.user_ids:
        raise HTTPException(status_code=400, detail="Nessun membro selezionato.")
    if group.created_by_id in body.user_ids:
        raise HTTPException(
            status_code=400,
            detail="Il proprietario del gruppo non può essere rimosso: trasferisci prima la proprietà.",
        )

    targets = [
        m
        for m in db.query(VaultGroupMember).filter(VaultGroupMember.group_id == group_id).all()
        if m.user_id in set(body.user_ids)
    ]
    if len(targets) != len(set(body.user_ids)):
        raise HTTPException(status_code=404, detail="Qualche membro non è stato trovato.")

    # Members who never held the key need no rotation — they had no access to
    # take away. If ONLY those were selected, this stays a plain delete.
    fulfilled = [m for m in targets if m.wrapped_group_private_key is not None]
    if fulfilled and body.new_public_key is None:
        raise HTTPException(
            status_code=400,
            detail="La rimozione di membri attivi richiede la rotazione della chiave di gruppo.",
        )

    if fulfilled:
        removed_ids = {m.user_id for m in targets}
        remaining = [
            m
            for m in db.query(VaultGroupMember).filter(VaultGroupMember.group_id == group_id).all()
            if m.user_id not in removed_ids and m.wrapped_group_private_key is not None
        ]
        wrap_map = {w.user_id: w.wrapped_group_private_key for w in body.member_wraps}
        if set(wrap_map) != {m.user_id for m in remaining}:
            raise HTTPException(
                status_code=400,
                detail="Le nuove chiavi devono coprire esattamente i membri attivi rimanenti.",
            )
        group_keys = (
            db.query(VaultItemGroupKey).filter(VaultItemGroupKey.group_id == group_id).all()
        )
        item_wrap_map = {e.item_id: e.wrapped_key for e in body.item_wraps}
        if set(item_wrap_map) != {gk.item_id for gk in group_keys}:
            raise HTTPException(
                status_code=400,
                detail="Le item-key ri-wrappate devono coprire esattamente gli item condivisi col gruppo.",
            )
        group.public_key = body.new_public_key
        group.key_version += 1
        for m in remaining:
            m.wrapped_group_private_key = wrap_map[m.user_id]
        for gk in group_keys:
            gk.wrapped_key = item_wrap_map[gk.item_id]

    for m in targets:
        db.delete(m)
    log_event(
        db, "group_members_removed", user.id, "group", group_id,
        f"members={sorted(body.user_ids)} rotation="
        + (f"v{group.key_version}" if fulfilled else "none(pending)"),
        request,
    )
    db.commit()
    return _group_out(db, group, user)
