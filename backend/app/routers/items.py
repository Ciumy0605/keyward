import hashlib

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import TypeAdapter
from sqlalchemy import and_, func, insert, or_, select, update
from sqlalchemy.orm import Session as DbSession, defer

from ..access import (
    descendant_ids,
    get_access,
    has_write,
    is_descendant,
    is_owner,
    item_owner_ids,
    owned_ids,
    root_ancestor,
    user_group_ids,
)
from ..audit import log_event
from ..config import get_settings
from ..database import get_db
from ..deps import get_current_user
from .. import storage
from ..models import (
    ITEM_FOLDER,
    PERM_WRITE,
    ROLE_ADMIN,
    User,
    VaultGroup,
    VaultGroupMember,
    VaultItem,
    VaultItemAssociation,
    VaultItemGroupKey,
    VaultItemKey,
    VaultPendingShare,
    VaultUserKey,
    utcnow,
)
from ..schemas import (
    GroupRecipientOut,
    ItemContentOut,
    ItemCreateRequest,
    ItemDeleteBatchRequest,
    ItemGroupWrap,
    ItemHiddenRequest,
    ItemMoveRequest,
    ItemOut,
    ItemTransferOwnershipRequest,
    ItemUpdateRequest,
    RecipientOut,
    RecipientsOut,
    VaultDeltaOut,
    VaultDeltaRequest,
    VaultSummaryOut,
)
from ..sqlchunk import CHUNK_SIZE, chunks, query_in, write_in

router = APIRouter(prefix="/api/vault/items", tags=["vault-items"])

# Built once: constructing a TypeAdapter compiles a serialiser, and doing that
# per request would cost more than the serialising.
_ITEM_LIST = TypeAdapter(list[ItemOut])
_ITEM = TypeAdapter(ItemOut)
_DELTA = TypeAdapter(VaultDeltaOut)


def _check_content_size(content: str | None) -> None:
    if content is None:
        return
    max_bytes = get_settings().max_content_bytes
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Contenuto troppo grande (max {max_bytes // (1024 * 1024)} MB cifrati).",
        )


def _store_content(item: VaultItem, ciphertext: str | None) -> None:
    """Persist encrypted content either in Azure Blob (if configured) or the DB."""
    if ciphertext is None:
        return
    item.content_size = len(ciphertext)
    if storage.blob_enabled():
        item.content_ciphertext = storage.put_content(item.id, item.version, ciphertext)
        item.content_in_blob = True
    else:
        item.content_ciphertext = ciphertext
        item.content_in_blob = False


def _load_content(item: VaultItem) -> str | None:
    if item.content_ciphertext is None:
        return None
    if item.content_in_blob:
        return storage.get_content(item.content_ciphertext)
    return item.content_ciphertext


def _user_label(db: DbSession, user_id: int | None) -> str | None:
    if user_id is None:
        return None
    u = db.get(User, user_id)
    return (u.display_name or u.email) if u else None




# The four sets below are only ever asked "is this item in you?", and only
# about items the caller can already see. That makes narrowing them to the
# caller's ids pointless work: feeding a few thousand ids back into an IN() had
# the database re-read the key tables in chunks, where one DISTINCT over the
# whole table answers the same question. Measured on a 2500-item vault, the
# four together went from ~94 ms to ~26 ms; verified to return exactly the same
# answers for every user in that vault.
#
# The other way round for a small vault: a technician seeing three items paid
# the same whole-table scans (≈7000 rows, ~70 ms) as an admin seeing them all.
# When the caller's ids fit in a single IN() (`only`), the sets are narrowed to
# them — the answers for those ids are the same by construction, and nothing
# else is ever asked.


def _narrow(stmt, column, only: list[int] | None):
    return stmt if only is None else stmt.where(column.in_(only))


def _shared_ids(db: DbSession, only: list[int] | None = None) -> set[int]:
    """Items that have an explicit (non-auto) key for someone other than the
    owner — i.e. someone was deliberately given access."""
    return set(
        db.execute(
            _narrow(
                select(VaultItemKey.item_id)
                .join(VaultItem, VaultItem.id == VaultItemKey.item_id)
                .where(
                    VaultItemKey.auto == False,  # noqa: E712
                    VaultItemKey.user_id != VaultItem.owner_id,
                ),
                VaultItemKey.item_id,
                only,
            ).distinct()
        ).scalars()
    )


def _group_shared_ids(db: DbSession, only: list[int] | None = None) -> set[int]:
    """Items shared with ANY group — not just the caller's. Sharing with a team
    is what makes an item "condivisa" for everyone who can see it, regardless of
    membership."""
    return set(
        db.execute(
            _narrow(select(VaultItemGroupKey.item_id), VaultItemGroupKey.item_id, only).distinct()
        ).scalars()
    )


def _content_ids(db: DbSession, only: list[int] | None = None) -> set[int]:
    """Which items carry a body, without reading the bodies: the list only needs
    the flag and the ciphertext behind it is megabytes per file."""
    return set(
        db.execute(
            _narrow(
                select(VaultItem.id).where(VaultItem.content_ciphertext.is_not(None)),
                VaultItem.id,
                only,
            )
        ).scalars()
    )


def _other_holder_ids(
    db: DbSession, user: User, group_shared_ids: set[int], only: list[int] | None = None
) -> set[int]:
    """Items some OTHER client still holds a key for — directly or via a group.

    A pending share can only ever be fulfilled by such a client. After a password
    reset the user's own wraps are dropped and turned into pending shares: if
    nobody else holds a key (e.g. a hidden item, which admins have no access to),
    that item is gone for good and must not be advertised as "arriving soon"."""
    holders = set(group_shared_ids)
    holders.update(
        db.execute(
            _narrow(
                select(VaultItemKey.item_id).where(VaultItemKey.user_id != user.id),
                VaultItemKey.item_id,
                only,
            ).distinct()
        ).scalars()
    )
    return holders


def _pending_for_me(db: DbSession, user: User) -> set[int]:
    """Items a pending share is queued on for this user — the only thing that
    actually makes a missing key arrive. Owning an item does not: ownership
    survives losing every key to it, which is how someone ends up owning items
    inside a folder they can no longer open."""
    return set(
        db.execute(
            select(VaultPendingShare.item_id)
            .where(VaultPendingShare.target_user_id == user.id)
            .distinct()
        ).scalars()
    )


def _bulk_labels(db: DbSession, items: list[VaultItem]) -> dict[int, str]:
    """created_by/updated_by display labels for every referenced user, in one
    query per chunk instead of two db.get() per item."""
    ids: set[int] = set()
    for i in items:
        for uid in (i.owner_id, i.created_by_id, i.updated_by_id):
            if uid is not None:
                ids.add(uid)
    labels: dict[int, str] = {}
    for chunk in chunks(list(ids)):
        for uid, display_name, email in (
            db.query(User.id, User.display_name, User.email).filter(User.id.in_(chunk)).all()
        ):
            labels[uid] = display_name or email
    return labels


def _bulk_owner_groups(db: DbSession, items: list[VaultItem]) -> dict[int, VaultGroup]:
    """The groups that own any of these items, by id. Resolving ownership per
    item would put this project's N+1 back into the hot list endpoint."""
    gids = {i.owner_group_id for i in items if i.owner_group_id is not None}
    if not gids:
        return {}
    out: dict[int, VaultGroup] = {}
    for chunk in chunks(list(gids)):
        for g in db.query(VaultGroup).filter(VaultGroup.id.in_(chunk)).all():
            out[g.id] = g
    return out


def _accessible_items(db: DbSession, user: User) -> tuple[list[VaultItem], dict, dict]:
    """Returns (items, direct_keys_by_item, group_wraps_by_item)."""
    my_keys = db.query(VaultItemKey).filter(VaultItemKey.user_id == user.id).all()
    direct = {k.item_id: k for k in my_keys}
    gids = user_group_ids(db, user.id)
    gkeys = (
        db.query(VaultItemGroupKey).filter(VaultItemGroupKey.group_id.in_(gids)).all()
        if gids
        else []
    )
    group_wraps: dict[int, list[VaultItemGroupKey]] = {}
    for gk in gkeys:
        group_wraps.setdefault(gk.item_id, []).append(gk)

    # Correlated subqueries, not id lists: a vault with more than ~2100 items
    # per user would blow SQL Server's parameter cap on an IN() of literals.
    my_key_items = select(VaultItemKey.item_id).where(VaultItemKey.user_id == user.id)
    my_group_items = (
        select(VaultItemGroupKey.item_id).where(VaultItemGroupKey.group_id.in_(gids))
        if gids
        else None
    )
    explicit = or_(
        VaultItem.id.in_(my_key_items),
        *([VaultItem.id.in_(my_group_items)] if my_group_items is not None else []),
    )

    # Ownership the same way every permission check reads it (access.is_owner):
    # once an item belongs to a GROUP, `owner_id` is only a record of who held
    # it last — it is deliberately left in place on transfer. Matching on the
    # bare column listed a whole tree to the person it was taken from, long
    # after their share and their membership were gone: no key, 403 on the
    # content, yet hundreds of rows of metadata in their vault, reported as
    # items forever "waiting for their key".
    mine_alone = and_(VaultItem.owner_id == user.id, VaultItem.owner_group_id.is_(None))
    if user.role == ROLE_ADMIN:
        # Admin sees everything EXCEPT hidden items they neither own nor have
        # an explicit key for.
        criterion = or_(
            VaultItem.hidden == False,  # noqa: E712
            mine_alone,
            explicit,
        )
    else:
        criterion = or_(mine_alone, explicit)
    # content_ciphertext holds whole encrypted files (megabytes each). Nothing
    # here reads it, so loading it would stream the entire vault's payload out
    # of the database on every listing — see _bulk_content_ids for the flag.
    items = (
        db.query(VaultItem)
        .options(defer(VaultItem.content_ciphertext))
        .filter(criterion)
        .all()
    )
    return items, direct, group_wraps


def _my_wraps(db: DbSession, user: User, item_id: int) -> tuple[dict, dict]:
    """`direct` / `group_wraps` for ONE item, shaped as _accessible_items builds
    them for the whole vault. The mutation endpoints return a single item, and
    building the caller's entire vault for it (every item, every key) cost each
    edit as much as a full listing."""
    key = (
        db.query(VaultItemKey)
        .filter(VaultItemKey.item_id == item_id, VaultItemKey.user_id == user.id)
        .first()
    )
    gids = user_group_ids(db, user.id)
    gws = (
        db.query(VaultItemGroupKey)
        .filter(VaultItemGroupKey.item_id == item_id, VaultItemGroupKey.group_id.in_(gids))
        .order_by(VaultItemGroupKey.id)
        .all()
        if gids
        else []
    )
    return ({item_id: key} if key else {}), ({item_id: gws} if gws else {})


def _item_out(
    db: DbSession,
    user: User,
    item: VaultItem,
    direct: dict,
    group_wraps: dict,
    shared_ids: set[int] | None = None,
    labels: dict[int, str] | None = None,
    group_shared_ids: set[int] | None = None,
    other_holder_ids: set[int] | None = None,
    owner_groups: dict[int, VaultGroup] | None = None,
    content_ids: set[int] | None = None,
    pending_for_me: set[int] | None = None,
) -> ItemOut:
    """`shared_ids` / `labels` / `group_shared_ids` / `owner_groups` let a list
    caller precompute in bulk and avoid the per-item queries below (N+1).
    Single-item callers can omit them."""
    key = direct.get(item.id)
    gws = group_wraps.get(item.id, [])
    owner_group = (
        (owner_groups or {}).get(item.owner_group_id)
        or db.get(VaultGroup, item.owner_group_id)
        if item.owner_group_id is not None
        else None
    )
    # Ownership of a group-owned item follows the group's current owner, so the
    # previous one stops being owner here the instant the group changes hands.
    owner_is_group = owner_group is not None
    owner_is_me = (
        owner_group.created_by_id == user.id if owner_is_group else item.owner_id == user.id
    )
    if owner_is_me or (user.role == ROLE_ADMIN and not item.hidden):
        perm = PERM_WRITE
    else:
        perms = ([key.permission] if key else []) + [g.permission for g in gws]
        perm = PERM_WRITE if PERM_WRITE in perms else "read"
    # "shared" = there is an explicit (non-auto) user key or a group key.
    if shared_ids is not None:
        shared = bool(gws) or item.id in shared_ids
    else:
        shared = bool(gws) or (
            db.query(VaultItemKey)
            .filter(
                VaultItemKey.item_id == item.id,
                VaultItemKey.auto == False,  # noqa: E712
                VaultItemKey.user_id != item.owner_id,
            )
            .first()
            is not None
        )
    return ItemOut(
        id=item.id,
        item_type=item.item_type,
        parent_id=item.parent_id,
        owner_id=item.owner_id,
        owner_group_id=item.owner_group_id,
        owner_label=(
            owner_group.name
            if owner_is_group
            else (
                labels.get(item.owner_id)
                if labels is not None
                else _user_label(db, item.owner_id)
            )
        ),
        meta_ciphertext=item.meta_ciphertext,
        has_content=(
            item.id in content_ids
            if content_ids is not None
            else item.content_ciphertext is not None
        ),
        content_size=item.content_size,
        hidden=item.hidden,
        version=item.version,
        permission=perm,
        is_owner=owner_is_me,
        shared=shared,
        # Explicit access granted to this user: a direct non-auto key, or a wrap
        # for one of their groups. Owners and admin auto-access don't count.
        shared_with_me=(not owner_is_me) and (bool(gws) or (key is not None and not key.auto)),
        shared_with_group=(
            item.id in group_shared_ids
            if group_shared_ids is not None
            else db.query(VaultItemGroupKey)
            .filter(VaultItemGroupKey.item_id == item.id)
            .first()
            is not None
        ),
        # Can a missing wrap for us still be restored by someone else's client?
        key_recoverable=(
            item.id in other_holder_ids
            if other_holder_ids is not None
            else db.query(VaultItemKey)
            .filter(VaultItemKey.item_id == item.id, VaultItemKey.user_id != user.id)
            .first()
            is not None
        ),
        restore_pending=(
            item.id in pending_for_me
            if pending_for_me is not None
            else db.query(VaultPendingShare)
            .filter(
                VaultPendingShare.item_id == item.id,
                VaultPendingShare.target_user_id == user.id,
            )
            .first()
            is not None
        ),
        wrapped_key=key.wrapped_key if key else None,
        group_wraps=[ItemGroupWrap(group_id=g.group_id, wrapped_key=g.wrapped_key) for g in gws],
        created_by=(
            labels.get(item.created_by_id or item.owner_id)
            if labels is not None
            else _user_label(db, item.created_by_id or item.owner_id)
        ),
        updated_by=(
            (labels.get(item.updated_by_id) if item.updated_by_id is not None else None)
            if labels is not None
            else _user_label(db, item.updated_by_id)
        ),
        # Same person the label names — the client uses the id to look up their
        # email, so two people called the same thing stay distinguishable.
        created_by_id=item.created_by_id or item.owner_id,
        updated_by_id=item.updated_by_id,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


def _state_token(db: DbSession, user: User) -> str:
    """Short digest of everything that can change what this user's vault list
    contains. Cheap enough to compute on every request: a handful of COUNTs and
    one MAX, no rows fetched — measured at 15 ms against a 2500-item vault, next
    to the ~1 s the listing itself costs.

    Every client polls this every few seconds, so the figures come back in ONE
    round trip (scalar subqueries) instead of six. The raw string below is
    unchanged, so the token is too: a deploy does not make every open client
    reload."""
    my_gids = select(VaultGroupMember.group_id).where(
        VaultGroupMember.user_id == user.id,
        VaultGroupMember.wrapped_group_private_key.isnot(None),
    )
    max_updated, item_count, my_key_count, pending_count, gk_count, gid_count = db.execute(
        select(
            select(func.max(VaultItem.updated_at)).scalar_subquery(),
            select(func.count(VaultItem.id)).scalar_subquery(),
            select(func.count(VaultItemKey.id))
            .where(VaultItemKey.user_id == user.id)
            .scalar_subquery(),
            select(func.count(VaultPendingShare.id)).scalar_subquery(),
            # Same groups as user_group_ids: fulfilled memberships only.
            select(func.count(VaultItemGroupKey.id))
            .where(VaultItemGroupKey.group_id.in_(my_gids))
            .scalar_subquery(),
            select(func.count(VaultGroupMember.id))
            .where(
                VaultGroupMember.user_id == user.id,
                VaultGroupMember.wrapped_group_private_key.isnot(None),
            )
            .scalar_subquery(),
        )
    ).one()
    # The groups themselves, name and key version included. Neither shows up in
    # any count or on any item row, so without this nothing above moves when
    # they change and no open client ever reloads:
    #  - a rotation replaces the group keypair and re-wraps every key it owns.
    #    Members with a tab open went on using the key they already held and
    #    could not open anything wrapped since, told it was "waiting";
    #  - a rename changes the label every item owned by that group is shown
    #    under, and the old name stayed on screen until a manual reload.
    # Every group, not only the caller's: an item owned by a group you are not
    # in still carries that group's name in your vault. It is a handful of short
    # rows — this table is the size of a team, not of a vault.
    # (Losing and regaining a membership is already covered: `gid_count` counts
    # only memberships that carry the key.)
    group_state = ";".join(
        f"{gid}:{name}:{version}"
        for gid, name, version in db.execute(
            select(VaultGroup.id, VaultGroup.name, VaultGroup.key_version).order_by(
                VaultGroup.id
            )
        ).all()
    )
    raw = (
        f"{max_updated}:{item_count}:{my_key_count}:{gk_count}:{pending_count}:"
        f"{gid_count}:{group_state}"
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


@router.get("", response_model=list[ItemOut])
def list_items(
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Light list: encrypted metadata + wrapped keys, never heavy content.

    The `shared` flag and the created/updated labels are precomputed in bulk:
    doing them per item made this endpoint issue ~3 extra queries per row (N+1),
    which dominated the latency of every operation that reloads the vault.

    Even so this is the heaviest response the app produces — several megabytes
    for an admin, re-fetched whenever anything changes. The token that already
    drives /summary polling is served here as an ETag, so a client holding the
    current version revalidates for nothing instead of downloading it again.
    `no-cache` keeps the browser revalidating on every use rather than showing
    a stale vault, and `private` keeps the ciphertext out of shared caches."""
    etag = f'"{_state_token(db, user)}"'
    cache_headers = {"ETag": etag, "Cache-Control": "private, no-cache"}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=cache_headers)
    rows = _listing_rows(db, user)
    # Serialise once, here. Returning the list would have FastAPI validate every
    # row against response_model a second time and walk it through
    # jsonable_encoder before encoding — 76 ms of the response against 5 ms for
    # the models we have already built. The bytes are identical, verified item
    # by item over a full vault.
    return Response(
        content=_ITEM_LIST.dump_json(rows),
        media_type="application/json",
        headers=cache_headers,
    )


@router.post("/delta", response_model=VaultDeltaOut)
def list_items_delta(
    body: VaultDeltaRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """The listing, minus the rows the client already holds unchanged.

    Every write by anyone changes the state token, and every client then
    re-downloaded the whole listing — megabytes for an admin — to pick up one
    row. Here the rows are built exactly as for the full listing; each gets a
    digest of its serialised bytes, and only the rows whose digest the client
    does not already have go out. `order` names every row of the full listing,
    so anything the user no longer reaches (revoked, hidden, deleted, a group
    left) is simply absent from it and the client drops it: no change log, no
    way for a revocation to be missed."""
    token = _state_token(db, user)
    have: dict[int, str] = {}
    for part in body.have.split(","):
        item_id, _, digest = part.partition(":")
        if item_id.isdigit() and len(digest) == 16:
            have[int(item_id)] = digest
    rows, digests = [], []
    order = []
    for row in _listing_rows(db, user):
        order.append(row.id)
        digest = hashlib.blake2b(_ITEM.dump_json(row), digest_size=8).hexdigest()
        if have.get(row.id) != digest:
            rows.append(row)
            digests.append(digest)
    return Response(
        content=_DELTA.dump_json(
            VaultDeltaOut(state_token=token, order=order, rows=rows, digests=digests)
        ),
        media_type="application/json",
        headers={"Cache-Control": "private, no-store"},
    )


def _listing_rows(db: DbSession, user: User) -> list[ItemOut]:
    """Every row of the vault listing for `user`, in listing order."""
    items, direct, group_wraps = _accessible_items(db, user)
    only = [i.id for i in items] if len(items) <= CHUNK_SIZE else None
    shared_ids = _shared_ids(db, only)
    group_shared_ids = _group_shared_ids(db, only)
    other_holder_ids = _other_holder_ids(db, user, group_shared_ids, only)
    labels = _bulk_labels(db, items)
    owner_groups = _bulk_owner_groups(db, items)
    content_ids = _content_ids(db, only)
    pending_for_me = _pending_for_me(db, user)
    return [
        _item_out(
            db, user, i, direct, group_wraps,
            shared_ids=shared_ids, labels=labels, group_shared_ids=group_shared_ids,
            other_holder_ids=other_holder_ids, owner_groups=owner_groups,
            content_ids=content_ids, pending_for_me=pending_for_me,
        )
        for i in items
    ]


@router.get("/summary", response_model=VaultSummaryOut)
def summary(user: User = Depends(get_current_user), db: DbSession = Depends(get_db)):
    """Cheap change indicator for near-realtime polling: clients re-fetch the
    item list only when this token changes. The list serves the same token as
    its ETag, so the two can never disagree about what "unchanged" means."""
    return VaultSummaryOut(state_token=_state_token(db, user))


@router.get("/recipients", response_model=RecipientsOut)
def recipients(
    parent_id: int | None = Query(default=None),
    hidden: bool = Query(default=False),
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Who must receive the item-key of a new item created under `parent_id`:
    everyone with access to the parent folder (inheritance) plus every admin
    (admin auto-access).

    A hidden item gets NEITHER: it is wrapped for its creator and nobody else.
    Inheriting the folder's recipients would hand the key to the very people the
    creator is hiding from, and hand it over for good — a key, once given, cannot
    be taken back. It is also the invariant `hidden-shares` polices: any grant on
    a hidden item that isn't its owner's is reported as a defect to purge."""
    users_map: dict[int, RecipientOut] = {}
    groups_map: dict[int, GroupRecipientOut] = {}

    if parent_id is not None:
        parent = db.get(VaultItem, parent_id)
        if not parent or parent.item_type != ITEM_FOLDER:
            raise HTTPException(status_code=404, detail="Cartella non trovata.")
        if not has_write(db, user, parent):
            raise HTTPException(status_code=403, detail="Permesso di scrittura mancante sulla cartella.")
    # Every public key and group this answer can mention, read up front: one
    # db.get per recipient made each item creation ~25 queries, which an import
    # of a thousand entries pays a thousand times.
    parent_keys = (
        db.query(VaultItemKey).filter(VaultItemKey.item_id == parent_id).all()
        if parent_id is not None and not hidden
        else []
    )
    parent_gkeys = (
        db.query(VaultItemGroupKey).filter(VaultItemGroupKey.item_id == parent_id).all()
        if parent_id is not None and not hidden
        else []
    )
    admins = (
        db.query(User).filter(User.role == ROLE_ADMIN, User.is_active == True).all()  # noqa: E712
        if not hidden
        else []
    )
    root = (
        root_ancestor(db, parent)
        if parent_id is not None and not hidden and parent.item_type == ITEM_FOLDER
        else None
    )
    pk_ids = {k.user_id for k in parent_keys} | {a.id for a in admins} | {user.id}
    if root is not None and root.owner_group_id is None:
        pk_ids.add(root.owner_id)
    pks = {
        k.user_id: k
        for k in query_in(
            sorted(pk_ids),
            lambda c: db.query(VaultUserKey).filter(VaultUserKey.user_id.in_(c)).all(),
        )
    }
    gid_set = {gk.group_id for gk in parent_gkeys}
    if root is not None and root.owner_group_id is not None:
        gid_set.add(root.owner_group_id)
    groups_by_id = {
        g.id: g
        for g in query_in(
            sorted(gid_set),
            lambda c: db.query(VaultGroup).filter(VaultGroup.id.in_(c)).all(),
        )
    }

    if parent_id is not None and not hidden:
        for k in parent_keys:
            pk = pks.get(k.user_id)
            if pk:
                users_map[k.user_id] = RecipientOut(
                    user_id=k.user_id, public_key=pk.public_key,
                    permission=k.permission, is_admin=False,
                )
        for gk in parent_gkeys:
            grp = groups_by_id.get(gk.group_id)
            if grp:
                groups_map[gk.group_id] = GroupRecipientOut(
                    group_id=gk.group_id, public_key=grp.public_key, permission=gk.permission
                )

    # The new item will be OWNED by the root of the tree it is dropped into (see
    # create_item), so the root's owner MUST receive the item-key or they could
    # never decrypt what they own. The parent inheritance above usually already
    # covers them, but an owner reached only through a drifted subtree would be
    # missed — add them explicitly, with write (an owner needs it).
    if root is not None:
        if root.owner_group_id is not None:
            grp = groups_by_id.get(root.owner_group_id)
            if grp:
                groups_map[grp.id] = GroupRecipientOut(
                    group_id=grp.id, public_key=grp.public_key, permission=PERM_WRITE
                )
        else:
            owner = db.get(User, root.owner_id)
            opk = pks.get(root.owner_id)
            if owner and opk:
                users_map[root.owner_id] = RecipientOut(
                    user_id=root.owner_id, public_key=opk.public_key,
                    permission=PERM_WRITE, is_admin=owner.role == ROLE_ADMIN,
                )

    # Admin auto-access: every admin gets the key (write) — skipped for hidden.
    pending_admin_ids: list[int] = []
    if not hidden:
        for adm in admins:
            pk = pks.get(adm.id)
            if pk:
                users_map[adm.id] = RecipientOut(
                    user_id=adm.id, public_key=pk.public_key,
                    permission=PERM_WRITE, is_admin=True,
                )
            else:
                pending_admin_ids.append(adm.id)

    # Creator always wraps for themselves.
    my_pk = pks.get(user.id)
    if my_pk and user.id not in users_map:
        users_map[user.id] = RecipientOut(
            user_id=user.id, public_key=my_pk.public_key,
            permission=PERM_WRITE, is_admin=user.role == ROLE_ADMIN,
        )

    return RecipientsOut(
        users=list(users_map.values()),
        groups=list(groups_map.values()),
        pending_admin_ids=pending_admin_ids,
    )


@router.post("", response_model=ItemOut, status_code=201)
def create_item(
    request: Request,
    body: ItemCreateRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    _check_content_size(body.content_ciphertext)
    if db.get(VaultUserKey, user.id) is None:
        raise HTTPException(status_code=400, detail="Devi prima completare l'enroll del vault.")

    if body.parent_id is not None:
        parent = db.get(VaultItem, body.parent_id)
        if not parent or parent.item_type != ITEM_FOLDER:
            raise HTTPException(status_code=404, detail="Cartella padre non trovata.")
        # Creating a child requires WRITE on the parent, not mere visibility.
        if not has_write(db, user, parent):
            raise HTTPException(status_code=403, detail="Permesso di scrittura mancante sulla cartella.")
        # Inside a hidden folder only hidden items may be created — otherwise the
        # client would have wrapped the key for admins (defeating the hiding).
        if parent.hidden and not body.hidden:
            raise HTTPException(
                status_code=400,
                detail="In una cartella nascosta puoi creare solo elementi nascosti.",
            )

    if not any(k.user_id == user.id for k in body.keys):
        raise HTTPException(status_code=400, detail="La chiave dell'item deve essere wrappata anche per il creatore.")

    # Hiding means private, so a hidden item is born with exactly one key: its
    # creator's. `recipients` already withholds everyone else, but the grants
    # arrive from the client and the rule is a security one — enforce it here
    # rather than trust the caller to have asked the right question.
    if body.hidden and (
        any(k.user_id != user.id for k in body.keys) or body.group_keys
    ):
        raise HTTPException(
            status_code=400,
            detail="Un elemento nascosto può essere cifrato solo per il suo creatore.",
        )

    admin_ids = {
        r[0]
        for r in db.query(User.id).filter(User.role == ROLE_ADMIN, User.is_active == True).all()  # noqa: E712
    }

    # Ownership follows the ROOT of the tree, not whoever adds the item: a file
    # dropped into (or imported under) a shared folder belongs to that folder's
    # owner — a user or a group. The creator keeps their own key (they have write
    # on the parent) but is no longer the owner; created_by_id still records who
    # made it. Hidden items are exempt: private to their creator by definition,
    # they stay owned by and wrapped for that one person.
    owner_id = user.id
    owner_group_id: int | None = None
    if body.parent_id is not None and not body.hidden:
        root = root_ancestor(db, parent)
        owner_group_id = root.owner_group_id
        owner_id = root.owner_id
        # Zero-knowledge: the server cannot wrap, so the client must already have
        # wrapped the item-key for the new owner (recipients hands it exactly that
        # wrap). Refuse rather than create an item its owner cannot decrypt.
        if owner_group_id is not None:
            if not any(g.group_id == owner_group_id for g in body.group_keys):
                raise HTTPException(
                    status_code=400,
                    detail="La chiave dell'item deve essere wrappata per il gruppo proprietario della cartella.",
                )
        elif owner_id != user.id and not any(k.user_id == owner_id for k in body.keys):
            raise HTTPException(
                status_code=400,
                detail="La chiave dell'item deve essere wrappata per il proprietario della cartella.",
            )

    # Who may hold a key is the owner's call (share_batch: owner or admin). A
    # writer who is not the owner may wrap the new item only for those the folder
    # already reaches — what /recipients hands out — never for people or teams of
    # their own choosing. And the creator's own key must not outlive the grant
    # that let them write here: write reached through a group stays carried by
    # that group's key, so it ends when the group grant ends; an admin's key
    # reached through the role is auto (purged on demotion).
    creator_perm: str | None = PERM_WRITE
    creator_auto = False
    my_gids: set[int] = set()
    if body.parent_id is not None and not body.hidden and not is_owner(db, user, root):
        parent_keys = db.query(VaultItemKey).filter(VaultItemKey.item_id == parent.id).all()
        mine = next((k for k in parent_keys if k.user_id == user.id), None)
        if user.role == ROLE_ADMIN:
            creator_auto = mine is None or mine.auto
        else:
            rank = {"read": 0, PERM_WRITE: 1}
            allowed_users = {k.user_id: k.permission for k in parent_keys}
            allowed_users.update({a: PERM_WRITE for a in admin_ids})
            if owner_group_id is None:
                allowed_users[owner_id] = PERM_WRITE
            allowed_groups = {
                g.group_id: g.permission
                for g in db.query(VaultItemGroupKey).filter(VaultItemGroupKey.item_id == parent.id).all()
            }
            if owner_group_id is not None:
                allowed_groups[owner_group_id] = PERM_WRITE

            def _beyond(target_id: int, permission: str, allowed: dict[int, str]) -> bool:
                have = allowed.get(target_id)
                return have is None or rank.get(permission, 9) > rank[have]

            if any(_beyond(k.user_id, k.permission, allowed_users) for k in body.keys if k.user_id != user.id) or any(
                _beyond(g.group_id, g.permission, allowed_groups) for g in body.group_keys
            ):
                raise HTTPException(
                    status_code=403,
                    detail="Solo il proprietario o un amministratore possono dare accesso ad altri.",
                )
            creator_perm = mine.permission if mine else None
            if creator_perm is None:
                my_gids = set(user_group_ids(db, user.id)) & {g.group_id for g in body.group_keys}
                if not my_gids:
                    raise HTTPException(
                        status_code=400,
                        detail="La chiave dell'item deve essere wrappata per il gruppo tramite cui scrivi nella cartella.",
                    )

    item = VaultItem(
        item_type=body.item_type,
        parent_id=body.parent_id,
        owner_id=owner_id,
        owner_group_id=owner_group_id,
        meta_ciphertext=body.meta_ciphertext,
        hidden=body.hidden,
        created_by_id=user.id,
        updated_by_id=user.id,
    )
    db.add(item)
    db.flush()
    _store_content(item, body.content_ciphertext)

    enrolled = {
        r[0]
        for r in query_in(
            sorted({g.user_id for g in body.keys}),
            lambda c: db.query(VaultUserKey.user_id).filter(VaultUserKey.user_id.in_(c)).all(),
        )
    }
    seen_users: set[int] = set()
    for grant in body.keys:
        if grant.user_id in seen_users:
            continue
        if grant.user_id not in enrolled:
            continue  # cannot wrap for a non-enrolled user
        seen_users.add(grant.user_id)
        permission = grant.permission
        if grant.user_id == user.id:
            if creator_perm is None:
                continue  # group-derived write: the group's key is the creator's access
            if creator_perm != PERM_WRITE:
                permission = creator_perm
        # A key wrapped for an admin counts as auto-access provenance (purged if
        # that admin is later demoted) — the creating admin too, when the role is
        # what let them write here — unless that admin is the item's own (user)
        # owner, whose key is a real grant and must survive a demotion.
        is_auto = (
            grant.user_id in admin_ids
            and (grant.user_id != user.id or creator_auto)
            and not (owner_group_id is None and grant.user_id == owner_id)
        )
        db.add(
            VaultItemKey(
                item_id=item.id, user_id=grant.user_id,
                wrapped_key=grant.wrapped_key, permission=permission,
                auto=is_auto,
            )
        )
    for ggrant in body.group_keys:
        db.add(
            VaultItemGroupKey(
                item_id=item.id, group_id=ggrant.group_id,
                wrapped_key=ggrant.wrapped_key, permission=ggrant.permission,
            )
        )

    # Server-side guarantee of admin auto-access: any admin not covered by a
    # wrapped key gets a pending share — skipped entirely for hidden items.
    if not body.hidden:
        for adm_id in admin_ids:
            if adm_id not in seen_users and adm_id != user.id:
                db.add(
                    VaultPendingShare(
                        item_id=item.id, target_user_id=adm_id,
                        permission=PERM_WRITE, created_by_id=user.id, auto=True,
                    )
                )

    log_event(db, "item_created", user.id, "item", item.id,
              f"type={body.item_type} hidden={body.hidden}", request)
    db.commit()

    key = db.query(VaultItemKey).filter(
        VaultItemKey.item_id == item.id, VaultItemKey.user_id == user.id
    ).first()
    gws = [g for g in body.group_keys if g.group_id in my_gids]
    return _item_out(db, user, item, {item.id: key} if key else {}, {item.id: gws} if gws else {})


@router.get("/{item_id}/content", response_model=ItemContentOut)
def get_content(
    item_id: int,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if get_access(db, user, item) is None:
        raise HTTPException(status_code=403, detail="Accesso negato.")
    return ItemContentOut(id=item.id, content_ciphertext=_load_content(item), version=item.version)


@router.patch("/{item_id}", response_model=ItemOut)
def update_item(
    item_id: int,
    body: ItemUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    _check_content_size(body.content_ciphertext)
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if not has_write(db, user, item):
        raise HTTPException(status_code=403, detail="Permesso di scrittura mancante.")
    # Check and bump in one statement: a read-then-`+= 1` let two saves holding
    # the same version both pass, and the second silently overwrote the first.
    # The row lock this takes holds a concurrent save until we commit, and that
    # one then finds the version moved and matches nothing.
    bump = update(VaultItem).where(VaultItem.id == item.id).values(version=VaultItem.version + 1)
    if body.version is not None:
        bump = bump.where(VaultItem.version == body.version)
    if not db.execute(bump.execution_options(synchronize_session=False)).rowcount:
        raise HTTPException(
            status_code=409,
            detail="Questo elemento è stato modificato nel frattempo (da un altro utente o da un'altra scheda).",
        )
    db.refresh(item, ["version"])
    if body.meta_ciphertext is not None:
        item.meta_ciphertext = body.meta_ciphertext
    item.updated_by_id = user.id
    if body.content_ciphertext is not None:
        _store_content(item, body.content_ciphertext)
    log_event(db, "item_updated", user.id, "item", item.id, request=request)
    db.commit()

    direct, gw = _my_wraps(db, user, item.id)
    return _item_out(db, user, item, direct, gw)


@router.post("/{item_id}/transfer-ownership", response_model=ItemOut)
def transfer_ownership(
    item_id: int,
    body: ItemTransferOwnershipRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Hand an item over to another user or to a group, so it never stays stuck
    with an owner who left. Allowed to an admin and to the current owner (which,
    for a group-owned item, means the group's owner).

    The server cannot wrap anything (zero-knowledge), so the caller's client must
    have granted the new owner access FIRST — via the normal share endpoints.
    This checks that grant exists for every item it touches and refuses
    otherwise: an owner who cannot decrypt what they own is exactly the dead end
    this endpoint is here to prevent.
    """
    if (body.new_owner_user_id is None) == (body.new_owner_group_id is None):
        raise HTTPException(
            status_code=400, detail="Specificare esattamente uno tra utente e gruppo."
        )
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if user.role != ROLE_ADMIN and not is_owner(db, user, item):
        raise HTTPException(
            status_code=403,
            detail="Solo il proprietario o un admin possono cambiare il proprietario.",
        )

    # The subtree inherits the new owner. Handing a parent over and leaving a
    # child behind produced exactly the split the caller was trying to undo — a
    # folder owned by the group with a subfolder still owned by whoever made it.
    #
    # Two things never come along:
    #  - hidden items: hiding means private, and a new owner is not that;
    #  - items the caller cannot hand over. An admin reaches everything, but a
    #    plain owner can only give away what is theirs — someone else's item
    #    parked in their folder stays with its owner.
    ids = [item_id]
    if body.cascade:
        sub = descendant_ids(db, item_id)
        if sub:
            visible = query_in(
                sub,
                lambda c: db.query(VaultItem.id)
                .filter(VaultItem.id.in_(c), VaultItem.hidden == False)  # noqa: E712
                .all(),
            )
            if user.role == ROLE_ADMIN:
                ids += [i.id for i in visible]
            else:
                mine = owned_ids(db, user, [i.id for i in visible])
                ids += [i.id for i in visible if i.id in mine]
    # Never the ciphertext: nothing here reads it, and a tree with a few dozen
    # files is tens of megabytes of it.
    tree = query_in(
        ids,
        lambda c: db.query(VaultItem)
        .options(defer(VaultItem.content_ciphertext))
        .filter(VaultItem.id.in_(c))
        .all(),
    )

    if body.new_owner_user_id is not None:
        target = db.get(User, body.new_owner_user_id)
        if not target or not target.is_active:
            raise HTTPException(status_code=404, detail="Utente destinatario non trovato.")
        # "Already the owner" has to look at the whole tree, not just the root:
        # re-running a transfer is how you repair a subtree that drifted, and
        # judging it by the root alone would refuse exactly that.
        if all(i.owner_id == target.id and i.owner_group_id is None for i in tree):
            raise HTTPException(status_code=400, detail="È già il proprietario di tutto l'albero.")
        # A hidden item is excluded from every share by design, so nobody else
        # can ever hold its key: handing it over would destroy it.
        if any(i.hidden for i in tree):
            raise HTTPException(
                status_code=400,
                detail="Un elemento nascosto non può cambiare proprietario: rendilo prima visibile.",
            )
        held = {
            r[0]
            for r in query_in(
                ids,
                lambda c: db.query(VaultItemKey.item_id)
                .filter(VaultItemKey.item_id.in_(c), VaultItemKey.user_id == target.id)
                .all(),
            )
        } | {
            r[0]
            for r in query_in(
                ids,
                lambda c: db.query(VaultPendingShare.item_id)
                .filter(
                    VaultPendingShare.item_id.in_(c),
                    VaultPendingShare.target_user_id == target.id,
                )
                .all(),
            )
        }
        if set(ids) - held:
            raise HTTPException(
                status_code=400,
                detail="Condividi prima gli elementi con il nuovo proprietario.",
            )
        # An owner needs write, not the read-only grant an old share may have left.
        write_in(
            ids,
            lambda c: db.query(VaultItemKey)
            .filter(VaultItemKey.item_id.in_(c), VaultItemKey.user_id == target.id)
            .update({VaultItemKey.permission: PERM_WRITE, VaultItemKey.auto: False},
                    synchronize_session=False),
        )
        write_in(
            ids,
            lambda c: db.query(VaultPendingShare)
            .filter(
                VaultPendingShare.item_id.in_(c),
                VaultPendingShare.target_user_id == target.id,
            )
            .update({VaultPendingShare.permission: PERM_WRITE, VaultPendingShare.auto: False},
                    synchronize_session=False),
        )
        new_owner_id, new_group_id = target.id, None
        detail = f"new_owner_user={target.id}"
    else:
        group = db.get(VaultGroup, body.new_owner_group_id)
        if not group:
            raise HTTPException(status_code=404, detail="Gruppo non trovato.")
        if group.created_by_id is None:
            raise HTTPException(
                status_code=400,
                detail="Il gruppo non ha un proprietario: assegnalo prima.",
            )
        # Same reasoning as above: judged on the whole tree, so re-running the
        # transfer can pull a drifted subfolder back in line.
        if all(i.owner_group_id == group.id for i in tree):
            raise HTTPException(status_code=400, detail="È già il proprietario di tutto l'albero.")
        if any(i.hidden for i in tree):
            raise HTTPException(
                status_code=400,
                detail="Un elemento nascosto non può essere condiviso con un gruppo: rendilo prima visibile.",
            )
        wrapped = {
            r[0]
            for r in query_in(
                ids,
                lambda c: db.query(VaultItemGroupKey.item_id)
                .filter(
                    VaultItemGroupKey.item_id.in_(c),
                    VaultItemGroupKey.group_id == group.id,
                )
                .all(),
            )
        }
        if set(ids) - wrapped:
            raise HTTPException(
                status_code=400, detail="Condividi prima gli elementi con il gruppo."
            )
        write_in(
            ids,
            lambda c: db.query(VaultItemGroupKey)
            .filter(VaultItemGroupKey.item_id.in_(c), VaultItemGroupKey.group_id == group.id)
            .update({VaultItemGroupKey.permission: PERM_WRITE}, synchronize_session=False),
        )
        # owner_id keeps recording who held it last; owner_group_id is what counts.
        new_owner_id, new_group_id = item.owner_id, group.id
        detail = f"new_owner_group={group.id}"

    previous_owner_ids = {i.owner_id for i in tree if i.owner_group_id is None}
    previous_group_ids = {
        i.owner_group_id for i in tree if i.owner_group_id not in (None, new_group_id)
    }
    for it in tree:
        it.owner_id = new_owner_id if new_group_id is None else it.owner_id
        it.owner_group_id = new_group_id
        it.version += 1
        it.updated_by_id = user.id

    if not body.keep_old_access:
        # The previous owner keeps no standing key. Admins are the exception:
        # their access is a role, restored by reconcile the moment it is dropped,
        # so removing it here would only churn.
        for old_id in previous_owner_ids:
            # Only when handing over to a PERSON does "the new owner" mean
            # anything here. On a transfer to a group `new_owner_id` is just the
            # previous owner carried over as a record of who held it last, so
            # this test matched them every time and their key was never revoked
            # — "don't keep access" quietly did nothing.
            if new_group_id is None and old_id == new_owner_id:
                continue
            old = db.get(User, old_id)
            if old is None or old.role == ROLE_ADMIN:
                continue
            write_in(
                ids,
                lambda c, uid=old_id: db.query(VaultItemKey)
                .filter(VaultItemKey.item_id.in_(c), VaultItemKey.user_id == uid)
                .delete(synchronize_session=False),
            )
            write_in(
                ids,
                lambda c, uid=old_id: db.query(VaultPendingShare)
                .filter(
                    VaultPendingShare.item_id.in_(c),
                    VaultPendingShare.target_user_id == uid,
                )
                .delete(synchronize_session=False),
            )
        # A group that owned the item keeps no key either: otherwise every member
        # would silently retain access to something the group no longer owns.
        for old_gid in previous_group_ids:
            write_in(
                ids,
                lambda c, gid=old_gid: db.query(VaultItemGroupKey)
                .filter(VaultItemGroupKey.item_id.in_(c), VaultItemGroupKey.group_id == gid)
                .delete(synchronize_session=False),
            )

    log_event(
        db, "item_ownership_transferred", user.id, "item", item.id,
        f"{detail} tree={len(ids)} keep_old={body.keep_old_access}", request,
    )
    db.commit()
    direct, gw = _my_wraps(db, user, item.id)
    return _item_out(db, user, item, direct, gw)


@router.post("/{item_id}/move", response_model=ItemOut)
def move_item(
    item_id: int,
    body: ItemMoveRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if not has_write(db, user, item):
        raise HTTPException(status_code=403, detail="Permesso di scrittura mancante.")
    if body.new_parent_id is not None:
        new_parent = db.get(VaultItem, body.new_parent_id)
        if not new_parent or new_parent.item_type != ITEM_FOLDER:
            raise HTTPException(status_code=404, detail="Cartella destinazione non trovata.")
        if not has_write(db, user, new_parent):
            raise HTTPException(status_code=403, detail="Permesso di scrittura mancante sulla destinazione.")
        # Only hidden items may be moved into a hidden folder (a visible item
        # would still be reachable by admins via its own keys).
        if new_parent.hidden and not item.hidden:
            raise HTTPException(
                status_code=400,
                detail="In una cartella nascosta puoi spostare solo elementi nascosti.",
            )
        # Anti-cycle: cannot move a folder inside itself or a descendant.
        if item.item_type == ITEM_FOLDER and is_descendant(db, body.new_parent_id, item.id):
            raise HTTPException(status_code=400, detail="Impossibile spostare una cartella dentro se stessa o una sua sottocartella.")
    item.parent_id = body.new_parent_id
    item.version += 1
    item.updated_by_id = user.id
    log_event(db, "item_moved", user.id, "item", item.id, request=request)
    db.commit()
    direct, gw = _my_wraps(db, user, item.id)
    return _item_out(db, user, item, direct, gw)


@router.post("/{item_id}/hidden", response_model=ItemOut)
def set_hidden(
    item_id: int,
    body: ItemHiddenRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Toggle an item's hidden flag, cascading to its whole subtree. Owner-only:
    an admin must not be able to reveal (or re-hide) another user's item, and the
    cascade only touches items this user owns — someone else's item living inside
    my folder is not mine to reveal or hide.

    Hiding means private again, so it revokes EVERY grant on the items it hides:
    the admins' role-based access, the explicit user shares and the group shares
    alike. Revoking only the role-based ones (as this did until now) left a
    hidden folder readable by whoever it had been shared with before — the share
    outlived the hiding that was supposed to undo it. Un-hiding does NOT bring
    those shares back; it only re-grants admin auto access via pending shares,
    fulfilled by the owner's client on its next load."""
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if not is_owner(db, user, item):
        raise HTTPException(status_code=403, detail="Solo il proprietario può cambiare la visibilità.")

    ids = [item_id] + descendant_ids(db, item_id)
    mine = owned_ids(db, user, ids)
    mine_items = query_in(
        list(mine) or [-1],
        lambda c: db.query(VaultItem)
        .options(defer(VaultItem.content_ciphertext))
        .filter(VaultItem.id.in_(c))
        .all(),
    )

    # A group-owned item holds its owner's key in the group wrap: revoking it —
    # which hiding now does — would leave the item unreadable by the very group
    # that owns it.
    if body.hidden and any(i.owner_group_id is not None for i in mine_items):
        raise HTTPException(
            status_code=400,
            detail=(
                "Un elemento di proprietà di un gruppo non può essere nascosto: "
                "nascondere revoca ogni condivisione, inclusa la chiave del gruppo "
                "che lo possiede. Trasferisci prima la proprietà a un utente."
            ),
        )

    # Cascade: hiding a folder hides everything inside it, revealing it reveals
    # everything inside — the folder and its contents share one visibility.
    for it in mine_items:
        it.hidden = body.hidden
        it.version += 1
        it.updated_by_id = user.id
    if body.hidden:
        # Scoped to the items actually being hidden (mine), never the whole
        # subtree: someone else's item in my folder keeps its own shares.
        target_ids = list(mine) or [-1]
        revoked = write_in(
            target_ids,
            lambda c: db.query(VaultItemKey)
            .filter(
                VaultItemKey.item_id.in_(c),
                VaultItemKey.user_id != user.id,  # never the owner's own key
            )
            .delete(synchronize_session=False),
        )
        revoked += write_in(
            target_ids,
            lambda c: db.query(VaultItemGroupKey)
            .filter(VaultItemGroupKey.item_id.in_(c))
            .delete(synchronize_session=False),
        )
        revoked += write_in(
            target_ids,
            lambda c: db.query(VaultPendingShare)
            .filter(VaultPendingShare.item_id.in_(c))
            .delete(synchronize_session=False),
        )
        if revoked:
            log_event(db, "item_shares_revoked_by_hiding", user.id, "item", item.id,
                      f"n={revoked} tree={len(target_ids)}", request)
    else:
        # Un-hiding: restore admin auto-access. Create pending shares for every
        # active admin so the item reaches them (the owner's client — which
        # holds the keys — fulfills them on its next load).
        admin_ids = [
            r[0]
            for r in db.query(User.id)
            .filter(User.role == ROLE_ADMIN, User.is_active == True)  # noqa: E712
            .all()
        ]
        # Entities (not columns) on purpose: the items just revealed are only
        # changed in this session, and `it.hidden` must read their new value.
        tree = query_in(
            ids,
            lambda c: db.query(VaultItem)
            .options(defer(VaultItem.content_ciphertext))
            .filter(VaultItem.id.in_(c))
            .all(),
        )
        # Who owns each item is the same for every admin: worked out once, not
        # once per admin with the whole tree (ciphertext included) reloaded.
        owner_of = item_owner_ids(db, tree)
        covered: set[tuple[int, int]] = set()
        if admin_ids:
            covered = {
                (r[0], r[1])
                for r in query_in(
                    ids,
                    lambda c: db.query(VaultItemKey.item_id, VaultItemKey.user_id)
                    .filter(VaultItemKey.user_id.in_(admin_ids), VaultItemKey.item_id.in_(c))
                    .all(),
                )
            }
            covered |= {
                (r[0], r[1])
                for r in query_in(
                    ids,
                    lambda c: db.query(VaultPendingShare.item_id, VaultPendingShare.target_user_id)
                    .filter(
                        VaultPendingShare.target_user_id.in_(admin_ids),
                        VaultPendingShare.item_id.in_(c),
                    )
                    .all(),
                )
            }
        now = utcnow()
        rows = [
            dict(
                item_id=it.id, target_user_id=admin_id, permission=PERM_WRITE,
                created_by_id=user.id, auto=True, created_at=now,
            )
            for admin_id in admin_ids
            for it in tree
            if not (it.hidden or owner_of[it.id] == admin_id or (it.id, admin_id) in covered)
        ]
        if rows:
            # One executemany, no RETURNING: a 2000-item tree and 8 admins is
            # ~16k rows, which went out as one ORM insert each.
            db.execute(insert(VaultPendingShare), rows)
    log_event(
        db, "item_hidden_changed", user.id, "item", item.id,
        f"hidden={body.hidden} tree={len(ids)}", request,
    )
    db.commit()
    direct, gw = _my_wraps(db, user, item.id)
    return _item_out(db, user, item, direct, gw)


def _undeletable_ids(db: DbSession, user: User, items: list[VaultItem]) -> list[int]:
    """Quali fra `items` il chiamante NON può cancellare.

    Il permesso di scrittura veniva verificato solo sulla radice, e poi si
    cancellava tutto il sottoalbero. Un item può appartenere a qualcun altro pur
    trovandosi dentro una cartella nostra — `move_item` non cambia il
    proprietario, e un elemento NASCOSTO creato lì dentro resta per definizione
    privato di chi l'ha fatto — quindi cancellare la cartella distruggeva roba
    su cui non si aveva nessun diritto, chiavi comprese e senza ritorno.

    Stessa semantica di `get_access`, calcolata in blocco invece che con una
    chiamata per item: un sottoalbero di qualche migliaio di elementi altrimenti
    diventa qualche migliaio di query.
    """
    ids = [i.id for i in items]
    if not ids:
        return []
    allowed = owned_ids(db, user, ids)  # il proprietario ha sempre write

    if user.role == ROLE_ADMIN:
        # L'admin arriva ovunque TRANNE che sugli elementi nascosti che non
        # possiede: è la stessa eccezione di get_access, e qui è il caso che
        # conta davvero — un item privato dentro una cartella condivisa.
        return [i.id for i in items if i.hidden and i.id not in allowed]

    allowed |= {
        k.item_id
        for k in query_in(
            ids,
            lambda c: db.query(VaultItemKey)
            .filter(
                VaultItemKey.user_id == user.id,
                VaultItemKey.item_id.in_(c),
                VaultItemKey.permission == PERM_WRITE,
            )
            .all(),
        )
    }
    gids = user_group_ids(db, user.id)
    if gids:
        allowed |= {
            g.item_id
            for g in query_in(
                ids,
                lambda c: db.query(VaultItemGroupKey)
                .filter(
                    VaultItemGroupKey.item_id.in_(c),
                    VaultItemGroupKey.group_id.in_(gids),
                    VaultItemGroupKey.permission == PERM_WRITE,
                )
                .all(),
            )
        }
    return [i for i in ids if i not in allowed]


def _delete_subtree_ids(db: DbSession, user: User, root: VaultItem) -> list[int]:
    """Gli id da cancellare per `root`, o un 403 se il sottoalbero contiene
    qualcosa che non è del chiamante.

    Si rifiuta invece di cancellare parzialmente: togliere il genitore e
    lasciare i figli romperebbe la foreign key su `parent_id`, e spostarli
    altrove riorganizzerebbe in silenzio il vault di un'altra persona. Meglio
    dire che c'è di mezzo roba altrui e lasciare decidere.
    """
    ids = descendant_ids(db, root.id) + [root.id]
    items = query_in(
        ids,
        lambda c: db.query(VaultItem)
        .options(defer(VaultItem.content_ciphertext))
        .filter(VaultItem.id.in_(c))
        .all(),
    )
    blocked = _undeletable_ids(db, user, items)
    if blocked:
        raise HTTPException(
            status_code=403,
            detail=(
                f"La cartella contiene {len(blocked)} elementi di altri utenti: "
                "spostali o fatteli condividere in scrittura prima di eliminarla."
            ),
        )
    return ids


def _delete_item_rows(db: DbSession, ids: list[int]) -> None:
    if not ids:
        return
    write_in(ids, lambda c: db.query(VaultItemKey)
             .filter(VaultItemKey.item_id.in_(c)).delete(synchronize_session=False))
    write_in(ids, lambda c: db.query(VaultItemGroupKey)
             .filter(VaultItemGroupKey.item_id.in_(c)).delete(synchronize_session=False))
    write_in(ids, lambda c: db.query(VaultPendingShare)
             .filter(VaultPendingShare.item_id.in_(c)).delete(synchronize_session=False))
    # This one binds the chunk twice (1800 parameters), still inside the cap.
    write_in(
        ids,
        lambda c: db.query(VaultItemAssociation)
        .filter(
            or_(
                VaultItemAssociation.file_item_id.in_(c),
                VaultItemAssociation.credential_item_id.in_(c),
            )
        )
        .delete(synchronize_session=False),
    )
    # Delete deepest-first (leaves before parents): the self-referencing FK is
    # enforced by SQL Server (SQLite silently wasn't). Depth is computed within
    # the fetched set, and the per-delete flush preserves the order in SQL.
    items_by_id = {
        i.id: i
        for i in query_in(
            ids,
            lambda c: db.query(VaultItem)
            .options(defer(VaultItem.content_ciphertext))
            .filter(VaultItem.id.in_(c))
            .all(),
        )
    }

    def _depth(item_id: int) -> int:
        d = 0
        current = items_by_id.get(item_id)
        while current is not None and current.parent_id in items_by_id:
            d += 1
            current = items_by_id[current.parent_id]
        return d

    for item in sorted(items_by_id.values(), key=lambda it: _depth(it.id), reverse=True):
        if item.content_in_blob:
            storage.delete_prefix(item.id)
        db.delete(item)
        db.flush()


@router.delete("/{item_id}")
def delete_item(
    item_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    # Delete requires ownership or WRITE — sulla radice E su tutto ciò che la
    # cascata porterebbe via con sé (vedi _delete_subtree_ids).
    if not has_write(db, user, item):
        raise HTTPException(status_code=403, detail="Permesso mancante per eliminare.")
    ids = _delete_subtree_ids(db, user, item)
    _delete_item_rows(db, ids)
    log_event(db, "item_deleted", user.id, "item", item_id, f"cascade={len(ids)}", request)
    db.commit()
    return {"ok": True, "deleted": len(ids)}


@router.post("/{item_id}/delete-keep-children")
def delete_folder_keep_children(
    item_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Delete only a folder, moving its direct children up to the folder's own
    parent instead of cascading. Nothing inside is lost."""
    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item non trovato.")
    if item.item_type != ITEM_FOLDER:
        raise HTTPException(status_code=400, detail="Solo le cartelle possono essere svuotate così.")
    if not has_write(db, user, item):
        raise HTTPException(status_code=403, detail="Permesso mancante per eliminare.")
    # A visible child would escape a hidden parent into a non-hidden location and
    # become reachable again — block to preserve the hiding guarantee.
    if item.hidden:
        raise HTTPException(
            status_code=400,
            detail="Una cartella nascosta va eliminata per intero (il contenuto non può uscire allo scoperto).",
        )
    children = db.query(VaultItem).filter(VaultItem.parent_id == item.id).all()
    for child in children:
        child.parent_id = item.parent_id
        child.updated_by_id = user.id
    db.flush()
    _delete_item_rows(db, [item.id])
    log_event(db, "folder_deleted_keep_children", user.id, "item", item_id,
              f"reparented={len(children)}", request)
    db.commit()
    return {"ok": True, "reparented": len(children)}


@router.post("/delete-batch")
def delete_batch(
    request: Request,
    body: ItemDeleteBatchRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    ids = body.ids
    deleted = 0
    # Le radici che si fermano perché il loro sottoalbero contiene item di
    # altri: il batch salta e va avanti (come già faceva per la radice senza
    # permesso), ma il conteggio torna al chiamante, altrimenti sparirebbero in
    # silenzio elementi che l'utente credeva di aver cancellato.
    blocked = 0
    for item_id in ids:
        item = db.get(VaultItem, item_id)
        if not item or not has_write(db, user, item):
            continue
        try:
            all_ids = _delete_subtree_ids(db, user, item)
        except HTTPException:
            blocked += 1
            continue
        _delete_item_rows(db, all_ids)
        deleted += len(all_ids)
    log_event(db, "items_deleted_batch", user.id, "item", None,
              f"count={deleted} blocked={blocked}", request)
    db.commit()
    return {"ok": True, "deleted": deleted, "blocked": blocked}
