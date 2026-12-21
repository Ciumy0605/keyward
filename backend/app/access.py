"""Server-side access resolution. The frontend hides buttons for UX, but every
permission decision is enforced here regardless of what the client sends."""
from sqlalchemy.orm import Session as DbSession

from .models import (
    PERM_WRITE,
    ROLE_ADMIN,
    User,
    VaultGroup,
    VaultGroupMember,
    VaultItem,
    VaultItemGroupKey,
    VaultItemKey,
)
from .sqlchunk import query_in


def user_group_ids(db: DbSession, user_id: int) -> list[int]:
    """Groups where the user is a *fulfilled* member (has the wrapped group key).
    Pending members have no crypto access, so they get no permissions either."""
    rows = (
        db.query(VaultGroupMember.group_id)
        .filter(
            VaultGroupMember.user_id == user_id,
            VaultGroupMember.wrapped_group_private_key.isnot(None),
        )
        .all()
    )
    return [r[0] for r in rows]


def group_owner_id(db: DbSession, group_id: int) -> int | None:
    """The user who currently owns a group. Read live on every check: that is
    what makes a group hand-over shift the rights on everything the group owns
    without touching a single item row."""
    group = db.get(VaultGroup, group_id)
    return group.created_by_id if group else None


def is_owner(db: DbSession, user: User, item: VaultItem) -> bool:
    """Does `user` hold ownership rights on `item` (share, transfer, hide,
    delete)? For a group-owned item that is the group's current owner and nobody
    else: the previous owner loses these rights the moment the group changes
    hands. Plain members get whatever the group's item-key grants them, but
    never ownership.

    Being an admin is NOT ownership — admins get their reach from get_access.
    """
    if item.owner_group_id is not None:
        return group_owner_id(db, item.owner_group_id) == user.id
    return item.owner_id == user.id


def group_owners(db: DbSession, group_ids) -> dict[int, int | None]:
    """group_owner_id for several groups in one query."""
    gids = sorted({g for g in group_ids if g is not None})
    return {
        gid: owner
        for gid, owner in query_in(
            gids,
            lambda c: db.query(VaultGroup.id, VaultGroup.created_by_id)
            .filter(VaultGroup.id.in_(c))
            .all(),
        )
    }


def item_owner_ids(db: DbSession, items) -> dict[int, int | None]:
    """The user holding ownership rights on each item (is_owner's answer), by
    item id. `items` need only id, owner_id and owner_group_id."""
    owners = group_owners(db, (i.owner_group_id for i in items))
    return {
        i.id: owners.get(i.owner_group_id) if i.owner_group_id is not None else i.owner_id
        for i in items
    }


def owned_ids(db: DbSession, user: User, item_ids: list[int]) -> set[int]:
    """Which of `item_ids` the user owns. Batched: one query for the items, one
    for the referenced groups, instead of is_owner() per item.

    Only the ownership columns are read: loading whole rows dragged every file's
    ciphertext along (≈50 MB for a 2000-item folder with a few dozen files)."""
    if not item_ids:
        return set()
    items = query_in(
        item_ids,
        lambda c: db.query(VaultItem.id, VaultItem.owner_id, VaultItem.owner_group_id)
        .filter(VaultItem.id.in_(c))
        .all(),
    )
    return {iid for iid, owner in item_owner_ids(db, items).items() if owner == user.id}


def accessible_ids(db: DbSession, user: User, items) -> set[int]:
    """Which of `items` the user can at least read: get_access(...) is not None,
    computed in bulk. `items` need id, owner_id, owner_group_id and hidden."""
    if not items:
        return set()
    owners = item_owner_ids(db, items)
    out = {i.id for i in items if owners[i.id] == user.id}
    if user.role == ROLE_ADMIN:
        out |= {i.id for i in items if not i.hidden}
    rest = [i.id for i in items if i.id not in out]
    if rest:
        out |= {
            r[0]
            for r in query_in(
                rest,
                lambda c: db.query(VaultItemKey.item_id)
                .filter(VaultItemKey.user_id == user.id, VaultItemKey.item_id.in_(c))
                .all(),
            )
        }
    gids = user_group_ids(db, user.id)
    rest = [i.id for i in items if i.id not in out]
    if rest and gids:
        out |= {
            r[0]
            for r in query_in(
                rest,
                lambda c: db.query(VaultItemGroupKey.item_id)
                .filter(
                    VaultItemGroupKey.item_id.in_(c),
                    VaultItemGroupKey.group_id.in_(gids),
                )
                .all(),
            )
        }
    return out


def get_access(db: DbSession, user: User, item: VaultItem) -> str | None:
    """Effective permission of `user` on `item`: None, 'read' or 'write'."""
    if is_owner(db, user, item):
        return PERM_WRITE
    # Admin auto-access applies to everything EXCEPT hidden items: a hidden
    # item is reachable only by its owner or via an explicit share, even for
    # admins. Below, admins still resolve access through their explicit key.
    if user.role == ROLE_ADMIN and not item.hidden:
        return PERM_WRITE
    perms: list[str] = []
    direct = (
        db.query(VaultItemKey)
        .filter(VaultItemKey.item_id == item.id, VaultItemKey.user_id == user.id)
        .first()
    )
    if direct:
        perms.append(direct.permission)
    gids = user_group_ids(db, user.id)
    if gids:
        for row in (
            db.query(VaultItemGroupKey)
            .filter(
                VaultItemGroupKey.item_id == item.id,
                VaultItemGroupKey.group_id.in_(gids),
            )
            .all()
        ):
            perms.append(row.permission)
    if not perms:
        return None
    return PERM_WRITE if PERM_WRITE in perms else "read"


def has_read(db: DbSession, user: User, item: VaultItem) -> bool:
    return get_access(db, user, item) is not None


def has_write(db: DbSession, user: User, item: VaultItem) -> bool:
    return get_access(db, user, item) == PERM_WRITE


def descendant_ids(db: DbSession, root_id: int) -> list[int]:
    """All descendant item ids of a folder (BFS), excluding the root itself."""
    result: list[int] = []
    frontier = [root_id]
    while frontier:
        rows = query_in(
            frontier,
            lambda c: db.query(VaultItem.id).filter(VaultItem.parent_id.in_(c)).all(),
        )
        frontier = [r[0] for r in rows]
        result.extend(frontier)
    return result


def root_ancestor(db: DbSession, item: VaultItem) -> VaultItem:
    """Topmost folder of the tree `item` lives in: walks parent_id up to the
    root, returning `item` itself when it has no parent. This is the owner a new
    child inherits — an item dropped into a shared tree belongs to the tree's
    root, not to whoever added it. Defensive against a corrupted parent cycle."""
    current = item
    seen: set[int] = {item.id}
    while current.parent_id is not None:
        parent = db.get(VaultItem, current.parent_id)
        if parent is None or parent.id in seen:
            break
        seen.add(parent.id)
        current = parent
    return current


def is_descendant(db: DbSession, candidate_id: int, ancestor_id: int) -> bool:
    """True if `candidate_id` is `ancestor_id` or lies underneath it."""
    if candidate_id == ancestor_id:
        return True
    current = db.get(VaultItem, candidate_id)
    seen = set()
    while current is not None and current.parent_id is not None:
        if current.parent_id == ancestor_id:
            return True
        if current.parent_id in seen:  # defensive: corrupted cycle
            return False
        seen.add(current.parent_id)
        current = db.get(VaultItem, current.parent_id)
    return False
