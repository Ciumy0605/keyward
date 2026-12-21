"""The bulk rewrites of reconcile, pending/fulfill, reveal, shares/batch, the
state token, the group list and the narrowed vault listing must answer exactly
as the one-row-at-a-time code they replaced. Each test pins that semantics."""
import hashlib

from sqlalchemy import func, select

from app.database import SessionLocal
from app.models import (
    User,
    VaultGroup,
    VaultGroupMember,
    VaultItem,
    VaultItemGroupKey,
    VaultItemKey,
    VaultPendingShare,
)
from app.routers import groups as groups_router
from app.routers import items as items_router

from . import crypto_helpers as ch
from .conftest import invite_and_activate


def _pending_pairs(user_ids=None) -> set[tuple[int, int]]:
    with SessionLocal() as db:
        q = db.query(VaultPendingShare.item_id, VaultPendingShare.target_user_id)
        if user_ids is not None:
            q = q.filter(VaultPendingShare.target_user_id.in_(user_ids))
        return {(i, u) for i, u in q.all()}


def _old_reconcile_plan() -> set[tuple[int, int]]:
    """What the per-row reconcile used to add: every non-hidden item, for every
    active admin, unless covered by a key or a pending share, or owned
    (owner_id) by that admin."""
    with SessionLocal() as db:
        admins = [u.id for u in db.query(User).filter(User.role == "admin", User.is_active == True)]  # noqa: E712
        out = set()
        for a in admins:
            covered = {r[0] for r in db.query(VaultItemKey.item_id).filter(VaultItemKey.user_id == a)}
            covered |= {r[0] for r in db.query(VaultPendingShare.item_id).filter(VaultPendingShare.target_user_id == a)}
            for i in db.query(VaultItem).filter(VaultItem.hidden == False):  # noqa: E712
                if i.id not in covered and i.owner_id != a:
                    out.add((i.id, a))
        return out


def test_reconcile_noop_and_new_admin(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "rec-alice@vault.example.com")
    folder = alice.create_item("folder", {"title": "F"})
    alice.create_item("credential", {"title": "a", "password": "x"}, parent_id=folder["id"])
    alice.create_item("note", {"title": "segreta"}, hidden=True)

    # Everything already reaches the only admin: nothing to do.
    r = superadmin.post("/api/vault/admin/reconcile")
    assert r.status_code == 200 and r.json() == {"ok": True, "pending_created": 0}

    # An admin who arrives later, owning an item of their own.
    newadmin = invite_and_activate(superadmin, outbox, "rec-admin@vault.example.com", role="admin")
    own = newadmin.create_item("credential", {"title": "mio", "password": "x"})
    with SessionLocal() as db:  # nothing wrapped for them on the old items
        db.query(VaultPendingShare).filter(
            VaultPendingShare.target_user_id == newadmin.user["id"]
        ).delete()
        db.commit()
    expected = _old_reconcile_plan()
    assert expected and all(u == newadmin.user["id"] for _, u in expected)
    assert own["id"] not in {i for i, _ in expected}

    before = _pending_pairs()
    r = superadmin.post("/api/vault/admin/reconcile")
    assert r.status_code == 200 and r.json() == {"ok": True, "pending_created": len(expected)}
    assert _pending_pairs() - before == expected
    with SessionLocal() as db:
        rows = db.query(VaultPendingShare).filter(
            VaultPendingShare.target_user_id == newadmin.user["id"]
        ).all()
        assert {(p.permission, p.auto, p.created_by_id) for p in rows} == {
            ("write", True, superadmin.user["id"])
        }
        assert all(p.created_at is not None for p in rows)

    # Idempotent: the second run finds every item covered.
    assert superadmin.post("/api/vault/admin/reconcile").json()["pending_created"] == 0
    # And the keys really arrive: the new admin can open everything visible.
    assert superadmin.fulfill_pending() == len(expected)
    seen = {i["id"] for i in newadmin.list_items() if i["wrapped_key"]}
    assert {i for i, _ in expected} <= seen


def test_fulfill_mixed_entries(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "ff-alice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "ff-bob@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, "ff-carol@vault.example.com", enroll=False)
    dave = invite_and_activate(superadmin, outbox, "ff-dave@vault.example.com")
    eve = invite_and_activate(superadmin, outbox, "ff-eve@vault.example.com")

    item1 = alice.create_item("credential", {"title": "1", "password": "x"})
    item2 = alice.create_item("credential", {"title": "2", "password": "x"})
    hidden = alice.create_item("note", {"title": "h"}, hidden=True)
    foreign = eve.create_item("credential", {"title": "eve", "password": "x"})

    with SessionLocal() as db:
        db.get(User, dave.user["id"]).is_active = False
        rows = {
            "ok": VaultPendingShare(item_id=item1["id"], target_user_id=bob.user["id"], permission="write", auto=True),
            "not_enrolled": VaultPendingShare(item_id=item1["id"], target_user_id=carol.user["id"]),
            "inactive": VaultPendingShare(item_id=item2["id"], target_user_id=dave.user["id"]),
            "hidden": VaultPendingShare(item_id=hidden["id"], target_user_id=bob.user["id"]),
            "no_access": VaultPendingShare(item_id=foreign["id"], target_user_id=bob.user["id"]),
            "already_has_key": VaultPendingShare(item_id=item2["id"], target_user_id=superadmin.user["id"]),
        }
        db.add_all(rows.values())
        db.commit()
        ids = {k: v.id for k, v in rows.items()}
        admin_key_before = db.query(VaultItemKey.wrapped_key).filter(
            VaultItemKey.item_id == item2["id"], VaultItemKey.user_id == superadmin.user["id"]
        ).scalar()

    bob_pub = ch.public_key_from_b64(alice.get(f"/api/users/{bob.user['id']}/public-key").json()["public_key"])
    good_wrap = ch.wrap_key(bob_pub, alice.item_key_for(item1))
    filler = ch.wrap_key(bob_pub, b"\0" * 32)
    entries = [{"pending_id": ids["ok"], "wrapped_key": good_wrap},
               {"pending_id": ids["ok"], "wrapped_key": filler}]  # repeated: first one wins
    entries += [{"pending_id": ids[k], "wrapped_key": filler}
                for k in ("not_enrolled", "inactive", "hidden", "no_access", "already_has_key")]
    entries.append({"pending_id": 987654321, "wrapped_key": filler})  # no such row

    r = alice.post("/api/vault/pending/fulfill", {"item_shares": entries, "group_members": []})
    assert r.status_code == 200
    assert r.json() == {"ok": True, "fulfilled": 2}

    with SessionLocal() as db:
        left = {p.id for p in db.query(VaultPendingShare)}
        assert left & set(ids.values()) == {ids["not_enrolled"], ids["inactive"], ids["no_access"]}
        k = db.query(VaultItemKey).filter(
            VaultItemKey.item_id == item1["id"], VaultItemKey.user_id == bob.user["id"]
        ).one()
        assert (k.wrapped_key, k.permission, k.auto) == (good_wrap, "write", True)
        assert db.query(VaultItemKey).filter(
            VaultItemKey.item_id == hidden["id"], VaultItemKey.user_id == bob.user["id"]
        ).count() == 0
        assert db.query(VaultItemKey.wrapped_key).filter(
            VaultItemKey.item_id == item2["id"], VaultItemKey.user_id == superadmin.user["id"]
        ).scalar() == admin_key_before
    # The delivered key works.
    assert bob.decrypt_meta(bob.find_item(item1["id"]))["title"] == "1"


def test_reveal_queues_every_admin_once(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "rv-alice@vault.example.com")
    adm2 = invite_and_activate(superadmin, outbox, "rv-adm2@vault.example.com", role="admin")
    folder = alice.create_item("folder", {"title": "F"})
    kids = [alice.create_item("credential", {"title": f"c{n}", "password": "x"}, parent_id=folder["id"])
            for n in range(3)]
    tree = {folder["id"]} | {k["id"] for k in kids}

    assert alice.post(f"/api/vault/items/{folder['id']}/hidden", {"hidden": True}).status_code == 200
    adm3 = invite_and_activate(superadmin, outbox, "rv-adm3@vault.example.com", role="admin")
    admins = {superadmin.user["id"], adm2.user["id"], adm3.user["id"]}

    before = _pending_pairs(admins)
    r = alice.post(f"/api/vault/items/{folder['id']}/hidden", {"hidden": False})
    assert r.status_code == 200 and r.json()["hidden"] is False
    added = _pending_pairs(admins) - before
    assert added == {(i, a) for i in tree for a in admins}
    with SessionLocal() as db:
        rows = db.query(VaultPendingShare).filter(VaultPendingShare.item_id.in_(tree)).all()
        assert {(p.permission, p.auto, p.created_by_id) for p in rows} == {
            ("write", True, alice.user["id"])
        }

    # Revealing what is already visible queues nothing twice.
    assert alice.post(f"/api/vault/items/{folder['id']}/hidden", {"hidden": False}).status_code == 200
    assert _pending_pairs(admins) - before == added

    # The owner's client delivers them and the admins can open the tree again.
    assert alice.fulfill_pending() == len(added)
    for a in (superadmin, adm2, adm3):
        a.item_key_cache.clear()
        assert tree <= {i["id"] for i in a.list_items() if i["wrapped_key"]}


def test_share_batch_insert_then_update_and_pending(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "sb-alice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "sb-bob@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, "sb-carol@vault.example.com", enroll=False)
    folder = alice.create_item("folder", {"title": "F"})
    kids = [alice.create_item("credential", {"title": f"c{n}", "password": "x"}, parent_id=folder["id"])
            for n in range(3)]
    tree = [folder] + kids
    bob_pub = ch.public_key_from_b64(alice.get(f"/api/users/{bob.user['id']}/public-key").json()["public_key"])

    def share(perm):
        entries = [{"item_id": i["id"], "wrapped_key": ch.wrap_key(bob_pub, alice.item_key_for(i))} for i in tree]
        r = alice.post("/api/vault/shares/batch", {
            "user_id": bob.user["id"], "permission": perm, "root_item_id": folder["id"],
            "entries": entries, "pending_item_ids": [],
        })
        assert r.status_code == 200 and r.json() == {"ok": True}
        return {e["item_id"]: e["wrapped_key"] for e in entries}

    share("read")
    wraps = share("write")  # every row already there: update path
    with SessionLocal() as db:
        keys = db.query(VaultItemKey).filter(VaultItemKey.user_id == bob.user["id"]).all()
        assert {k.item_id: (k.wrapped_key, k.permission, k.auto) for k in keys} == {
            i: (w, "write", False) for i, w in wraps.items()
        }
    assert {i["id"] for i in tree} <= {i["id"] for i in bob.list_items()}

    for perm in ("read", "write"):
        r = alice.post("/api/vault/shares/batch", {
            "user_id": carol.user["id"], "permission": perm, "root_item_id": folder["id"],
            "entries": [], "pending_item_ids": [kids[0]["id"], kids[1]["id"]],
        })
        assert r.status_code == 200
    with SessionLocal() as db:
        rows = db.query(VaultPendingShare).filter(VaultPendingShare.target_user_id == carol.user["id"]).all()
        assert sorted((p.item_id, p.permission, p.auto) for p in rows) == sorted(
            (k["id"], "write", False) for k in kids[:2]
        )


def _old_state_token(user_id: int) -> str:
    with SessionLocal() as db:
        max_updated = db.query(func.max(VaultItem.updated_at)).scalar()
        item_count = db.query(func.count(VaultItem.id)).scalar()
        my_key_count = db.query(func.count(VaultItemKey.id)).filter(VaultItemKey.user_id == user_id).scalar()
        pending_count = db.query(func.count(VaultPendingShare.id)).scalar()
        gids = [r[0] for r in db.query(VaultGroupMember.group_id).filter(
            VaultGroupMember.user_id == user_id, VaultGroupMember.wrapped_group_private_key.isnot(None))]
        gk_count = (db.query(func.count(VaultItemGroupKey.id)).filter(VaultItemGroupKey.group_id.in_(gids)).scalar()
                    if gids else 0)
        group_state = ";".join(f"{g}:{n}:{v}" for g, n, v in db.execute(
            select(VaultGroup.id, VaultGroup.name, VaultGroup.key_version).order_by(VaultGroup.id)).all())
    raw = f"{max_updated}:{item_count}:{my_key_count}:{gk_count}:{pending_count}:{len(gids)}:{group_state}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _mixed_vault(superadmin, outbox, prefix):
    alice = invite_and_activate(superadmin, outbox, f"{prefix}-alice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, f"{prefix}-bob@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, f"{prefix}-carol@vault.example.com")
    group = superadmin.create_group(f"{prefix}-team")
    superadmin.add_group_member(group["id"], bob)
    folder = alice.create_item("folder", {"title": "F"})
    cred = alice.create_item("credential", {"title": "c", "password": "x"}, parent_id=folder["id"])
    alice.create_item("file", {"title": "f"}, parent_id=folder["id"], content=b"body")
    alice.create_item("note", {"title": "h"}, hidden=True)
    alice.share_with_group(alice.find_item(folder["id"]), group["id"])
    alice.share_with_user(cred, carol, "read")
    return alice, bob, carol, group


def test_state_token_unchanged(superadmin, outbox):
    alice, bob, carol, _ = _mixed_vault(superadmin, outbox, "tok")
    for a in (superadmin, alice, bob, carol):
        token = a.get("/api/vault/items/summary").json()["state_token"]
        assert token == _old_state_token(a.user["id"])
        assert a.get("/api/vault/items").headers["etag"] == f'"{token}"'


def test_group_list_matches_single_group_output(superadmin, outbox):
    _mixed_vault(superadmin, outbox, "grp")
    listed = superadmin.get("/api/groups").json()
    with SessionLocal() as db:
        me = db.get(User, superadmin.user["id"])
        one_by_one = [
            groups_router._group_out(db, g, me).model_dump(mode="json")
            for g in db.query(VaultGroup).order_by(VaultGroup.name)
        ]
    assert listed == one_by_one


def test_narrowed_listing_and_mutation_answers_match(superadmin, outbox, monkeypatch):
    alice, bob, carol, _ = _mixed_vault(superadmin, outbox, "nar")
    actors = (superadmin, alice, bob, carol)
    narrowed = {a.user["id"]: a.get("/api/vault/items").json() for a in actors}
    monkeypatch.setattr(items_router, "CHUNK_SIZE", -1)  # force the whole-table sets
    for a in actors:
        assert a.get("/api/vault/items").json() == narrowed[a.user["id"]]
    monkeypatch.undo()

    # A mutation returns the item exactly as the listing shows it.
    item = next(i for i in narrowed[alice.user["id"]] if i["parent_id"] is not None and i["item_type"] == "credential")
    r = alice.post(f"/api/vault/items/{item['id']}/move", {"new_parent_id": item["parent_id"]})
    assert r.status_code == 200
    listed = next(i for i in alice.list_items() if i["id"] == item["id"])
    assert r.json() == listed


def test_share_batch_keep_write_never_lowers(superadmin, outbox):
    # A move into a folder shared "read" adds that access to the moved tree; an
    # item someone already holds with "write" must keep it.
    alice = invite_and_activate(superadmin, outbox, "kw-alice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "kw-bob@vault.example.com")
    folder = alice.create_item("folder", {"title": "F"})
    kid = alice.create_item("credential", {"title": "c", "password": "x"}, parent_id=folder["id"])
    bob_pub = ch.public_key_from_b64(alice.get(f"/api/users/{bob.user['id']}/public-key").json()["public_key"])

    def share(items, perm, **extra):
        r = alice.post("/api/vault/shares/batch", {
            "user_id": bob.user["id"], "permission": perm, "root_item_id": items[0]["id"],
            "entries": [{"item_id": i["id"], "wrapped_key": ch.wrap_key(bob_pub, alice.item_key_for(i))}
                        for i in items],
            "pending_item_ids": [], **extra,
        })
        assert r.status_code == 200, r.text

    share([kid], "write")
    share([folder, kid], "read", keep_write=True)
    with SessionLocal() as db:
        perms = {k.item_id: k.permission for k in
                 db.query(VaultItemKey).filter(VaultItemKey.user_id == bob.user["id"])}
    assert perms == {folder["id"]: "read", kid["id"]: "write"}
    share([folder, kid], "read")  # an explicit change still lowers
    with SessionLocal() as db:
        assert db.query(VaultItemKey).filter(
            VaultItemKey.user_id == bob.user["id"], VaultItemKey.item_id == kid["id"]
        ).one().permission == "read"
