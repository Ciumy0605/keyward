"""Role-change permission recompute and hidden items."""
from .conftest import invite_and_activate


def test_demotion_purges_admin_auto_access_but_keeps_explicit(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "adem@vault.example.com")
    newadmin = invite_and_activate(superadmin, outbox, "ndem@vault.example.com", role="admin")

    # Two items created by alice. Both auto-shared to the (enrolled) new admin.
    auto_item = alice.create_item("credential", {"title": "Auto", "password": "pw"})
    explicit_item = alice.create_item("credential", {"title": "Explicit", "password": "pw"})

    # newadmin can see both via admin auto-access.
    assert newadmin.find_item(auto_item["id"]) is not None
    assert newadmin.find_item(explicit_item["id"]) is not None

    # Alice ALSO shares explicit_item explicitly with newadmin (overrides auto).
    alice.share_with_user(explicit_item, newadmin, "read")

    # Demote newadmin → technician.
    resp = superadmin.patch(f"/api/users/{newadmin.user['id']}", {"role": "technician"})
    assert resp.status_code == 200

    # Demoting signs them out, as disabling does.
    assert newadmin.get("/api/auth/me").status_code == 401
    newadmin.login()

    # Auto-only access is gone; the explicit share survives.
    newadmin.item_key_cache.clear()
    assert newadmin.find_item(auto_item["id"]) is None
    assert newadmin.get(f"/api/vault/items/{auto_item['id']}/content").status_code == 403

    kept = newadmin.find_item(explicit_item["id"])
    assert kept is not None and kept["wrapped_key"]
    assert newadmin.decrypt_meta(kept)["title"] == "Explicit"


def test_hidden_item_invisible_to_admin(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "hid@vault.example.com")

    hidden = alice.create_item("note", {"title": "Segreto"}, hidden=True)
    normal = alice.create_item("note", {"title": "Normale"})

    # Owner sees the hidden item.
    assert alice.decrypt_meta(alice.find_item(hidden["id"]))["title"] == "Segreto"

    # Admin (superadmin) sees the normal one but NOT the hidden one.
    admin_ids = {i["id"] for i in superadmin.list_items()}
    assert normal["id"] in admin_ids
    assert hidden["id"] not in admin_ids
    assert superadmin.get(f"/api/vault/items/{hidden['id']}/content").status_code == 403

    # Reconcile must not grant the admin access to the hidden item either.
    superadmin.post("/api/vault/admin/reconcile", {})
    alice.fulfill_pending()
    assert hidden["id"] not in {i["id"] for i in superadmin.list_items()}


def test_a_link_never_reveals_a_hidden_item(superadmin, outbox):
    # The reported case: a hidden file attached to a credential that IS shared.
    # The association was returned to anyone who could reach EITHER end, so the
    # credential's viewer got a link to an item they cannot see — rendered as a
    # bare "#1197", which is already the leak: it says a hidden item exists,
    # which one, and what it hangs off.
    alice = invite_and_activate(superadmin, outbox, "assoc-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "assoc-b@vault.example.com")

    cred = alice.create_item("credential", {"title": "Condivisa", "password": "pw"})
    secret_file = alice.create_item(
        "file", {"title": "riservato.pdf", "filename": "riservato.pdf"}, hidden=True
    )
    resp = alice.post(
        "/api/vault/associations",
        {"file_item_id": secret_file["id"], "credential_item_id": cred["id"],
         "status": "confirmed", "source": "manual"},
    )
    assert resp.status_code == 201, resp.text
    assoc_id = resp.json()["id"]

    alice.share_with_user(cred, bob, "read")
    assert bob.find_item(cred["id"]) is not None  # the credential, yes
    assert bob.find_item(secret_file["id"]) is None  # the hidden file, never

    # Neither the sharee nor an admin may learn the link exists.
    for viewer in (bob, superadmin):
        links = viewer.get("/api/vault/associations").json()
        assert all(a["file_item_id"] != secret_file["id"] for a in links), (
            f"{viewer.user['email']} can see a link to a hidden item"
        )
        assert viewer.delete(f"/api/vault/associations/{assoc_id}").status_code == 403

    # The owner still sees their own link, and can still undo it.
    mine = alice.get("/api/vault/associations").json()
    assert [a["id"] for a in mine] == [assoc_id]
    assert alice.delete(f"/api/vault/associations/{assoc_id}").status_code == 200


def test_a_link_shows_only_to_whoever_reaches_both_ends(superadmin, outbox):
    # Reaching either end was enough, so the credential's sharee got the link
    # to a private file it cannot open, rendered as a bare "#3053". Now the
    # link exists for it only once it can reach the file too — and whoever
    # sees a link can still remove it.
    alice = invite_and_activate(superadmin, outbox, "assocdel-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "assocdel-b@vault.example.com")

    cred = alice.create_item("credential", {"title": "Con allegato", "password": "pw"})
    doc = alice.create_item("file", {"title": "nota.pdf", "filename": "nota.pdf"})
    assoc_id = alice.post(
        "/api/vault/associations",
        {"file_item_id": doc["id"], "credential_item_id": cred["id"],
         "status": "confirmed", "source": "manual"},
    ).json()["id"]

    alice.share_with_user(cred, bob, "write")
    assert bob.get("/api/vault/associations").json() == []
    assert bob.delete(f"/api/vault/associations/{assoc_id}").status_code == 403

    alice.share_with_user(doc, bob, "read")
    assert [a["id"] for a in bob.get("/api/vault/associations").json()] == [assoc_id]
    assert bob.delete(f"/api/vault/associations/{assoc_id}").status_code == 200


def test_hiding_revokes_an_existing_user_share(superadmin, outbox):
    # Hiding used to strip only the admins' role-based access, so a share made
    # BEFORE hiding outlived it: the item was hidden, yet whoever it had been
    # shared with kept reading it. Hiding means private again — everything goes.
    alice = invite_and_activate(superadmin, outbox, "hrev-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "hrev-b@vault.example.com")

    item = alice.create_item("credential", {"title": "Prima condivisa", "password": "pw"})
    alice.share_with_user(item, bob, "read")
    assert bob.find_item(item["id"]) is not None

    resp = alice.post(f"/api/vault/items/{item['id']}/hidden", {"hidden": True})
    assert resp.status_code == 200, resp.text

    bob.item_key_cache.clear()
    assert bob.find_item(item["id"]) is None
    assert bob.get(f"/api/vault/items/{item['id']}/content").status_code == 403
    # The owner keeps their own key: hiding must not cost them the item.
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Prima condivisa"


def test_hiding_revokes_an_existing_group_share(superadmin, outbox):
    # The reported case: a hidden folder still visible to a group member,
    # carrying a "Condivisa" badge. Group keys were never revoked by hiding.
    alice = invite_and_activate(superadmin, outbox, "hrevg-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "hrevg-b@vault.example.com")

    group = superadmin.create_group("Team Nascondi")
    superadmin.add_group_member(group["id"], alice)
    superadmin.add_group_member(group["id"], bob)

    item = alice.create_item("credential", {"title": "Del gruppo", "password": "pw"})
    alice.share_with_group(item, group["id"], "read")
    assert bob.find_item(item["id"]) is not None

    resp = alice.post(f"/api/vault/items/{item['id']}/hidden", {"hidden": True})
    assert resp.status_code == 200, resp.text

    bob.item_key_cache.clear()
    bob.group_private_cache.clear()
    view = bob.find_item(item["id"])
    assert view is None
    assert bob.get(f"/api/vault/items/{item['id']}/content").status_code == 403
    # And it is no longer advertised as shared to its own owner.
    mine = alice.find_item(item["id"])
    assert mine["hidden"] is True
    assert mine["shared"] is False and mine["shared_with_group"] is False


def test_hiding_a_folder_leaves_someone_elses_item_inside_alone(superadmin, outbox):
    # The cascade only owns what it owns: revoking shares must not reach an item
    # that merely lives inside my folder.
    alice = invite_and_activate(superadmin, outbox, "hscope-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "hscope-b@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, "hscope-c@vault.example.com")

    folder = alice.create_item("folder", {"title": "Cartella di Alice"})
    alice.share_with_user(folder, bob, "write")
    # Bob's own item, MOVED into Alice's folder so it stays his: a child created
    # directly under her folder would now inherit Alice's ownership, which is not
    # the "someone else's item inside my folder" case this test is about.
    bobs_item = bob.create_item("credential", {"title": "Di Bob", "password": "pw"})
    bob.share_with_user(bobs_item, carol, "read")
    resp = bob.post(f"/api/vault/items/{bobs_item['id']}/move", {"new_parent_id": folder["id"]})
    assert resp.status_code == 200, resp.text
    assert carol.find_item(bobs_item["id"]) is not None

    resp = alice.post(f"/api/vault/items/{folder['id']}/hidden", {"hidden": True})
    assert resp.status_code == 200, resp.text

    # Bob's item is not Alice's to hide, so Carol's access to it survives.
    assert carol.find_item(bobs_item["id"]) is not None


def test_group_owned_item_cannot_be_hidden(superadmin, outbox):
    # Hiding revokes the group's key, which for a group-owned item IS the
    # owner's key: the item would become unreadable by its own owner.
    alice = invite_and_activate(superadmin, outbox, "hgo@vault.example.com")
    group = superadmin.create_group("Team Proprietario Nascondi")
    superadmin.add_group_member(group["id"], alice)
    superadmin.post(
        f"/api/groups/{group['id']}/transfer-ownership",
        {"new_owner_user_id": alice.user["id"]},
    )

    item = alice.create_item("credential", {"title": "Z", "password": "pw"})
    alice.share_with_group(item, group["id"], "write")
    resp = alice.post(
        f"/api/vault/items/{item['id']}/transfer-ownership",
        {"new_owner_group_id": group["id"]},
    )
    assert resp.status_code == 200, resp.text

    resp = alice.post(f"/api/vault/items/{item['id']}/hidden", {"hidden": True})
    assert resp.status_code == 400, resp.text


def _force_hide(db_item_id: int):
    """Hide the way the OLD code did: flip the flag, keep the shares. Recreates
    an item hidden before hiding started revoking, which is what the cleanup is
    for."""
    from app.database import SessionLocal
    from app.models import VaultItem

    with SessionLocal() as db:
        it = db.get(VaultItem, db_item_id)
        it.hidden = True
        db.commit()


def test_purge_revokes_shares_left_on_already_hidden_items(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "purge-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "purge-b@vault.example.com")

    item = alice.create_item("credential", {"title": "Vecchia nascosta", "password": "pw"})
    alice.share_with_user(item, bob, "read")
    _force_hide(item["id"])

    # The hole: hidden, yet Bob still reads it.
    assert bob.find_item(item["id"]) is not None

    report = superadmin.get("/api/vault/admin/hidden-shares")
    assert report.status_code == 200, report.text
    assert item["id"] in {e["item_id"] for e in report.json()["fixable"]}

    resp = superadmin.post("/api/vault/admin/hidden-shares/purge", {})
    assert resp.status_code == 200, resp.text
    assert resp.json()["purged_items"] >= 1

    bob.item_key_cache.clear()
    assert bob.find_item(item["id"]) is None
    assert bob.get(f"/api/vault/items/{item['id']}/content").status_code == 403
    # The owner keeps their own access.
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Vecchia nascosta"
    # Nothing left to fix.
    assert superadmin.get("/api/vault/admin/hidden-shares").json()["fixable"] == []


def test_purge_is_superadmin_only(superadmin, outbox):
    plain_admin = invite_and_activate(
        superadmin, outbox, "purge-adm@vault.example.com", role="admin"
    )
    resp = plain_admin.post("/api/vault/admin/hidden-shares/purge", {})
    assert resp.status_code == 403, resp.text


def test_purge_skips_group_owned_hidden_items(superadmin, outbox):
    # Their grant IS the owner's key: purging it would destroy the item.
    alice = invite_and_activate(superadmin, outbox, "purge-g@vault.example.com")
    group = superadmin.create_group("Team Purge")
    superadmin.add_group_member(group["id"], alice)
    superadmin.post(
        f"/api/groups/{group['id']}/transfer-ownership",
        {"new_owner_user_id": alice.user["id"]},
    )
    item = alice.create_item("credential", {"title": "Del gruppo", "password": "pw"})
    alice.share_with_group(item, group["id"], "write")
    alice.post(
        f"/api/vault/items/{item['id']}/transfer-ownership", {"new_owner_group_id": group["id"]}
    )
    _force_hide(item["id"])

    report = superadmin.get("/api/vault/admin/hidden-shares").json()
    assert item["id"] in {e["item_id"] for e in report["group_owned"]}
    assert item["id"] not in {e["item_id"] for e in report["fixable"]}

    resp = superadmin.post("/api/vault/admin/hidden-shares/purge", {})
    assert resp.status_code == 200, resp.text
    assert resp.json()["skipped_group_owned"] >= 1
    # Still readable by its owner: the group key survived.
    alice.item_key_cache.clear()
    alice.group_private_cache.clear()
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Del gruppo"


def test_hidden_item_cannot_be_shared(superadmin, outbox):
    # Hidden items are private: they cannot be shared with anyone (nor do they
    # reach admins). Attempting to share one is rejected and grants no access.
    alice = invite_and_activate(superadmin, outbox, "hids@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "hidb@vault.example.com")

    hidden = alice.create_item("credential", {"title": "Privata", "password": "pw"}, hidden=True)
    alice.share_with_user(hidden, bob, "read", expect=400)

    assert bob.find_item(hidden["id"]) is None
    assert bob.get(f"/api/vault/items/{hidden['id']}/content").status_code == 403


def test_an_owner_without_a_key_is_not_told_one_is_coming(superadmin, outbox):
    """Ownership outlives the keys, and the notice must not pretend otherwise.

    Reported case: a user owned the credentials inside a shared folder, was
    removed from the group that folder is shared with, and was left staring at
    "N items are waiting for their key: they will appear when another
    authorised user connects". Nothing was coming — no pending share existed —
    and the items are perfectly readable by everyone else, so they are not lost
    either. The server now says whether a delivery is actually queued.
    """
    from app.database import SessionLocal
    from app.models import VaultItemKey, VaultPendingShare

    alice = invite_and_activate(superadmin, outbox, "own-a@vault.example.com")

    item = alice.create_item("credential", {"title": "Suo", "password": "pw"})
    # The admin holds a key too (auto-share), so the item stays readable by
    # someone else — this is what makes it "not lost".
    assert superadmin.find_item(item["id"]) is not None

    # Alice loses her own key without losing ownership, and nothing is queued.
    with SessionLocal() as db:
        db.query(VaultItemKey).filter(
            VaultItemKey.item_id == item["id"], VaultItemKey.user_id == alice.user["id"]
        ).delete()
        db.query(VaultPendingShare).filter(
            VaultPendingShare.item_id == item["id"],
            VaultPendingShare.target_user_id == alice.user["id"],
        ).delete()
        db.commit()

    view = alice.find_item(item["id"])
    assert view is not None, "the owner still sees their own item listed"
    assert view["wrapped_key"] is None
    assert view["key_recoverable"] is True  # somebody else can still read it
    assert view["restore_pending"] is False, "nothing is queued: no delivery is coming"

    # Queue one, and the item goes back to genuinely 'arriving'.
    with SessionLocal() as db:
        db.add(
            VaultPendingShare(
                item_id=item["id"],
                target_user_id=alice.user["id"],
                permission="write",
                created_by_id=alice.user["id"],
            )
        )
        db.commit()
    assert alice.find_item(item["id"])["restore_pending"] is True


def test_a_group_owned_item_stops_being_listed_to_its_previous_owner(superadmin, outbox):
    """Handing an item to a group takes it away from the person who held it.

    Transferring to a group leaves `owner_id` in place on purpose — it records
    who held it last — and every permission check reads ownership through
    `owner_group_id` instead. The vault listing did not: it matched the bare
    column, so the whole tree kept appearing for the person it had been taken
    from, with no key and a 403 on the content, but 757 rows of metadata and a
    notice about items forever "waiting for their key".
    """
    alice = invite_and_activate(superadmin, outbox, "gown-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "gown-b@vault.example.com")

    group = superadmin.create_group("Team Proprietà")
    superadmin.add_group_member(group["id"], alice)
    superadmin.add_group_member(group["id"], bob)
    superadmin.post(
        f"/api/groups/{group['id']}/transfer-ownership", {"new_owner_user_id": bob.user["id"]}
    )

    item = alice.create_item("credential", {"title": "Passata al gruppo", "password": "pw"})
    alice.share_with_group(item, group["id"], "write")
    resp = alice.post(
        f"/api/vault/items/{item['id']}/transfer-ownership",
        {"new_owner_group_id": group["id"], "keep_old_access": False},
    )
    assert resp.status_code == 200, resp.text

    # While she is in the group she still reaches it — through the group.
    assert alice.find_item(item["id"]) is not None

    # Out of the group: no key, no access, and it must not be listed either.
    superadmin.remove_group_members_with_rotation(group["id"], [alice.user["id"]])
    alice.item_key_cache.clear()
    alice.group_private_cache.clear()
    assert alice.get(f"/api/vault/items/{item['id']}/content").status_code == 403
    assert alice.find_item(item["id"]) is None, "listed to someone with no right to it"

    # The group's own members are unaffected.
    assert bob.find_item(item["id"]) is not None


def test_fulfilling_never_creates_a_grant_on_a_hidden_item(superadmin, outbox):
    """The one place a stored intent becomes a durable key checks the target too.

    Every revocation path deletes the pending rows it invalidates — hiding an
    item included. But a client that fetched its fulfillable list a moment
    before the item was hidden arrives with a row that should no longer exist,
    and fulfilling it would put a second key on a hidden item: exactly the
    defect the hidden-shares report exists to find.
    """
    from app.database import SessionLocal
    from app.models import VaultItemKey, VaultPendingShare

    alice = invite_and_activate(superadmin, outbox, "fulh-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "fulh-b@vault.example.com")

    item = alice.create_item("credential", {"title": "Privata", "password": "pw"})
    resp = alice.post(f"/api/vault/items/{item['id']}/hidden", {"hidden": True})
    assert resp.status_code == 200, resp.text

    # The row the racing client would still be holding.
    with SessionLocal() as db:
        db.add(
            VaultPendingShare(
                item_id=item["id"],
                target_user_id=bob.user["id"],
                permission="read",
                created_by_id=alice.user["id"],
            )
        )
        db.commit()
        pending_id = (
            db.query(VaultPendingShare)
            .filter(VaultPendingShare.target_user_id == bob.user["id"])
            .one()
            .id
        )

    from . import crypto_helpers as ch

    resp = alice.post(
        "/api/vault/pending/fulfill",
        {
            "item_shares": [
                {
                    "pending_id": pending_id,
                    "wrapped_key": ch.wrap_key(
                        bob.private_key.public_key(), alice.item_key_for(alice.find_item(item["id"]))
                    ),
                }
            ],
            "group_members": [],
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["fulfilled"] == 0

    with SessionLocal() as db:
        assert (
            db.query(VaultItemKey)
            .filter(
                VaultItemKey.item_id == item["id"], VaultItemKey.user_id == bob.user["id"]
            )
            .first()
            is None
        ), "a key was created on a hidden item"
        assert db.get(VaultPendingShare, pending_id) is None, "the dead row was left behind"

    bob.item_key_cache.clear()
    assert bob.find_item(item["id"]) is None


def test_fulfilling_skips_a_deactivated_target(superadmin, outbox):
    from app.database import SessionLocal
    from app.models import VaultItemKey, VaultPendingShare

    alice = invite_and_activate(superadmin, outbox, "fuld-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "fuld-b@vault.example.com")

    item = alice.create_item("credential", {"title": "Da consegnare", "password": "pw"})
    with SessionLocal() as db:
        db.add(
            VaultPendingShare(
                item_id=item["id"],
                target_user_id=bob.user["id"],
                permission="read",
                created_by_id=alice.user["id"],
            )
        )
        db.commit()
        pending_id = (
            db.query(VaultPendingShare)
            .filter(VaultPendingShare.target_user_id == bob.user["id"])
            .one()
            .id
        )

    resp = superadmin.patch(
        f"/api/users/{bob.user['id']}", {"is_active": False}
    )
    assert resp.status_code == 200, resp.text

    from . import crypto_helpers as ch

    resp = alice.post(
        "/api/vault/pending/fulfill",
        {
            "item_shares": [
                {
                    "pending_id": pending_id,
                    "wrapped_key": ch.wrap_key(
                        bob.private_key.public_key(), alice.item_key_for(alice.find_item(item["id"]))
                    ),
                }
            ],
            "group_members": [],
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["fulfilled"] == 0
    with SessionLocal() as db:
        assert (
            db.query(VaultItemKey)
            .filter(VaultItemKey.item_id == item["id"], VaultItemKey.user_id == bob.user["id"])
            .first()
            is None
        )


def test_deleting_a_user_who_gave_a_folder_to_a_group(superadmin, outbox):
    """Deleting failed with a 500 for anyone who had handed items to a group.

    Transferring to a group leaves owner_id pointing at the previous holder as a
    record. That column is inert to the application but it is a real foreign key
    to users.id, so the row could not be deleted while any of them still pointed
    at it — and the whole erasure failed.
    """
    from app.database import SessionLocal
    from app.models import VaultItem

    alice = invite_and_activate(superadmin, outbox, "del-a@vault.example.com")

    group = superadmin.create_group("Team Eredità")
    superadmin.add_group_member(group["id"], alice)

    personal = alice.create_item("credential", {"title": "Sua", "password": "pw"})
    given = alice.create_item("credential", {"title": "Al gruppo", "password": "pw"})
    alice.share_with_group(given, group["id"], "write")
    resp = alice.post(
        f"/api/vault/items/{given['id']}/transfer-ownership",
        {"new_owner_group_id": group["id"]},
    )
    assert resp.status_code == 200, resp.text

    resp = superadmin.delete(f"/api/users/{alice.user['id']}")
    assert resp.status_code == 200, resp.text

    with SessionLocal() as db:
        # Nothing was destroyed, and the group still owns what it was given.
        still_group = db.get(VaultItem, given["id"])
        assert still_group is not None
        assert still_group.owner_group_id == group["id"]
        assert still_group.owner_id == superadmin.user["id"]
        # The personal one falls back to the admin who ran the deletion.
        assert db.get(VaultItem, personal["id"]).owner_id == superadmin.user["id"]
