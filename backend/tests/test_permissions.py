from .conftest import invite_and_activate


def test_create_child_requires_write_on_parent(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "palice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "pbob@vault.example.com")

    folder = alice.create_item("folder", {"title": "Progetti"})
    alice.share_with_user(folder, bob, "read")

    # READ on the folder is NOT enough to create children.
    resp = bob.get("/api/vault/items/recipients", params={"parent_id": folder["id"]})
    assert resp.status_code == 403
    resp = bob.post(
        "/api/vault/items",
        {
            "item_type": "note",
            "parent_id": folder["id"],
            "meta_ciphertext": "x",
            "keys": [{"user_id": bob.user["id"], "wrapped_key": "y", "permission": "write"}],
            "group_keys": [],
        },
    )
    assert resp.status_code == 403

    # WRITE unlocks child creation.
    alice.share_with_user(folder, bob, "write")
    child = bob.create_item("note", {"title": "Appunti"}, parent_id=folder["id"])
    assert child["parent_id"] == folder["id"]


def test_move_anti_cycle(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "malice@vault.example.com")
    top = alice.create_item("folder", {"title": "Top"})
    sub = alice.create_item("folder", {"title": "Sub"}, parent_id=top["id"])

    # Cannot move a folder into its own descendant (or itself).
    resp = alice.post(f"/api/vault/items/{top['id']}/move", {"new_parent_id": sub["id"]})
    assert resp.status_code == 400
    resp = alice.post(f"/api/vault/items/{top['id']}/move", {"new_parent_id": top["id"]})
    assert resp.status_code == 400

    # Legal move works.
    other = alice.create_item("folder", {"title": "Other"})
    resp = alice.post(f"/api/vault/items/{sub['id']}/move", {"new_parent_id": other["id"]})
    assert resp.status_code == 200
    assert resp.json()["parent_id"] == other["id"]


def test_delete_requires_write(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "dalice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "dbob@vault.example.com")

    item = alice.create_item("credential", {"title": "Del", "password": "pw"})
    alice.share_with_user(item, bob, "read")

    resp = bob.delete(f"/api/vault/items/{item['id']}")
    assert resp.status_code == 403

    alice.share_with_user(item, bob, "write")
    resp = bob.delete(f"/api/vault/items/{item['id']}")
    assert resp.status_code == 200
    assert alice.find_item(item["id"]) is None


def test_recursive_folder_delete(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "ralice@vault.example.com")
    folder = alice.create_item("folder", {"title": "Tree"})
    sub = alice.create_item("folder", {"title": "SubTree"}, parent_id=folder["id"])
    leaf = alice.create_item("note", {"title": "Leaf"}, parent_id=sub["id"])

    resp = alice.delete(f"/api/vault/items/{folder['id']}")
    assert resp.status_code == 200
    assert resp.json()["deleted"] == 3
    assert alice.find_item(leaf["id"]) is None


def test_technician_list_is_scoped(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "salice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "sbob@vault.example.com")

    mine = alice.create_item("credential", {"title": "Mia", "password": "x"})
    other = bob.create_item("credential", {"title": "Sua", "password": "y"})
    shared = bob.create_item("credential", {"title": "Comune", "password": "z"})
    bob.share_with_user(shared, alice, "read")

    ids = {i["id"] for i in alice.list_items()}
    assert mine["id"] in ids
    assert shared["id"] in ids
    assert other["id"] not in ids

    # Admin sees (and can decrypt) everything.
    admin_ids = {i["id"] for i in superadmin.list_items()}
    assert {mine["id"], other["id"], shared["id"]} <= admin_ids
    assert superadmin.decrypt_meta(superadmin.find_item(other["id"]))["title"] == "Sua"


def test_content_size_cap(superadmin):
    resp = superadmin.get("/api/vault/items/recipients")
    assert resp.status_code == 200
    # Payload above the request cap is rejected outright. Derived from the
    # setting rather than hard-coded: raising the cap for bigger attachments
    # used to silently turn this test into one that asserts nothing.
    from app.config import get_settings

    over_cap = get_settings().max_request_bytes + 1
    r = superadmin.client.post(
        "/api/vault/items",
        content=b"x",
        headers={"content-length": str(over_cap), "x-csrf-token": superadmin.csrf or ""},
    )
    assert r.status_code == 413


def test_read_only_share_cannot_rename(superadmin, outbox):
    """Renaming is a metadata write, and read access must not grant it.

    The vault now offers a rename on every kind of item, so the rule it leans on
    is worth pinning: the name lives in the encrypted metadata, and changing it
    goes through the same PATCH as any other edit.
    """
    alice = invite_and_activate(superadmin, outbox, "ren-perm-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "ren-perm-b@vault.example.com")

    item = alice.create_item("credential", {"title": "Originale", "password": "pw"})
    alice.share_with_user(item, bob, "read")

    view = bob.find_item(item["id"])
    assert view is not None and view["permission"] == "read"

    from . import crypto_helpers as ch

    key = bob.item_key_for(view)
    resp = bob.patch(
        f"/api/vault/items/{item['id']}",
        {"meta_ciphertext": ch.encrypt_meta(key, {"title": "Rinominato da Bob"})},
    )
    assert resp.status_code == 403, resp.text
    # The owner still reads the original name.
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Originale"

    # With write, the same call goes through.
    alice.share_with_user(item, bob, "write")
    resp = bob.patch(
        f"/api/vault/items/{item['id']}",
        {"meta_ciphertext": ch.encrypt_meta(key, {"title": "Rinominato"})},
    )
    assert resp.status_code == 200, resp.text
    alice.item_key_cache.pop(item["id"], None)
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Rinominato"
