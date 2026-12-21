from .conftest import invite_and_activate


def test_isolation_unshared_item_invisible(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob@vault.example.com")

    item = alice.create_item("credential", {"title": "Solo Alice", "password": "pw"})

    assert bob.find_item(item["id"]) is None
    resp = bob.get(f"/api/vault/items/{item['id']}/content")
    assert resp.status_code == 403


def test_user_to_user_share_read_then_write(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice2@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob2@vault.example.com")

    item = alice.create_item(
        "credential", {"title": "Condivisa", "password": "pw"}, content=b"extra"
    )
    alice.share_with_user(item, bob, "read")

    bob_view = bob.find_item(item["id"])
    assert bob_view is not None and bob_view["permission"] == "read"
    assert bob.decrypt_meta(bob_view)["title"] == "Condivisa"
    assert bob.read_content(bob_view) == b"extra"

    # read-only â†’ no edit
    import json
    from . import crypto_helpers as ch
    key = bob.item_key_for(bob_view)
    resp = bob.patch(
        f"/api/vault/items/{item['id']}",
        {"meta_ciphertext": ch.encrypt_meta(key, {"title": "hack"})},
    )
    assert resp.status_code == 403

    # upgrade to write â†’ edit works
    alice.share_with_user(item, bob, "write")
    bob_view = bob.find_item(item["id"])
    assert bob_view["permission"] == "write"
    resp = bob.patch(
        f"/api/vault/items/{item['id']}",
        {"meta_ciphertext": ch.encrypt_meta(key, {"title": "Aggiornata"})},
    )
    assert resp.status_code == 200
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Aggiornata"


def test_only_owner_or_admin_can_share(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice3@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob3@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, "carol3@vault.example.com")

    item = alice.create_item("credential", {"title": "X", "password": "pw"})
    alice.share_with_user(item, bob, "write")

    # Bob has write but is neither owner nor admin â†’ cannot re-share.
    bob_view = bob.find_item(item["id"])
    bob.share_with_user(bob_view, carol, "read", expect=403)

    # Admin can share anything.
    admin_view = superadmin.find_item(item["id"])
    superadmin.share_with_user(admin_view, carol, "read")
    assert carol.find_item(item["id"]) is not None


def test_revoke_share(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice4@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob4@vault.example.com")

    item = alice.create_item("credential", {"title": "Temp", "password": "pw"})
    alice.share_with_user(item, bob, "read")
    assert bob.find_item(item["id"]) is not None

    resp = alice.post(
        f"/api/vault/shares/{item['id']}/revoke",
        {"user_id": bob.user["id"], "recursive": True},
    )
    assert resp.status_code == 200
    assert bob.find_item(item["id"]) is None

    # Admin access cannot be revoked (auto-access policy).
    resp = alice.post(
        f"/api/vault/shares/{item['id']}/revoke",
        {"user_id": superadmin.user["id"], "recursive": True},
    )
    assert resp.status_code == 400


def test_pending_share_to_not_enrolled_user(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice5@vault.example.com")
    dave = invite_and_activate(superadmin, outbox, "dave5@vault.example.com", enroll=False)

    item = alice.create_item("note", {"title": "Per Dave"})
    alice.share_with_user(item, dave, "read")  # becomes pending (no key material)

    shares = alice.get(f"/api/vault/items/{item['id']}/shares").json()
    assert any(s["pending"] and s["user_id"] == dave.user["id"] for s in shares)

    # Dave enrolls; Alice's client fulfills on next vault load.
    dave.enroll()
    assert alice.fulfill_pending() >= 1

    dave_view = dave.find_item(item["id"])
    assert dave_view is not None
    assert dave.decrypt_meta(dave_view)["title"] == "Per Dave"


def test_admin_reconcile_recovers_full_access(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice6@vault.example.com")
    item = alice.create_item("credential", {"title": "Legacy", "password": "pw"})

    # A new admin appears AFTER the item exists.
    newadmin = invite_and_activate(superadmin, outbox, "admin6@vault.example.com", role="admin")
    resp = newadmin.post("/api/vault/admin/reconcile", {})
    assert resp.status_code == 200
    assert resp.json()["pending_created"] >= 1

    # Any key-holding client fulfills (here: alice).
    assert alice.fulfill_pending() >= 1
    view = newadmin.find_item(item["id"])
    assert view is not None and view["wrapped_key"]
    assert newadmin.decrypt_meta(view)["title"] == "Legacy"
