from .conftest import Actor, extract_token, invite_and_activate


def test_enroll_and_unlock(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "tech1@vault.example.com")
    # A brand new client on another device: only email+password needed.
    other_device = Actor("tech1@vault.example.com", "UserPassword123!")
    other_device.login()
    other_device.unlock()
    assert other_device.private_key is not None


def test_double_enroll_rejected_without_reset(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "tech2@vault.example.com")
    tech.enroll(expect=409)


def test_reenroll_after_forced_reset_recovers_shared_items(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "tech3@vault.example.com")
    item = tech.create_item("credential", {"title": "Router", "password": "s3cret"})

    # Admin (enrolled) got a direct wrapped key at creation (auto-share).
    admin_view = superadmin.find_item(item["id"])
    assert admin_view is not None
    assert superadmin.decrypt_meta(admin_view)["title"] == "Router"

    # Admin forces a reset; the one-time link goes only to the user's mailbox.
    resp = superadmin.post(
        f"/api/users/{tech.user['id']}/reset-password", {}
    )
    assert resp.status_code == 200
    token = extract_token(outbox[-1]["body"])

    # User sets a new password via the link.
    new_password = "BrandNewPass789!"
    fresh = Actor("tech3@vault.example.com", new_password)
    r = fresh.client.post(
        "/api/auth/reset-password", json={"token": token, "password": new_password}
    )
    assert r.status_code == 200, r.text

    # Old sessions are gone; login with the new password.
    fresh.login()
    keys = fresh.get("/api/vault/keys/me").json()
    assert keys["needs_reenroll"] is True

    # Re-enroll: new keypair, old grants become pending shares.
    fresh.enroll()
    mine = fresh.find_item(item["id"])
    assert mine is None or mine.get("wrapped_key") is None  # no key yet

    # The admin's client fulfills the pending sharesâ€¦
    fulfilled = superadmin.fulfill_pending()
    assert fulfilled >= 1

    # â€¦and the user can decrypt their item again with the NEW keypair.
    recovered = fresh.find_item(item["id"])
    assert recovered is not None and recovered["wrapped_key"]
    assert fresh.decrypt_meta(recovered)["title"] == "Router"


def test_items_without_any_other_keyholder_stay_locked(superadmin, outbox):
    """If nobody else holds the item-key (admin never fulfilled), the item is
    unrecoverable after re-enroll â€” accepted by design."""
    tech = invite_and_activate(superadmin, outbox, "tech4@vault.example.com")
    item = tech.create_item("note", {"title": "Privata"})

    resp = superadmin.post(
        f"/api/users/{tech.user['id']}/reset-password", {}
    )
    token = extract_token(outbox[-1]["body"])
    fresh = Actor("tech4@vault.example.com", "AnotherPass123!")
    fresh.client.post("/api/auth/reset-password", json={"token": token, "password": "AnotherPass123!"})
    fresh.login()
    fresh.enroll()

    # Nobody fulfilled: no wrapped key for the new keypair.
    found = fresh.find_item(item["id"])
    assert found is None or found.get("wrapped_key") is None
