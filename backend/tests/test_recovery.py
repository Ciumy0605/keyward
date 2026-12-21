"""Recovery code: a forgotten password, reset by link, must not cost the items
only the user holds a key for (hidden ones above all) when the user still has
the recovery code. Without the code, re-enroll behaves as before, except that
hidden items read as lost instead of "arriving"."""
from app.database import SessionLocal
from app.models import VaultPendingShare

from . import crypto_helpers as ch
from .conftest import Actor, extract_token, invite_and_activate

CODE = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789"


def _reset(superadmin, outbox, actor, new_password: str) -> Actor:
    resp = superadmin.post(
        f"/api/users/{actor.user['id']}/reset-password", {}
    )
    assert resp.status_code == 200, resp.text
    token = extract_token(outbox[-1]["body"])
    fresh = Actor(actor.email, new_password)
    r = fresh.client.post("/api/auth/reset-password", json={"token": token, "password": new_password})
    assert r.status_code == 200, r.text
    fresh.login()
    return fresh


def test_reset_with_recovery_code_keeps_everything(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "rec-code@vault.example.com")
    hidden_folder = tech.create_item("folder", {"title": "Segreta"}, hidden=True)
    hidden = tech.create_item("credential", {"title": "Mia", "password": "p"}, parent_id=hidden_folder["id"], hidden=True)
    normal = tech.create_item("note", {"title": "Normale"})

    r = tech.post("/api/vault/keys/recovery", {"recovery_private_key": ch.encrypt_private_key(tech.private_key, CODE)})
    assert r.status_code == 200, r.text
    assert r.json()["has_recovery"] is True
    assert r.json()["recovery_private_key"] is None  # handed out only during a reset

    fresh = _reset(superadmin, outbox, tech, "NewPassword456!")
    keys = fresh.get("/api/vault/keys/me").json()
    assert keys["needs_reenroll"] is True and keys["has_recovery"] is True
    # The client opens the recovery copy with the code and re-encrypts with the new password.
    private_key = ch.decrypt_private_key(keys["recovery_private_key"], CODE)
    r = fresh.post("/api/vault/keys/restore", {
        "encrypted_private_key": ch.encrypt_private_key(private_key, "NewPassword456!"),
        "kdf": "PBKDF2-SHA256", "kdf_iterations": ch.TEST_KDF_ITERATIONS,
    })
    assert r.status_code == 200, r.text
    assert r.json()["needs_reenroll"] is False and r.json()["has_recovery"] is True

    fresh.unlock()  # with the new password
    for item, title in ((hidden, "Mia"), (normal, "Normale"), (hidden_folder, "Segreta")):
        found = fresh.find_item(item["id"])
        assert found is not None and found["wrapped_key"], title
        assert fresh.decrypt_meta(found)["title"] == title
    with SessionLocal() as db:
        assert db.query(VaultPendingShare).filter(VaultPendingShare.target_user_id == tech.user["id"]).count() == 0
    # The reset is over: no second restore.
    r = fresh.post("/api/vault/keys/restore", {"encrypted_private_key": "x" * 60})
    assert r.status_code == 409


def test_reset_without_code_hidden_items_are_lost_not_pending(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "rec-nocode@vault.example.com")
    hidden = tech.create_item("note", {"title": "Nascosta"}, hidden=True)
    normal = tech.create_item("note", {"title": "Normale"})
    tech.post("/api/vault/keys/recovery", {"recovery_private_key": ch.encrypt_private_key(tech.private_key, CODE)})

    fresh = _reset(superadmin, outbox, tech, "OtherPassword789!")
    fresh.enroll()  # "I don't have the code": new keypair
    keys = fresh.get("/api/vault/keys/me").json()
    assert keys["has_recovery"] is False  # the old copy belonged to the old keypair
    with SessionLocal() as db:
        pending = {p.item_id for p in db.query(VaultPendingShare).filter(VaultPendingShare.target_user_id == tech.user["id"])}
    assert normal["id"] in pending  # an admin will hand it back
    assert hidden["id"] not in pending  # nobody can: lost, and shown as such
    row = next(i for i in fresh.list_items() if i["id"] == hidden["id"])
    assert row["restore_pending"] is False and row["key_recoverable"] is False


def test_recovery_endpoints_refuse_out_of_place_calls(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "rec-guard@vault.example.com")
    blob = ch.encrypt_private_key(tech.private_key, CODE)
    # No reset pending: restore refused, the password stays the only way in.
    assert tech.post("/api/vault/keys/restore", {"encrypted_private_key": blob}).status_code == 409
    # A reset without a recovery copy: restore refused, re-enroll is the path.
    fresh = _reset(superadmin, outbox, tech, "ThirdPassword123!")
    assert fresh.post("/api/vault/keys/restore", {"encrypted_private_key": blob}).status_code == 409
    # While the reset is pending a recovery copy cannot be set either.
    assert fresh.post("/api/vault/keys/recovery", {"recovery_private_key": blob}).status_code == 409
    # Not enrolled at all.
    newbie = invite_and_activate(superadmin, outbox, "rec-new@vault.example.com", enroll=False)
    assert newbie.post("/api/vault/keys/recovery", {"recovery_private_key": blob}).status_code == 409
