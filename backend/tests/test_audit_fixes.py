"""Regression tests for the security audit of 2026-11 (run-1 findings)."""
import time

import pyotp

from app import security
from app.config import get_settings
from app.database import SessionLocal
from app.models import User, VaultItemKey
from app.security import AUTH_SCHEME_LEGACY, hash_password, verify_password

from . import crypto_helpers as ch
from .conftest import SUPERADMIN_EMAIL, Actor, email_code, invite_and_activate

PASSWORD = "UserPassword123!"


def ak(email: str, password: str = PASSWORD) -> str:
    return security.derive_auth_key(email, password)


def _user(email):
    with SessionLocal() as db:
        return db.query(User).filter_by(email=email).one()


def _login(client, email, secret, scheme=2, legacy=None, totp=None, ip=None):
    body = {"email": email, "password": secret, "scheme": scheme}
    if legacy is not None:
        body["legacy_password"] = legacy
    if totp:
        body["totp_code"] = totp
    headers = {"X-Forwarded-For": ip} if ip else {}
    return client.post("/api/auth/login", json=body, headers=headers)


# ---------- login lockout ----------

def test_legacy_password_on_migrated_account_is_counted(superadmin, outbox):
    email = "fix-probe@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    client = Actor(email, PASSWORD).client
    for _ in range(get_settings().login_max_failures):
        assert _login(client, email, ak(email, "Sbagliata123!"), legacy="x").status_code == 401
    assert _user(email).locked_until is not None
    # Locked: even the right key is refused now.
    assert _login(client, email, ak(email)).status_code == 401


def test_wrong_totp_counts_toward_lockout(superadmin, outbox):
    email = "fix-totp@vault.example.com"
    user = invite_and_activate(superadmin, outbox, email)
    secret = user.post("/api/auth/mfa/setup", {"password": PASSWORD}).json()["secret"]
    assert user.post("/api/auth/mfa/enable", {
        "code": pyotp.TOTP(secret).now(), "email_code": email_code(user, outbox, "mfa_enable"),
    }).status_code == 200

    client = Actor(email, PASSWORD).client
    now = time.time()
    valid = {pyotp.TOTP(secret).at(now + d * 30) for d in (-1, 0, 1)}
    wrong = next(c for c in ("000000", "111111", "222222", "333333") if c not in valid)
    for _ in range(get_settings().login_max_failures):
        assert _login(client, email, ak(email), totp=wrong).status_code == 401
    assert _user(email).locked_until is not None


def test_legacy_upgrade_refuses_a_key_not_derived_from_the_password(superadmin, outbox):
    email = "fix-upgrade@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    with SessionLocal() as db:
        u = db.query(User).filter_by(email=email).one()
        u.password_hash = hash_password(PASSWORD)
        u.auth_scheme = AUTH_SCHEME_LEGACY
        db.commit()
    client = Actor(email, PASSWORD).client
    chosen = "A" * 43 + "="
    assert _login(client, email, chosen, legacy=PASSWORD).status_code == 401
    u = _user(email)
    assert u.auth_scheme == AUTH_SCHEME_LEGACY and verify_password(PASSWORD, u.password_hash)
    # The genuine pair still migrates the account.
    assert _login(client, email, ak(email), legacy=PASSWORD).status_code == 200


# ---------- password-reset code budget ----------

def test_anonymous_guesses_cannot_burn_the_owners_reset_budget(superadmin, outbox):
    email = "fix-reset@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    attacker = Actor(email, PASSWORD).client
    bad = {"X-Forwarded-For": "203.0.113.9"}
    for _ in range(5):
        assert attacker.post("/api/auth/forgot-password", json={"email": email}, headers=bad).status_code == 200
        for _ in range(5):
            r = attacker.post(
                "/api/auth/reset-password",
                json={"email": email, "code": "000000", "password": "NuovaPassword123!"},
                headers=bad,
            )
            assert r.status_code == 400

    victim = Actor(email, PASSWORD).client
    sent = len(outbox)
    good = {"X-Forwarded-For": "198.51.100.7"}
    assert victim.post("/api/auth/forgot-password", json={"email": email}, headers=good).status_code == 200
    assert len(outbox) == sent + 1, "the owner must still receive a code"
    from .conftest import extract_code

    code = extract_code(outbox[-1]["body"])
    r = victim.post(
        "/api/auth/reset-password",
        json={"email": email, "code": code, "password": "NuovaPassword123!"},
        headers=good,
    )
    assert r.status_code == 200, r.text


# ---------- creator keys ----------

def _has_access(actor: Actor, item_id: int) -> bool:
    return actor.find_item(item_id) is not None


def test_member_removed_from_group_loses_items_they_created(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "fix-grp-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "fix-grp-b@vault.example.com")
    group = superadmin.create_group("Fix Team")
    superadmin.add_group_member(group["id"], alice)
    superadmin.add_group_member(group["id"], bob)

    root = alice.create_item("folder", {"title": "Del team"})
    alice.share_with_group(root, group["id"], "write")
    item = bob.create_item("credential", {"title": "di Bob", "password": "pw"}, parent_id=root["id"])
    assert bob.decrypt_meta(bob.find_item(item["id"]))["title"] == "di Bob"

    superadmin.remove_group_members_with_rotation(group["id"], [bob.user["id"]])
    assert not _has_access(bob, item["id"])
    assert bob.patch(f"/api/vault/items/{item['id']}", {"meta_ciphertext": "x"}).status_code in (403, 404)
    assert _has_access(alice, item["id"])


def test_group_revoke_removes_items_the_member_created(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "fix-rev-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "fix-rev-b@vault.example.com")
    group = superadmin.create_group("Fix Revoke")
    superadmin.add_group_member(group["id"], bob)

    root = alice.create_item("folder", {"title": "Condivisa col team"})
    alice.share_with_group(root, group["id"], "write")
    item = bob.create_item("credential", {"title": "x", "password": "pw"}, parent_id=root["id"])
    resp = alice.post(f"/api/vault/shares/{root['id']}/revoke", {"group_id": group["id"], "recursive": True})
    assert resp.status_code == 200, resp.text
    assert not _has_access(bob, item["id"])


def test_demoted_admin_loses_items_created_through_the_role(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "fix-dem-t@vault.example.com")
    adm = invite_and_activate(superadmin, outbox, "fix-dem-a@vault.example.com", role="admin")
    superadmin.fulfill_pending()
    folder = tech.create_item("folder", {"title": "Privata"})
    superadmin.fulfill_pending()
    adm.fulfill_pending()
    item = adm.create_item("credential", {"title": "dell'admin", "password": "pw"}, parent_id=folder["id"])
    with SessionLocal() as db:
        key = db.query(VaultItemKey).filter_by(item_id=item["id"], user_id=adm.user["id"]).one()
        assert key.auto is True
    assert superadmin.patch(f"/api/users/{adm.user['id']}", {"role": "technician"}).status_code == 200
    # Demotion ends the sessions: sign in again as the ex-admin.
    again = Actor(adm.email, adm.password)
    again.login()
    assert not _has_access(again, item["id"])
    assert _has_access(tech, item["id"])


# ---------- grants chosen by a writer who is not the owner ----------

def test_writer_cannot_grant_access_to_someone_the_folder_does_not_reach(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "fix-mint-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "fix-mint-b@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, "fix-mint-c@vault.example.com")
    root = alice.create_item("folder", {"title": "Di Alice"})
    alice.share_with_user(root, bob, "write")

    rec = bob.get("/api/vault/items/recipients", params={"parent_id": root["id"]}).json()
    item_key = ch.new_item_key()
    keys = [
        {"user_id": r["user_id"], "permission": "write" if r["user_id"] == bob.user["id"] else r["permission"],
         "wrapped_key": ch.wrap_key(ch.public_key_from_b64(r["public_key"]), item_key)}
        for r in rec["users"]
    ]
    keys.append({"user_id": carol.user["id"], "permission": "write",
                 "wrapped_key": ch.wrap_key(carol.public_key, item_key)})
    resp = bob.post("/api/vault/items", {
        "item_type": "credential", "parent_id": root["id"], "hidden": False,
        "meta_ciphertext": ch.encrypt_meta(item_key, {"title": "x"}), "content_ciphertext": None,
        "keys": keys, "group_keys": [],
    })
    assert resp.status_code == 403, resp.text
    # The normal client, wrapping only for /recipients, is unaffected.
    assert bob.create_item("credential", {"title": "ok", "password": "pw"}, parent_id=root["id"])


# ---------- pre-auth body ----------

def test_large_body_without_a_session_is_refused_before_parsing(superadmin):
    big = '{"user_ids":[' + ",".join(["[]"] * 40_000) + "]}"
    anon = Actor(SUPERADMIN_EMAIL, "x").client
    for cookies in ({}, {"vault_session": "forged"}):
        anon.cookies.clear()
        for k, v in cookies.items():
            anon.cookies.set(k, v)
        r = anon.post("/api/groups/1/members/remove-batch", content=big,
                      headers={"content-type": "application/json"})
        assert r.status_code == 401
    # A signed-in user is not affected by the pre-auth limit.
    r = superadmin.client.post("/api/groups/999/members/remove-batch", content=big,
                               headers={"content-type": "application/json", **superadmin._headers()})
    assert r.status_code != 401
