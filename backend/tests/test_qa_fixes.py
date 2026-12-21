"""Fixes from the QA run: lost updates, lockout after a reset, a demoted admin's
open session, and an audit log searchable by what it shows."""
import threading
import time
from datetime import timedelta

from app.database import SessionLocal
from app.models import User, utcnow

from .conftest import Actor, email_code, extract_code, invite_and_activate


def _save(actor: Actor, item: dict, version: int):
    return actor.patch(
        f"/api/vault/items/{item['id']}",
        {"meta_ciphertext": item["meta_ciphertext"], "version": version},
    )


def test_a_stale_version_is_refused(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "stale@vault.example.com")
    item = alice.create_item("credential", {"title": "Wifi", "password": "pw"})

    first = _save(alice, item, item["version"])
    assert first.status_code == 200 and first.json()["version"] == item["version"] + 1
    late = _save(alice, item, item["version"])
    assert late.status_code == 409
    assert "modificato nel frattempo" in late.json()["detail"]


def test_two_saves_at_the_same_moment_one_wins(superadmin, outbox):
    # The version was read, compared and then bumped in Python: two saves in
    # flight together both passed the check and the second silently undid the
    # first.
    alice = invite_and_activate(superadmin, outbox, "race@vault.example.com")
    item = alice.create_item("credential", {"title": "Wifi", "password": "pw"})
    tabs = [Actor(alice.email, alice.password) for _ in range(2)]
    for tab in tabs:
        tab.login()

    start = threading.Barrier(len(tabs))
    codes: list[int] = []

    def save(tab: Actor) -> None:
        start.wait()
        codes.append(_save(tab, item, item["version"]).status_code)

    threads = [threading.Thread(target=save, args=(t,)) for t in tabs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200, 409]
    assert alice.find_item(item["id"])["version"] == item["version"] + 1


def test_a_password_reset_lifts_the_lockout(superadmin, outbox):
    # Locked out by wrong guesses, the user resets the password — and the new
    # one was refused too until the lockout ran out, so the reset looked broken.
    tech = invite_and_activate(superadmin, outbox, "locked@vault.example.com")
    with SessionLocal() as db:
        u = db.get(User, tech.user["id"])
        u.locked_until = utcnow() + timedelta(minutes=15)
        u.failed_login_count = 3
        db.commit()

    client = Actor(tech.email, "x").client
    assert client.post("/api/auth/forgot-password", json={"email": tech.email}).status_code == 200
    mail = outbox[-1]["body"]
    # Asking for that code takes only the address: it says nothing about the password.
    assert "puoi ignorare questa email" in mail and "qualcuno conosce la tua password" not in mail
    new_password = "BrandNewPassword789!"
    r = client.post(
        "/api/auth/reset-password",
        json={"email": tech.email, "code": extract_code(mail), "password": new_password},
    )
    assert r.status_code == 200, r.text

    Actor(tech.email, new_password).login()
    with SessionLocal() as db:
        u = db.get(User, tech.user["id"])
        assert u.locked_until is None and u.failed_login_count == 0


def test_demoting_an_admin_signs_them_out(superadmin, outbox):
    # Demoted but still signed in, the ex-admin kept the admin menus until a reload.
    ex = invite_and_activate(superadmin, outbox, "exadmin@vault.example.com", role="admin")
    assert ex.get("/api/auth/me").status_code == 200
    r = superadmin.patch(f"/api/users/{ex.user['id']}", {"role": "technician"})
    assert r.status_code == 200, r.text
    assert ex.get("/api/auth/me").status_code == 401


def test_promoting_keeps_the_session(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "promoted@vault.example.com")
    code = email_code(superadmin, outbox, "admin_role", target_user_id=tech.user["id"])
    r = superadmin.patch(f"/api/users/{tech.user['id']}", {"role": "admin", "email_code": code})
    assert r.status_code == 200, r.text
    me = tech.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["role"] == "admin"


def test_audit_names_the_target_and_finds_it(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "tech51@vault.example.com")
    code = email_code(superadmin, outbox, "admin_role", target_user_id=tech.user["id"])
    assert superadmin.patch(
        f"/api/users/{tech.user['id']}", {"role": "admin", "email_code": code}
    ).status_code == 200

    def search(**params) -> list[dict]:
        r = superadmin.get("/api/audit", params=params)
        assert r.status_code == 200, r.text
        return [row for row in r.json() if row["action"] == "role_changed"]

    # By the target's name or email: the row is about them, not by them.
    for q in ("tech51", "tech51@vault"):
        rows = search(q=q)
        assert [row["target_id"] for row in rows] == [tech.user["id"]], q
        assert rows[0]["target_label"] == "tech51 (tech51@vault.example.com)"
    # By the actor's email.
    assert search(q=superadmin.email)
    # By the Italian label the page shows: the client sends the matching codes.
    assert search(q="Ruolo", q_action=["role_changed"])
    assert not search(q="Ruolo")


def test_mfa_disable_needs_the_email_code(superadmin, outbox):
    # Turning the second factor off needs password + TOTP + a code from the
    # mailbox, like turning it on.
    import pyotp
    from .conftest import SUPERADMIN_PASSWORD
    secret = superadmin.post("/api/auth/mfa/setup", {"password": SUPERADMIN_PASSWORD}).json()["secret"]
    totp = pyotp.TOTP(secret)
    step = int(time.time()) // totp.interval
    assert superadmin.post("/api/auth/mfa/enable", {
        "code": totp.at(step * totp.interval),
        "email_code": email_code(superadmin, outbox, "mfa_enable")}).status_code == 200
    body = {"password": SUPERADMIN_PASSWORD, "code": totp.at((step + 1) * totp.interval)}
    refused = superadmin.post("/api/auth/mfa/disable", body)
    assert refused.status_code == 400 and refused.json()["error"] == "email_code"
    # A code asked for enabling does not confirm disabling.
    wrong = superadmin.post("/api/auth/mfa/disable", {**body, "email_code": email_code(superadmin, outbox, "mfa_enable")})
    assert wrong.status_code == 400 and wrong.json()["error"] == "email_code"
    ok = superadmin.post("/api/auth/mfa/disable", {**body, "email_code": email_code(superadmin, outbox, "mfa_disable")})
    assert ok.status_code == 200, ok.text
    with SessionLocal() as db:
        assert db.get(User, superadmin.user["id"]).mfa_enabled is False
