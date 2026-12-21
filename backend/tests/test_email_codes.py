"""Email verification codes on sensitive actions (app/verification.py)."""
from concurrent.futures import ThreadPoolExecutor

from app import verification
from app.database import SessionLocal
from app.models import VerificationCode

from . import crypto_helpers as ch
from .conftest import (
    SUPERADMIN_EMAIL,
    SUPERADMIN_PASSWORD,
    Actor,
    email_code,
    extract_code,
    invite_and_activate,
)

NEW_PASSWORD = "NewRootPassword456!"


def _change_password(actor: Actor, code: str | None):
    body = {
        "current_password": SUPERADMIN_PASSWORD,
        "new_password": NEW_PASSWORD,
        "encrypted_private_key": ch.encrypt_private_key(actor.private_key, NEW_PASSWORD),
        "kdf_iterations": ch.TEST_KDF_ITERATIONS,
    }
    if code is not None:
        body["email_code"] = code
    return actor.post("/api/auth/change-password", body)


def _wrong(code: str) -> str:
    return f"{(int(code) + 1) % 1_000_000:06d}"


def test_change_password_needs_the_emailed_code(superadmin, outbox):
    r = _change_password(superadmin, None)
    assert r.status_code == 400 and r.json()["error"] == "email_code"

    code = email_code(superadmin, outbox, "password_change")
    assert outbox[-1]["to"] == SUPERADMIN_EMAIL
    assert "http" not in outbox[-1]["body"]  # nothing to click
    r = _change_password(superadmin, _wrong(code))
    assert r.status_code == 400 and r.json()["error"] == "email_code"
    # A wrong guess does not burn the code (up to MAX_ATTEMPTS).
    assert _change_password(superadmin, code).status_code == 200
    # Spent: the same code does not work twice.
    with SessionLocal() as db:
        assert db.query(VerificationCode).filter(VerificationCode.used_at.is_(None)).count() == 0


def test_change_password_signs_out_every_other_session(superadmin, outbox):
    other = Actor(SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD)
    other.login()
    assert other.get("/api/auth/me").status_code == 200

    code = email_code(superadmin, outbox, "password_change")
    assert _change_password(superadmin, code).status_code == 200
    assert other.get("/api/auth/me").status_code == 401
    assert superadmin.get("/api/auth/me").status_code == 200


def test_a_refused_change_does_not_spend_the_code(superadmin, outbox):
    code = email_code(superadmin, outbox, "password_change")
    r = superadmin.post("/api/auth/change-password", {
        "current_password": "wrong-password", "new_password": NEW_PASSWORD, "email_code": code,
    })
    assert r.status_code == 401
    assert _change_password(superadmin, code).status_code == 200


def test_too_many_wrong_guesses_burn_the_code(superadmin, outbox):
    code = email_code(superadmin, outbox, "password_change")
    for _ in range(verification.MAX_ATTEMPTS):
        assert _change_password(superadmin, _wrong(code)).status_code == 400
    assert _change_password(superadmin, code).status_code == 400


def test_daily_cap_stops_issuing_and_checking(superadmin, outbox):
    for _ in range(verification.MAX_FAILURES_PER_DAY // verification.MAX_ATTEMPTS):
        code = email_code(superadmin, outbox, "password_change")
        for _ in range(verification.MAX_ATTEMPTS):
            _change_password(superadmin, _wrong(code))
    r = superadmin.post("/api/auth/verification-code", {"purpose": "password_change"})
    assert r.status_code == 400 and r.json()["error"] == "email_code"


def test_a_code_confirms_only_its_own_action(superadmin, outbox):
    code = email_code(superadmin, outbox, "recovery_code")
    assert _change_password(superadmin, code).status_code == 400


def test_only_the_hmac_is_stored(superadmin, outbox):
    code = email_code(superadmin, outbox, "password_change")
    with SessionLocal() as db:
        row = db.query(VerificationCode).one()
        assert code not in row.code_hash


def test_forgotten_password_reset_by_code(db_reset, outbox):
    client = Actor(SUPERADMIN_EMAIL, NEW_PASSWORD).client
    assert client.post("/api/auth/forgot-password", json={"email": SUPERADMIN_EMAIL}).status_code == 200
    mail = outbox[-1]
    assert mail["to"] == SUPERADMIN_EMAIL and "token=" not in mail["body"]
    code = extract_code(mail["body"])

    body = {"email": SUPERADMIN_EMAIL, "password": NEW_PASSWORD}
    r = client.post("/api/auth/reset-password", json={**body, "code": _wrong(code)})
    assert r.status_code == 400 and r.json()["error"] == "email_code"
    # An unknown address reads exactly like a wrong code.
    ghost = client.post("/api/auth/reset-password", json={**body, "email": "ghost@vault.example.com", "code": code})
    assert ghost.status_code == 400 and ghost.json() == r.json()

    assert client.post("/api/auth/reset-password", json={**body, "code": code}).status_code == 200
    Actor(SUPERADMIN_EMAIL, NEW_PASSWORD).login()
    # Spent with the reset.
    again = client.post("/api/auth/reset-password", json={**body, "password": "YetAnother789!", "code": code})
    assert again.status_code == 400


def test_a_new_request_voids_the_previous_code(db_reset, outbox):
    client = Actor(SUPERADMIN_EMAIL, NEW_PASSWORD).client
    client.post("/api/auth/forgot-password", json={"email": SUPERADMIN_EMAIL})
    first = extract_code(outbox[-1]["body"])
    client.post("/api/auth/forgot-password", json={"email": SUPERADMIN_EMAIL})
    second = extract_code(outbox[-1]["body"])
    body = {"email": SUPERADMIN_EMAIL, "password": NEW_PASSWORD}
    if first != second:
        assert client.post("/api/auth/reset-password", json={**body, "code": first}).status_code == 400
    assert client.post("/api/auth/reset-password", json={**body, "code": second}).status_code == 200


def test_replacing_the_recovery_code_needs_the_emailed_code(superadmin, outbox):
    blob = ch.encrypt_private_key(superadmin.private_key, "ABCD-EFGH-IJKL-MNOP")
    # The first copy (made at the first unlock) needs none.
    assert superadmin.post("/api/vault/keys/recovery", {"recovery_private_key": blob}).status_code == 200
    r = superadmin.post("/api/vault/keys/recovery", {"recovery_private_key": blob})
    assert r.status_code == 400 and r.json()["error"] == "email_code"
    code = email_code(superadmin, outbox, "recovery_code")
    r = superadmin.post("/api/vault/keys/recovery", {"recovery_private_key": blob, "email_code": code})
    assert r.status_code == 200, r.text


def test_promoting_to_admin_needs_a_code_for_that_user(superadmin, outbox):
    frank = invite_and_activate(superadmin, outbox, "frank@vault.example.com")
    grace = invite_and_activate(superadmin, outbox, "grace@vault.example.com")
    r = superadmin.patch(f"/api/users/{frank.user['id']}", {"role": "admin"})
    assert r.status_code == 400 and r.json()["error"] == "email_code"

    code = email_code(superadmin, outbox, "admin_role", target_user_id=frank.user["id"])
    # Asked for Frank: does not promote Grace.
    assert superadmin.patch(f"/api/users/{grace.user['id']}", {"role": "admin", "email_code": code}).status_code == 400
    r = superadmin.patch(f"/api/users/{frank.user['id']}", {"role": "admin", "email_code": code})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    # Demoting needs no code.
    assert superadmin.patch(f"/api/users/{frank.user['id']}", {"role": "technician"}).status_code == 200


def test_inviting_an_admin_needs_a_code_a_user_does_not(superadmin, outbox):
    r = superadmin.post("/api/users", {"email": "new-admin@vault.example.com", "role": "admin"})
    assert r.status_code == 400 and r.json()["error"] == "email_code"
    assert superadmin.post("/api/users", {"email": "new-user@vault.example.com", "role": "technician"}).status_code == 201
    invite_and_activate(superadmin, outbox, "new-admin@vault.example.com", role="admin")


def test_superadmin_transfer_needs_a_code(superadmin, outbox):
    nuovo = invite_and_activate(superadmin, outbox, "next-sa@vault.example.com", role="admin")
    r = superadmin.post(f"/api/users/{nuovo.user['id']}/superadmin", {})
    assert r.status_code == 400 and r.json()["error"] == "email_code"
    code = email_code(superadmin, outbox, "superadmin", target_user_id=nuovo.user["id"])
    assert superadmin.post(f"/api/users/{nuovo.user['id']}/superadmin", {"email_code": code}).status_code == 200


def test_admin_codes_go_to_the_acting_admin_only(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "tech-codes@vault.example.com")
    for purpose in ("admin_role", "superadmin"):
        r = tech.post("/api/auth/verification-code", {"purpose": purpose, "target_user_id": superadmin.user["id"]})
        assert r.status_code == 403, purpose
    email_code(superadmin, outbox, "admin_role", target_user_id=tech.user["id"])
    assert outbox[-1]["to"] == SUPERADMIN_EMAIL
    assert tech.email not in [m["to"] for m in outbox[-1:]]


def test_reset_disable_delete_another_user_need_no_code(superadmin, outbox):
    # The owner's choice: a confirmation in the UI is enough for these three.
    # The reset link still goes only to the user's mailbox, never to the admin.
    tech = invite_and_activate(superadmin, outbox, "tech-admin-acts@vault.example.com")
    uid = tech.user["id"]
    r = superadmin.post(f"/api/users/{uid}/reset-password", {})
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert outbox[-1]["to"] == tech.email and "/reset-password?token=" in outbox[-1]["body"]
    assert superadmin.patch(f"/api/users/{uid}", {"is_active": False}).status_code == 200
    assert superadmin.patch(f"/api/users/{uid}", {"is_active": True}).status_code == 200
    assert superadmin.delete(f"/api/users/{uid}").status_code == 200


def test_a_reset_whose_email_fails_is_undone(superadmin, outbox, monkeypatch):
    from app import emailer
    tech = invite_and_activate(superadmin, outbox, "reset-mail-down@vault.example.com")
    tech_session = Actor(tech.email, tech.password)
    tech_session.login()

    def broken(*_a, **_k):
        raise emailer.EmailDeliveryError("down")

    monkeypatch.setattr(emailer, "_send", broken)
    r = superadmin.post(f"/api/users/{tech.user['id']}/reset-password", {})
    assert r.status_code == 502 and "reset_link" not in r.text
    # Nothing happened: the user's session and password still work.
    assert tech_session.get("/api/auth/me").status_code == 200


def test_reset_is_not_an_oracle_for_the_current_password(db_reset, outbox):
    """Without the right code, guessing the CURRENT password as the new one must
    read exactly like any other wrong code (the "must differ" check comes after)."""
    client = Actor(SUPERADMIN_EMAIL, NEW_PASSWORD).client
    client.post("/api/auth/forgot-password", json={"email": SUPERADMIN_EMAIL})
    code = extract_code(outbox[-1]["body"])
    right_guess = client.post("/api/auth/reset-password", json={
        "email": SUPERADMIN_EMAIL, "password": SUPERADMIN_PASSWORD, "code": _wrong(code)})
    wrong_guess = client.post("/api/auth/reset-password", json={
        "email": SUPERADMIN_EMAIL, "password": "NotThePassword1!", "code": _wrong(code)})
    assert right_guess.status_code == wrong_guess.status_code == 400
    assert right_guess.json() == wrong_guess.json()
    # With the right code, "must differ" applies and does not spend the code.
    same = client.post("/api/auth/reset-password", json={
        "email": SUPERADMIN_EMAIL, "password": SUPERADMIN_PASSWORD, "code": code})
    assert same.status_code == 400 and "diversa" in same.json()["detail"]
    ok = client.post("/api/auth/reset-password", json={
        "email": SUPERADMIN_EMAIL, "password": NEW_PASSWORD, "code": code})
    assert ok.status_code == 200


def test_reset_hides_the_daily_cap(db_reset, outbox):
    client = Actor(SUPERADMIN_EMAIL, NEW_PASSWORD).client
    body = {"email": SUPERADMIN_EMAIL, "password": NEW_PASSWORD, "code": "000000"}
    for _ in range(verification.MAX_FAILURES_PER_DAY // verification.MAX_ATTEMPTS):
        client.post("/api/auth/forgot-password", json={"email": SUPERADMIN_EMAIL})
        code = extract_code(outbox[-1]["body"])
        for _ in range(verification.MAX_ATTEMPTS):
            client.post("/api/auth/reset-password", json={**body, "code": _wrong(code)})
    capped = client.post("/api/auth/reset-password", json=body)
    ghost = client.post("/api/auth/reset-password", json={**body, "email": "ghost@vault.example.com"})
    assert capped.status_code == ghost.status_code == 400 and capped.json() == ghost.json()


def test_a_failed_send_keeps_the_previous_code(superadmin, outbox, monkeypatch):
    from app import emailer

    code = email_code(superadmin, outbox, "password_change")

    def broken(*_a, **_k):
        raise emailer.EmailDeliveryError("down")

    monkeypatch.setattr(emailer, "_send", broken)
    r = superadmin.post("/api/auth/verification-code", {"purpose": "password_change"})
    assert r.status_code == 502
    assert _change_password(superadmin, code).status_code == 200


def test_an_empty_code_costs_no_attempt(superadmin, outbox):
    code = email_code(superadmin, outbox, "password_change")
    for _ in range(verification.MAX_ATTEMPTS + 2):
        assert _change_password(superadmin, None).status_code == 400
    assert _change_password(superadmin, code).status_code == 200


# Parallel requests on one code: attempts reserved atomically, a right code spent once.
def _parallel_body(actor, code):
    return {"current_password": SUPERADMIN_PASSWORD, "new_password": "NewRootPassword456!",
            "encrypted_private_key": ch.encrypt_private_key(actor.private_key, "NewRootPassword456!"),
            "kdf_iterations": ch.TEST_KDF_ITERATIONS, "email_code": code}

def test_parallel_wrong_guesses_respect_the_limit(superadmin, outbox):
    code = email_code(superadmin, outbox, "password_change")
    wrong = [f"{(int(code) + i) % 1_000_000:06d}" for i in range(1, 31)]
    body0 = _parallel_body(superadmin, code)
    def go(c):
        return superadmin.post("/api/auth/change-password", {**body0, "email_code": c}).status_code
    with ThreadPoolExecutor(10) as ex:
        codes = list(ex.map(go, wrong))
    assert set(codes) == {400}
    with SessionLocal() as db:
        assert db.query(VerificationCode).one().attempts == verification.MAX_ATTEMPTS
    assert go(code) == 400  # exhausted

def test_parallel_right_code_is_spent_once(superadmin, outbox):
    code = email_code(superadmin, outbox, "recovery_code")
    blob = ch.encrypt_private_key(superadmin.private_key, "ABCD-EFGH-IJKL-MNOP")
    superadmin.post("/api/vault/keys/recovery", {"recovery_private_key": blob})  # first copy, no code
    code = email_code(superadmin, outbox, "recovery_code")
    def go(_):
        return superadmin.post("/api/vault/keys/recovery", {"recovery_private_key": blob, "email_code": code}).status_code
    with ThreadPoolExecutor(6) as ex:
        res = list(ex.map(go, range(6)))
    assert res.count(200) == 1
