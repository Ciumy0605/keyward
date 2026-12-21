import time

import pyotp
import pytest

from .conftest import SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD, Actor, email_code, invite_and_activate


def _code_for_next_step(secret: str) -> str:
    """A code from the following timestep — still inside the tolerance window,
    but a different step, so it is not a replay of the one just used."""
    return pyotp.TOTP(secret).at(int(time.time()) + 30)


def test_login_ok_and_wrong_password(db_reset):
    actor = Actor(SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD)
    actor.login()
    assert actor.user["is_superadmin"] is True

    bad = Actor(SUPERADMIN_EMAIL, "wrong-password")
    bad.login(expect=401)


def test_csrf_required_on_mutations(superadmin):
    # Session cookie present but no CSRF header â†’ 403.
    resp = superadmin.client.post(
        "/api/groups",
        json={"name": "x", "public_key": "a" * 200, "wrapped_group_private_key": "b" * 100},
    )
    assert resp.status_code == 403
    assert "CSRF" in resp.json()["detail"]


def test_csrf_token_must_match_the_session(superadmin):
    """An attacker who can write the CSRF cookie could otherwise pick its value
    and echo it in the header, satisfying a cookie-vs-header comparison. The
    token is checked against the one held on the session, so a self-chosen
    pair is refused."""
    forged = "attacker-chosen-value"
    superadmin.client.cookies.set("vault_csrf", forged)
    resp = superadmin.client.post(
        "/api/groups",
        json={"name": "x", "public_key": "a" * 200, "wrapped_group_private_key": "b" * 100},
        headers={"x-csrf-token": forged},  # cookie == header, but not the session's
    )
    assert resp.status_code == 403
    assert "CSRF" in resp.json()["detail"]


def test_session_expiry_slides_while_in_use(superadmin):
    """The window used to be fixed at sign-in, so continuous work still ended in
    a forced login. Using the session past the halfway mark pushes it out."""
    from datetime import timedelta

    from app.database import SessionLocal
    from app.models import Session as SessionModel, utcnow

    with SessionLocal() as db:
        sess = db.query(SessionModel).order_by(SessionModel.id.desc()).first()
        # Wind it down to just under half the window, where renewal starts.
        sess.expires_at = utcnow() + timedelta(hours=5)
        db.commit()
        before = sess.expires_at

    assert superadmin.get("/api/users").status_code == 200

    with SessionLocal() as db:
        after = db.query(SessionModel).order_by(SessionModel.id.desc()).first().expires_at
    assert after > before


def test_session_stops_sliding_at_the_absolute_ceiling(superadmin):
    """Renewal is capped from sign-in, so a session cannot be kept alive for
    ever by touching it."""
    from datetime import timedelta

    from app.config import get_settings
    from app.database import SessionLocal
    from app.models import Session as SessionModel, utcnow

    ceiling_hours = get_settings().session_absolute_max_hours
    with SessionLocal() as db:
        sess = db.query(SessionModel).order_by(SessionModel.id.desc()).first()
        # Created long ago: the ceiling has already been reached.
        sess.created_at = utcnow() - timedelta(hours=ceiling_hours)
        sess.expires_at = utcnow() + timedelta(hours=1)
        db.commit()
        before = sess.expires_at

    assert superadmin.get("/api/users").status_code == 200

    with SessionLocal() as db:
        after = db.query(SessionModel).order_by(SessionModel.id.desc()).first().expires_at
    assert after == before  # refused to move


def test_superadmin_guards(superadmin, outbox):
    other_admin = invite_and_activate(superadmin, outbox, "admin2@vault.example.com", role="admin")
    sa_id = superadmin.user["id"]

    # Demote, disable, delete: all rejected even when attempted by an admin.
    resp = other_admin.patch(f"/api/users/{sa_id}", {"role": "technician"})
    assert resp.status_code == 403
    resp = other_admin.patch(f"/api/users/{sa_id}", {"is_active": False})
    assert resp.status_code == 403
    resp = other_admin.delete(f"/api/users/{sa_id}")
    assert resp.status_code == 403

    # Harmless updates still allowed.
    resp = other_admin.patch(f"/api/users/{sa_id}", {"display_name": "Root"})
    assert resp.status_code == 200


def test_technician_cannot_manage_users(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "tech@vault.example.com")
    resp = tech.post("/api/users", {"email": "x@vault.example.com", "role": "technician"})
    assert resp.status_code == 403
    resp = tech.delete(f"/api/users/{superadmin.user['id']}")
    assert resp.status_code == 403


def test_forgot_password_no_enumeration(db_reset, outbox):
    client = Actor("whoever@vault.example.com", "x").client
    r1 = client.post("/api/auth/forgot-password", json={"email": SUPERADMIN_EMAIL})
    r2 = client.post("/api/auth/forgot-password", json={"email": "ghost@vault.example.com"})
    assert r1.status_code == r2.status_code == 200
    assert r1.json() == r2.json()
    # Email sent only for the real account.
    assert len(outbox) == 1 and outbox[0]["to"] == SUPERADMIN_EMAIL


def test_change_password_rewraps_private_key(superadmin, outbox):
    from . import crypto_helpers as ch
    from .conftest import email_code

    new_password = "NewRootPassword456!"
    code = email_code(superadmin, outbox, "password_change")
    resp = superadmin.post(
        "/api/auth/change-password",
        {
            "current_password": SUPERADMIN_PASSWORD,
            "new_password": new_password,
            "encrypted_private_key": ch.encrypt_private_key(superadmin.private_key, new_password),
            "kdf_iterations": ch.TEST_KDF_ITERATIONS,
            "email_code": code,
        },
    )
    assert resp.status_code == 200, resp.text

    again = Actor(SUPERADMIN_EMAIL, new_password)
    again.login()
    keys = again.unlock()  # decrypts with the NEW password â†’ no re-enroll needed
    assert keys["needs_reenroll"] is False


def test_mfa_flow(superadmin, outbox):
    setup = superadmin.post("/api/auth/mfa/setup", {"password": SUPERADMIN_PASSWORD})
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    code = pyotp.TOTP(secret).now()
    # Without the code from the mailbox, MFA does not switch on.
    refused = superadmin.post("/api/auth/mfa/enable", {"code": code})
    assert refused.status_code == 400 and refused.json()["error"] == "email_code"
    resp = superadmin.post("/api/auth/mfa/enable", {
        "code": code, "email_code": email_code(superadmin, outbox, "mfa_enable")})
    assert resp.status_code == 200

    # Login without code â†’ mfa_required, no session.
    fresh = Actor(SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD)
    r = fresh.login()
    assert r.json()["mfa_required"] is True
    assert fresh.csrf is None

    # Login with a code â†’ full session. It must come from a later timestep than
    # the one spent on enable: a used code is burnt (see the replay test below).
    fresh2 = Actor(SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD)
    fresh2.login(totp_code=_code_for_next_step(secret))
    assert fresh2.user is not None


def test_totp_code_cannot_be_replayed(superadmin, outbox):
    """A TOTP code stays valid for its whole window, so accepting it twice would
    let anyone who observed it reuse it. The second attempt must fail."""
    setup = superadmin.post("/api/auth/mfa/setup", {"password": SUPERADMIN_PASSWORD})
    secret = setup.json()["secret"]
    totp = pyotp.TOTP(secret)
    # Pin both codes to explicit steps: even if the clock rolls over mid-test
    # they stay inside the Â±1 tolerance window, so this can't go flaky.
    step = int(time.time()) // totp.interval
    enable_code = totp.at(step * totp.interval)
    login_code = totp.at((step + 1) * totp.interval)
    assert superadmin.post("/api/auth/mfa/enable", {
        "code": enable_code, "email_code": email_code(superadmin, outbox, "mfa_enable")}).status_code == 200

    first = Actor(SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD)
    first.login(totp_code=login_code)
    assert first.user is not None

    # Same code again, still well within its validity window â†’ rejected.
    second = Actor(SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD)
    second.login(totp_code=login_code, expect=401)
    assert second.user is None


def test_inactive_user_cannot_login(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "off@vault.example.com")
    resp = superadmin.patch(
        f"/api/users/{tech.user['id']}",
        {"is_active": False},
    )
    assert resp.status_code == 200
    again = Actor("off@vault.example.com", "UserPassword123!")
    again.login(expect=403)


def test_deleting_a_user_anonymises_their_audit_trail(superadmin, outbox):
    """GDPR erasure (art. 17): the audit trail must keep WHAT happened, not WHO.

    Deleting a user drops the author link on their own rows and scrubs their
    email out of any details an earlier event left behind — while the security
    record itself (action, timestamp, IP) survives.
    """
    from app.database import SessionLocal
    from app.models import AuditLog

    email = "eraseme@vault.example.com"
    victim = invite_and_activate(superadmin, outbox, email)
    victim_id = victim.user["id"]
    # An action of their own, so the trail holds rows authored by them.
    victim.create_item("credential", {"title": "Sua", "password": "pw"})

    with SessionLocal() as db:
        assert db.query(AuditLog).filter(AuditLog.user_id == victim_id).count() > 0
        assert db.query(AuditLog).filter(AuditLog.details.contains(email)).count() > 0

    resp = superadmin.delete(f"/api/users/{victim_id}")
    assert resp.status_code == 200, resp.text

    with SessionLocal() as db:
        # Nothing points at the erased person any more...
        assert db.query(AuditLog).filter(AuditLog.user_id == victim_id).count() == 0
        assert db.query(AuditLog).filter(AuditLog.details.contains(email)).count() == 0
        # ...but the trail is still there, deletion included.
        assert db.query(AuditLog).filter(AuditLog.action == "user_deleted").count() == 1


def test_emails_link_to_the_published_address(superadmin, outbox, monkeypatch):
    """Invitations and resets must point at PUBLIC_URL, whatever FRONTEND_URL says.

    The links used to be built from FRONTEND_URL, an app setting that outlived
    a domain change: people were mailed a link to the old hostname, where —
    cookies being scoped per hostname — they were not signed in.
    """
    from app.config import get_settings

    # A reset only goes out to an account that exists and is active.
    existing = invite_and_activate(superadmin, outbox, "linkcheck@vault.example.com")

    settings = get_settings()
    monkeypatch.setattr(settings, "frontend_url", "https://an-old-hostname.example.net")
    monkeypatch.setattr(settings, "public_url", "https://vault.example.org/")

    resp = superadmin.post(
        "/api/users",
        {"email": "linkcheck2@vault.example.com", "display_name": "Link", "role": "technician"},
    )
    assert resp.status_code == 201, resp.text
    assert "https://vault.example.org/activate?token=" in outbox[-1]["body"]

    # The forgotten-password email carries a code, not a link: no hostname to get wrong.
    resp = superadmin.post("/api/auth/forgot-password", {"email": existing.user["email"]})
    assert resp.status_code == 200, resp.text
    assert "http" not in outbox[-1]["body"]

    # Production refuses to start without an https PUBLIC_URL.
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "session_secret", "x" * 40)
    monkeypatch.setattr(settings, "public_url", "")
    with pytest.raises(RuntimeError, match="PUBLIC_URL"):
        settings.validate_production()

    # The console transport (mail in the log) is refused off localhost.
    monkeypatch.setattr(settings, "email_transport", "console")
    monkeypatch.setattr(settings, "public_url", "https://localhost:8443")
    settings.validate_production()
    monkeypatch.setattr(settings, "public_url", "https://vault.example.org")
    with pytest.raises(RuntimeError, match="EMAIL_TRANSPORT=console"):
        settings.validate_production()
