"""End-to-end registration authorization, real SQL Server, fake mail transport."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import json

import pytest
from fastapi.testclient import TestClient

from app import emailer
from app.bootstrap import create_schema, purge_old_data
from app.config import get_settings
from app.database import SessionLocal
from app.deps import limiter
from app.main import app
from app.models import AuditLog, RegistrationRequest, User, utcnow
from app.security import derive_auth_key, verify_password

from .conftest import Actor, SUPERADMIN_EMAIL, email_code, invite_and_activate

EMAIL = "candidate@vault.example.com"
PASSWORD = "CandidatePassword123!"


def register(email=EMAIL, password=PASSWORD, **extra):
    return TestClient(app).post("/api/auth/register", json={"email": email, "password": password, **extra})


def candidate_id():
    with SessionLocal() as db:
        return db.query(RegistrationRequest).filter_by(email=EMAIL).one().id


def decide(actor, decision="approve", registration_id=None):
    return actor.post(f"/api/registrations/{registration_id or candidate_id()}/decision", {"decision": decision})


def fail_send(*_args, **_kwargs):
    raise emailer.EmailDeliveryError("Test transport unavailable")


def test_request_notifies_only_superadmin_and_does_not_create_user(superadmin, outbox):
    invite_and_activate(superadmin, outbox, "other-admin@vault.example.com", role="admin")
    outbox.clear()
    response = register(email=EMAIL.upper())
    assert response.status_code == 202, response.text
    assert "user" not in response.json()
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL]
    assert EMAIL in outbox[0]["body"]
    assert "/users#registrazioni" in outbox[0]["body"]
    assert PASSWORD not in json.dumps(outbox)
    with SessionLocal() as db:
        candidate = db.query(RegistrationRequest).one()
        assert candidate.email == EMAIL and candidate.status == "pending"
        assert candidate.notified_at is not None
        assert candidate.password_hash != PASSWORD
        assert verify_password(derive_auth_key(EMAIL, PASSWORD), candidate.password_hash)
        assert db.query(User).filter_by(email=EMAIL).first() is None
    actor = Actor(EMAIL, PASSWORD)
    actor.login(expect=401)
    assert actor.get("/api/auth/me").status_code == 401
    assert actor.get("/api/vault/items").status_code == 401
    rows = superadmin.get("/api/registrations").json()
    assert len(rows) == 1
    assert "password_hash" not in rows[0] and "password" not in rows[0]
    assert EMAIL not in [user["email"] for user in superadmin.get("/api/users").json()]


def test_approval_sends_user_email_and_allows_enrollment(superadmin, outbox):
    register()
    response = decide(superadmin)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "approved"
    assert response.json()["decision_notified_at"] is not None
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL, EMAIL]
    assert "approvata" in outbox[-1]["subject"] and "/login" in outbox[-1]["body"]
    assert PASSWORD not in json.dumps(outbox)
    with SessionLocal() as db:
        candidate = db.get(RegistrationRequest, candidate_id())
        assert candidate.password_hash is None and candidate.reviewed_by_id == superadmin.user["id"]
        user = db.query(User).filter_by(email=EMAIL).one()
        assert user.role == "technician" and not user.is_superadmin and user.is_active
        assert verify_password(derive_auth_key(EMAIL, PASSWORD), user.password_hash)
        assert db.query(AuditLog).filter(AuditLog.action.like("registration_%")).count() == 2
    actor = Actor(EMAIL, PASSWORD)
    actor.login()
    actor.enroll()
    assert actor.get("/api/vault/items").status_code == 200
    assert actor.get("/api/registrations").status_code == 403
    assert superadmin.get("/api/registrations").json() == []


def test_rejection_sends_user_email_without_creating_account(superadmin, outbox):
    register()
    response = decide(superadmin, "reject")
    assert response.status_code == 200
    assert response.json()["status"] == "rejected"
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL, EMAIL]
    assert "rifiutata" in outbox[-1]["subject"]
    assert PASSWORD not in json.dumps(outbox)
    with SessionLocal() as db:
        assert db.query(User).filter_by(email=EMAIL).first() is None
        assert db.query(RegistrationRequest).one().password_hash is None
    Actor(EMAIL, PASSWORD).login(expect=401)
    assert superadmin.get("/api/registrations").json() == []


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_regular_admin_can_decide_without_receiving_request_email(superadmin, outbox, decision):
    actor = invite_and_activate(superadmin, outbox, "reviewer@vault.example.com", role="admin")
    assert not actor.user["is_superadmin"]
    outbox.clear()
    register()
    registration_id = candidate_id()
    rows = actor.get("/api/registrations")
    assert rows.status_code == 200
    assert rows.json()[0]["email"] == EMAIL
    assert "password_hash" not in rows.json()[0]
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL]
    assert actor.client.post(f"/api/registrations/{registration_id}/decision", json={"decision": decision}).status_code == 403
    response = decide(actor, decision, registration_id)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == ("approved" if decision == "approve" else "rejected")
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL, EMAIL]
    assert "super-admin" not in outbox[-1]["body"]
    assert PASSWORD not in json.dumps(outbox)
    with SessionLocal() as db:
        candidate = db.get(RegistrationRequest, registration_id)
        assert candidate.reviewed_by_id == actor.user["id"] and candidate.password_hash is None
        audit = db.query(AuditLog).filter_by(action=f"registration_{candidate.status}").one()
        assert audit.user_id == actor.user["id"]
        user = db.query(User).filter_by(email=EMAIL).first()
        if decision == "approve":
            assert user.role == "technician" and not user.is_superadmin and user.is_active
        else:
            assert user is None
    Actor(EMAIL, PASSWORD).login(expect=200 if decision == "approve" else 401)
    assert actor.get("/api/registrations").json() == []
    assert decide(superadmin, decision, registration_id).status_code == 409


@pytest.mark.parametrize("role", ["technician"])
def test_other_roles_cannot_view_decide_or_notify(superadmin, outbox, role):
    actor = invite_and_activate(superadmin, outbox, f"{role}@vault.example.com", role=role)
    outbox.clear()
    register()
    registration_id = candidate_id()
    assert actor.get("/api/registrations").status_code == 403
    assert decide(actor, registration_id=registration_id).status_code == 403
    assert actor.post(f"/api/registrations/{registration_id}/notify").status_code == 403
    with SessionLocal() as db:
        assert db.get(RegistrationRequest, registration_id).status == "pending"
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL]


def test_inactive_admin_cannot_view_decide_or_notify(superadmin, outbox):
    actor = invite_and_activate(superadmin, outbox, "inactive-admin@vault.example.com", role="admin")
    disable = {"is_active": False}
    assert superadmin.patch(f"/api/users/{actor.user['id']}", disable).status_code == 200
    outbox.clear()
    register()
    registration_id = candidate_id()
    assert actor.get("/api/registrations").status_code == 401
    assert decide(actor, registration_id=registration_id).status_code == 401
    assert actor.post(f"/api/registrations/{registration_id}/notify").status_code == 401
    with SessionLocal() as db:
        assert db.get(RegistrationRequest, registration_id).status == "pending"
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL]


def test_anonymous_and_missing_csrf_cannot_decide(superadmin, outbox):
    register()
    registration_id = candidate_id()
    client = TestClient(app)
    assert client.get("/api/registrations").status_code == 401
    assert client.post(f"/api/registrations/{registration_id}/decision", json={"decision": "approve"}).status_code == 401
    assert superadmin.client.post(f"/api/registrations/{registration_id}/decision", json={"decision": "approve"}).status_code == 403
    assert superadmin.client.post(f"/api/registrations/{registration_id}/notify").status_code == 403
    with SessionLocal() as db:
        assert db.get(RegistrationRequest, registration_id).status == "pending"


@pytest.mark.parametrize("body,status", [
    ({"email": "invalid", "password": PASSWORD}, 422),
    ({"email": EMAIL, "password": "short"}, 400),
    ({"email": EMAIL, "password": ""}, 422),
    ({"email": EMAIL, "password": "x" * 1025}, 422),
    ({"email": EMAIL, "password": PASSWORD, "role": "admin"}, 422),
    ({"email": EMAIL, "password": PASSWORD, "is_superadmin": True}, 422),
])
def test_invalid_registration_rejected(db_reset, outbox, body, status):
    assert TestClient(app).post("/api/auth/register", json=body).status_code == status
    assert outbox == []
    with SessionLocal() as db:
        assert db.query(RegistrationRequest).count() == 0


def test_duplicate_is_generic_and_preserves_password_and_notification(superadmin, outbox):
    first = register()
    duplicate = register(password="DifferentPassword123!")
    existing = register(email=SUPERADMIN_EMAIL)
    assert first.status_code == duplicate.status_code == existing.status_code == 202
    assert first.json() == duplicate.json() == existing.json()
    assert len(outbox) == 1
    with SessionLocal() as db:
        candidate = db.query(RegistrationRequest).one()
        assert verify_password(derive_auth_key(EMAIL, PASSWORD), candidate.password_hash)
        assert not verify_password(derive_auth_key(EMAIL, "DifferentPassword123!"), candidate.password_hash)


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_decisions_cannot_repeat_or_change(superadmin, outbox, decision):
    register()
    registration_id = candidate_id()
    assert decide(superadmin, decision, registration_id).status_code == 200
    assert decide(superadmin, decision, registration_id).status_code == 409
    assert decide(superadmin, "reject" if decision == "approve" else "approve", registration_id).status_code == 409
    assert superadmin.post(f"/api/registrations/{registration_id}/notify").status_code == 200
    assert len(outbox) == 2
    assert register().status_code == 202
    if decision == "approve":
        # The account exists now: asking again changes nothing.
        assert len(outbox) == 2
    else:
        # A rejection is not forever: a new request reaches the super-admin.
        assert len(outbox) == 3 and outbox[-1]["to"] == SUPERADMIN_EMAIL


@pytest.mark.parametrize("reviewer_role", ["superadmin", "admin"])
def test_initial_email_failure_keeps_request_retryable(superadmin, outbox, monkeypatch, reviewer_role):
    actor = superadmin if reviewer_role == "superadmin" else invite_and_activate(superadmin, outbox, "reviewer@vault.example.com", role="admin")
    outbox.clear()
    fake_send = emailer._send
    monkeypatch.setattr(emailer, "_send", fail_send)
    assert register().status_code == 202
    row = actor.get("/api/registrations").json()[0]
    assert row["status"] == "pending" and row["notified_at"] is None
    monkeypatch.setattr(emailer, "_send", fake_send)
    assert actor.post(f"/api/registrations/{row['id']}/notify").json()["notified_at"]
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL]


@pytest.mark.parametrize("decision", ["approve", "reject"])
@pytest.mark.parametrize("reviewer_role", ["superadmin", "admin"])
def test_outcome_email_failure_keeps_decision_and_can_retry(superadmin, outbox, monkeypatch, decision, reviewer_role):
    actor = superadmin if reviewer_role == "superadmin" else invite_and_activate(superadmin, outbox, "reviewer@vault.example.com", role="admin")
    outbox.clear()
    register()
    fake_send = emailer._send
    monkeypatch.setattr(emailer, "_send", fail_send)
    response = decide(actor, decision)
    assert response.status_code == 200
    assert response.json()["decision_notified_at"] is None
    row = actor.get("/api/registrations").json()[0]
    assert row["status"] == ("approved" if decision == "approve" else "rejected")
    assert decide(actor, decision).status_code == 409
    Actor(EMAIL, PASSWORD).login(expect=200 if decision == "approve" else 401)
    monkeypatch.setattr(emailer, "_send", fake_send)
    assert actor.post(f"/api/registrations/{row['id']}/notify").json()["decision_notified_at"]
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL, EMAIL]
    assert actor.get("/api/registrations").json() == []


def test_notification_uses_current_superadmin_not_configured_address(superadmin, outbox):
    next_admin = invite_and_activate(superadmin, outbox, "next@vault.example.com", role="admin")
    # Use the actual protected transfer endpoint, not a fixture-only flag edit.
    code = email_code(superadmin, outbox, "superadmin", target_user_id=next_admin.user["id"])
    assert superadmin.post(f"/api/users/{next_admin.user['id']}/superadmin", {"email_code": code}).status_code == 200
    outbox.clear()
    register()
    assert [mail["to"] for mail in outbox] == [next_admin.email]
    assert superadmin.get("/api/registrations").status_code == 200
    assert next_admin.get("/api/registrations").status_code == 200
    assert decide(superadmin).status_code == 200
    assert outbox[-1]["to"] == EMAIL


def test_existing_invite_cannot_be_overwritten_by_approval(superadmin, outbox):
    register()
    actor = invite_and_activate(superadmin, outbox, EMAIL, password="InvitedPassword123!")
    assert decide(superadmin).status_code == 409
    actor.login()
    Actor(EMAIL, PASSWORD).login(expect=401)
    assert decide(superadmin, "reject").status_code == 200


def test_expiration_blocks_decision_and_purge_removes_request(superadmin, outbox):
    register()
    registration_id = candidate_id()
    with SessionLocal() as db:
        db.get(RegistrationRequest, registration_id).created_at = utcnow() - timedelta(days=31)
        db.commit()
    assert decide(superadmin, registration_id=registration_id).status_code == 404
    assert superadmin.post(f"/api/registrations/{registration_id}/notify").status_code == 404
    assert superadmin.get("/api/registrations").json() == []
    with SessionLocal() as db:
        assert purge_old_data(db)["registrations"] == 1
        assert db.get(RegistrationRequest, registration_id) is None
    assert register().status_code == 202
    assert len(outbox) == 2


def test_expired_email_can_register_again_before_daily_purge(superadmin, outbox):
    register()
    with SessionLocal() as db:
        db.query(RegistrationRequest).one().created_at = utcnow() - timedelta(days=31)
        db.commit()
    assert register(password="NewCandidatePassword123!").status_code == 202
    with SessionLocal() as db:
        assert db.query(RegistrationRequest).count() == 1
        assert verify_password(derive_auth_key(EMAIL, "NewCandidatePassword123!"), db.query(RegistrationRequest).one().password_hash)


def test_concurrent_decisions_create_one_account_and_one_outcome_email(superadmin, outbox):
    other_admin = invite_and_activate(superadmin, outbox, "reviewer@vault.example.com", role="admin")
    outbox.clear()
    register()
    registration_id = candidate_id()
    actors = [superadmin, other_admin]
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda actor: decide(actor, registration_id=registration_id), actors))
    assert sorted(response.status_code for response in responses) == [200, 409]
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL, EMAIL]
    with SessionLocal() as db:
        assert db.query(User).filter_by(email=EMAIL).count() == 1


def test_concurrent_requests_do_not_send_duplicate_notifications(superadmin, outbox):
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: register(), range(2)))
    assert all(response.status_code == 202 for response in responses)
    assert [mail["to"] for mail in outbox] == [SUPERADMIN_EMAIL]
    with SessionLocal() as db:
        assert db.query(RegistrationRequest).count() == 1


def test_graph_payload_has_one_recipient_and_no_candidate_password(db_reset, monkeypatch):
    payloads = []

    class Response:
        def __enter__(self): return self
        def __exit__(self, *_args): pass
        def read(self): return b""

    def capture(request, **_kwargs):
        payloads.append(json.loads(request.data))
        return Response()

    monkeypatch.setattr(emailer, "_graph_token", lambda: "test-token")
    monkeypatch.setattr(emailer, "_graph_configured", lambda: True)
    monkeypatch.setattr(emailer.urllib.request, "urlopen", capture)
    emailer.send_registration_request(SUPERADMIN_EMAIL, EMAIL)
    emailer.send_registration_decision(EMAIL, True)
    emailer.send_registration_decision(EMAIL, False)
    recipients = [payload["message"]["toRecipients"] for payload in payloads]
    assert recipients == [[{"emailAddress": {"address": address}}] for address in [SUPERADMIN_EMAIL, EMAIL, EMAIL]]
    assert PASSWORD not in json.dumps(payloads)
    assert all("ccRecipients" not in payload["message"] and "bccRecipients" not in payload["message"] for payload in payloads)


def test_schema_bootstrap_is_additive_and_repeatable(superadmin, outbox):
    register()
    create_schema()
    create_schema()
    assert superadmin.get("/api/registrations").json()[0]["email"] == EMAIL
    assert superadmin.get("/api/auth/me").status_code == 200


def test_registration_rate_limit_applies(db_reset, outbox, monkeypatch):
    monkeypatch.setattr(get_settings(), "registration_rate_limit", "1/minute")
    limiter._storage.reset()
    limiter.enabled = True
    try:
        assert register().status_code == 202
        assert register(email="another@vault.example.com").status_code == 429
    finally:
        limiter.enabled = False
        limiter._storage.reset()


def test_graph_url_is_the_one_that_always_worked(db_reset, monkeypatch):
    """quote() has always sent the sender as avvisi%40dominio: pin it, so the
    URL cannot drift again while chasing an email outage."""
    urls = []

    class Response:
        def __enter__(self): return self
        def __exit__(self, *_args): pass
        def read(self): return b""

    def capture(request, **_kwargs):
        urls.append(request.full_url)
        return Response()

    monkeypatch.setattr(get_settings(), "mail_sender", "avvisi@vault.example.com")
    monkeypatch.setattr(emailer, "_graph_token", lambda: "test-token")
    monkeypatch.setattr(emailer, "_graph_configured", lambda: True)
    monkeypatch.setattr(emailer.urllib.request, "urlopen", capture)
    emailer.send_registration_decision(EMAIL, True)
    assert urls == ["https://graph.microsoft.com/v1.0/users/avvisi%40vault.example.com/sendMail"]

    # A sender with a "/" must still not be able to change the path.
    urls.clear()
    monkeypatch.setattr(get_settings(), "mail_sender", "a/../b@vault.example.com")
    emailer.send_registration_decision(EMAIL, True)
    assert urls == ["https://graph.microsoft.com/v1.0/users/a%2F..%2Fb%40vault.example.com/sendMail"]


def test_utente_eliminato_puo_registrarsi_di_nuovo(superadmin, outbox):
    """Approve, delete the account, ask again: the old approved request used to
    swallow the new one silently, for the whole retention window."""
    assert register().status_code == 202
    rid = candidate_id()
    assert superadmin.post(f"/api/registrations/{rid}/decision", {"decision": "approve"}).status_code == 200
    with SessionLocal() as db:
        uid = db.query(User).filter_by(email=EMAIL).one().id
    assert superadmin.delete(f"/api/users/{uid}").status_code == 200
    with SessionLocal() as db:
        # Erasure takes the registration record with it.
        assert db.query(RegistrationRequest).filter_by(email=EMAIL).count() == 0

    assert register().status_code == 202
    with SessionLocal() as db:
        again = db.query(RegistrationRequest).filter_by(email=EMAIL).one()
        assert again.status == "pending"


def test_dopo_un_rifiuto_si_puo_richiedere_di_nuovo(superadmin, outbox):
    assert register().status_code == 202
    assert decide(superadmin, "reject").status_code == 200
    assert register().status_code == 202
    with SessionLocal() as db:
        rows = db.query(RegistrationRequest).filter_by(email=EMAIL).all()
        assert [r.status for r in rows] == ["pending"]
    assert [r["email"] for r in superadmin.get("/api/registrations").json()] == [EMAIL]


def test_una_richiesta_in_attesa_blocca_i_doppioni(db_reset, outbox):
    assert register().status_code == 202
    assert register().status_code == 202
    with SessionLocal() as db:
        assert db.query(RegistrationRequest).filter_by(email=EMAIL).count() == 1


def test_richiesta_approvata_rimasta_senza_account_non_blocca(db_reset, outbox):
    """Rows left behind before deletion cleaned them up (already in production)."""
    with SessionLocal() as db:
        db.add(RegistrationRequest(email=EMAIL, status="approved"))
        db.commit()
    assert register().status_code == 202
    with SessionLocal() as db:
        rows = db.query(RegistrationRequest).filter_by(email=EMAIL).all()
        assert [r.status for r in rows] == ["pending"]
    assert any(m["to"] == SUPERADMIN_EMAIL for m in outbox)


def test_email_transport_is_explicit(monkeypatch, caplog):
    """console logs the message; smtp without its settings refuses and names them;
    an unknown transport refuses. Never a fallback to another transport."""
    settings = get_settings()
    monkeypatch.setattr(settings, "email_transport", "console")
    with caplog.at_level("WARNING", logger="vault.email"):
        emailer._send("a@example.com", "Oggetto", "corpo con link")
    assert "corpo con link" in caplog.text

    monkeypatch.setattr(settings, "email_transport", "smtp")
    monkeypatch.setattr(settings, "smtp_host", "")
    monkeypatch.setattr(settings, "mail_sender", "")
    with pytest.raises(emailer.EmailDeliveryError, match="SMTP_HOST, MAIL_SENDER"):
        emailer._send("a@example.com", "Oggetto", "corpo")

    monkeypatch.setattr(settings, "email_transport", "piccione")
    with pytest.raises(emailer.EmailDeliveryError, match="EMAIL_TRANSPORT"):
        emailer._send("a@example.com", "Oggetto", "corpo")
