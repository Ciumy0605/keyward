from datetime import timedelta

from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import Session as SessionModel, utcnow


def test_csrf_probe_restores_cookie_and_proves_session_identity(superadmin):
    original_session = superadmin.client.cookies.get("vault_session")
    superadmin.client.cookies.delete("vault_csrf")
    response = superadmin.get("/api/auth/csrf")
    assert response.status_code == 200
    assert response.json() == {"csrf_token": superadmin.csrf, "user_id": superadmin.user["id"]}
    assert response.headers["cache-control"] == "no-store"
    assert superadmin.client.cookies.get("vault_csrf") == superadmin.csrf
    assert superadmin.client.cookies.get("vault_session") == original_session
    # The read does not set a new session cookie when no renewal is needed.
    assert not any(header.startswith("vault_session=") for header in response.headers.get_list("set-cookie"))


def test_csrf_probe_does_not_create_anonymous_session(db_reset):
    response = TestClient(app).get("/api/auth/csrf")
    assert response.status_code == 401
    assert response.headers.get("set-cookie") is None


def test_csrf_probe_cannot_revive_expired_session(superadmin):
    with SessionLocal() as db:
        db.query(SessionModel).filter_by(user_id=superadmin.user["id"]).update({"expires_at": utcnow() - timedelta(seconds=1)})
        db.commit()
    response = superadmin.get("/api/auth/csrf")
    assert response.status_code == 401
    assert response.headers.get("set-cookie") is None


def test_forged_cookie_header_still_rejected_after_recovery(superadmin):
    assert superadmin.get("/api/auth/csrf").status_code == 200
    superadmin.client.cookies.clear()
    # Preserve the session cookie, replace only its double-submit value.
    superadmin.login()
    superadmin.client.cookies.delete("vault_csrf")
    superadmin.client.cookies.set("vault_csrf", "forged")
    response = superadmin.client.post("/api/groups", json={"name": "x", "public_key": "a" * 200, "wrapped_group_private_key": "b" * 100}, headers={"x-csrf-token": "forged"})
    assert response.status_code == 403
    assert "CSRF" in response.json()["detail"]
