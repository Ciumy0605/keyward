"""Login secret scheme 2: the client sends a key derived from the password,
never the password itself; accounts on the old scheme move over at login."""
from app import security
from app.database import SessionLocal
from app.models import User
from app.security import AUTH_SCHEME_DERIVED, AUTH_SCHEME_LEGACY, hash_password, verify_password

from .conftest import Actor, email_code, extract_token, invite_and_activate

PASSWORD = "UserPassword123!"


def ak(email: str, password: str = PASSWORD) -> str:
    return security.derive_auth_key(email, password)


def _login(client, email, secret, scheme=2, legacy=None, totp=None):
    body = {"email": email, "password": secret, "scheme": scheme}
    if legacy is not None:
        body["legacy_password"] = legacy
    if totp:
        body["totp_code"] = totp
    return client.post("/api/auth/login", json=body)


def _user(email):
    with SessionLocal() as db:
        return db.query(User).filter_by(email=email).one()


def _make_legacy(email, password=PASSWORD):
    """An account exactly as it was before scheme 2: Argon2 of the password."""
    with SessionLocal() as db:
        u = db.query(User).filter_by(email=email).one()
        u.password_hash = hash_password(password)
        u.auth_scheme = AUTH_SCHEME_LEGACY
        db.commit()


def test_vettore_di_riferimento(monkeypatch):
    """Pinned so the server, vaultCrypto.ts and the extension's crypto.js can
    be checked against the same value: if any of them drifts, nobody logs in."""
    monkeypatch.setattr(security, "AUTH_KDF_ITERATIONS", 600_000)
    assert (
        security.derive_auth_key("Test.User@KeyWard.example ", "Pässwörd-123!")
        == "S64BArQyo+oaqBzpHMoub5b2z8nLb1UeRo0R+u1taGA="
    )


def test_attivazione_e_login_senza_mai_mandare_la_password(superadmin, outbox):
    email = "s2-a@vault.example.com"
    resp = superadmin.post("/api/users", {"email": email, "display_name": "a", "role": "technician"})
    assert resp.status_code == 201
    token = extract_token(outbox[-1]["body"])

    status = superadmin.client.get("/api/auth/token-status", params={"token": token, "purpose": "invite"})
    assert status.json() == {"valid": True, "email": email}

    client = Actor(email, PASSWORD).client
    resp = client.post("/api/auth/activate", json={"token": token, "password": ak(email), "scheme": 2})
    assert resp.status_code == 200, resp.text
    assert resp.json()["user"]["auth_scheme"] == AUTH_SCHEME_DERIVED

    u = _user(email)
    assert u.auth_scheme == AUTH_SCHEME_DERIVED
    assert verify_password(ak(email), u.password_hash)
    assert not verify_password(PASSWORD, u.password_hash)

    assert _login(Actor(email, PASSWORD).client, email, ak(email)).status_code == 200
    # A client not yet updated, sending the plain password, still gets in.
    assert _login(Actor(email, PASSWORD).client, email, PASSWORD, scheme=1).status_code == 200


def test_formato_non_valido_rifiutato(superadmin, outbox):
    email = "s2-b@vault.example.com"
    superadmin.post("/api/users", {"email": email, "display_name": "b", "role": "technician"})
    token = extract_token(outbox[-1]["body"])
    resp = Actor(email, PASSWORD).client.post(
        "/api/auth/activate", json={"token": token, "password": "corta", "scheme": 2}
    )
    assert resp.status_code == 400


def test_migrazione_al_primo_login(superadmin, outbox):
    email = "s2-c@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    _make_legacy(email)
    client = Actor(email, PASSWORD).client

    # The auth key alone cannot match an old hash, and is not counted.
    assert _login(client, email, ak(email)).status_code == 401
    assert _user(email).failed_login_count == 0

    # The retry carries the password once; the account moves to scheme 2.
    resp = _login(client, email, ak(email), legacy=PASSWORD)
    assert resp.status_code == 200
    assert resp.json()["user"]["auth_scheme"] == AUTH_SCHEME_DERIVED
    u = _user(email)
    assert u.auth_scheme == AUTH_SCHEME_DERIVED
    assert verify_password(ak(email), u.password_hash)

    # From now on the auth key alone is enough, and the password is ignored.
    assert _login(Actor(email, PASSWORD).client, email, ak(email)).status_code == 200
    assert _login(Actor(email, PASSWORD).client, email, ak(email, "sbagliata"), legacy=PASSWORD).status_code == 401


def test_password_sbagliata_conta_una_volta_sola(superadmin, outbox):
    email = "s2-d@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    wrong = "PasswordSbagliata1!"

    # Migrated account: the client gets legacy:false and sends no retry. A
    # retry that does arrive still tests the key, so it counts too.
    client = Actor(email, PASSWORD).client
    resp = _login(client, email, ak(email, wrong))
    assert resp.status_code == 401 and resp.json()["legacy"] is False
    assert _user(email).failed_login_count == 1
    assert _login(client, email, ak(email, wrong), legacy=wrong).status_code == 401
    assert _user(email).failed_login_count == 2

    # Old account: the pair (key, then key+password) is one attempt.
    _make_legacy(email)
    assert _login(client, email, ak(email, wrong)).status_code == 401
    assert _login(client, email, ak(email, wrong), legacy=wrong).status_code == 401
    assert _user(email).failed_login_count == 3


def test_client_vecchio_migra_anche_lui(superadmin, outbox):
    """The server derives the key itself from a plain password, so any login
    — even from an extension not yet updated — moves the account."""
    email = "s2-e@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    _make_legacy(email)
    assert _login(Actor(email, PASSWORD).client, email, PASSWORD, scheme=1).status_code == 200
    u = _user(email)
    assert u.auth_scheme == AUTH_SCHEME_DERIVED
    assert verify_password(ak(email), u.password_hash)


def test_registrazione_e_approvazione_scheme_2(superadmin, outbox):
    email = "s2-f@vault.example.com"
    from fastapi.testclient import TestClient
    from app.main import app

    resp = TestClient(app).post("/api/auth/register", json={"email": email, "password": ak(email), "scheme": 2})
    assert resp.status_code == 202
    rid = superadmin.get("/api/registrations").json()[0]["id"]
    assert superadmin.post(f"/api/registrations/{rid}/decision", {"decision": "approve"}).status_code == 200
    assert _user(email).auth_scheme == AUTH_SCHEME_DERIVED
    assert _login(Actor(email, PASSWORD).client, email, ak(email)).status_code == 200


def test_cambio_password_scheme_2(superadmin, outbox):
    email = "s2-g@vault.example.com"
    actor = invite_and_activate(superadmin, outbox, email, enroll=False)
    new = "NuovaPassword456!"
    code = email_code(actor, outbox, "password_change")
    resp = actor.post(
        "/api/auth/change-password",
        {"current_password": ak(email), "new_password": ak(email, new), "scheme": 2, "email_code": code},
    )
    assert resp.status_code == 200, resp.text
    assert _login(Actor(email, new).client, email, ak(email, new)).status_code == 200
    assert _login(Actor(email, new).client, email, ak(email)).status_code == 401


def test_suggerimento_legacy_solo_per_account_vecchi(superadmin, outbox):
    """A failed scheme-2 login says whether a retry with the password can help:
    yes for an account still on the old hash, no for one already moved — so a
    typo never sends the password for a migrated account."""
    email = "s2-hint@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    client = Actor(email, PASSWORD).client

    resp = _login(client, email, ak(email, "Sbagliata1!"))
    assert resp.status_code == 401
    assert resp.json() == {"detail": "Credenziali non valide.", "legacy": False}

    _make_legacy(email)
    resp = _login(client, email, ak(email))
    assert resp.status_code == 401
    assert resp.json() == {"detail": "Credenziali non valide.", "legacy": True}
    # The retry the hint asks for still works and moves the account.
    assert _login(client, email, ak(email), legacy=PASSWORD).status_code == 200
    resp = _login(Actor(email, PASSWORD).client, email, ak(email, "Sbagliata1!"))
    assert resp.json()["legacy"] is False


def test_suggerimento_legacy_non_rivela_chi_esiste(superadmin, outbox):
    """For an address with no account the hint is made up but stable: the same
    answer every time, and both answers occur, so neither value means
    'registered'."""
    client = Actor("x@vault.example.com", PASSWORD).client
    seen = set()
    for i in range(40):
        email = f"nessuno-{i}@vault.example.com"
        first = _login(client, email, ak(email)).json()
        again = _login(client, email, ak(email)).json()
        assert first == again
        assert set(first) == {"detail", "legacy"}
        assert first["detail"] == "Credenziali non valide."
        seen.add(first["legacy"])
    assert seen == {True, False}


def test_client_vecchio_risposta_invariata(superadmin, outbox):
    """Scheme-1 clients (an extension not yet updated) get the answer they
    always got: nothing new to misread."""
    email = "s2-old@vault.example.com"
    invite_and_activate(superadmin, outbox, email)
    resp = _login(Actor(email, PASSWORD).client, email, "Sbagliata1!", scheme=1)
    assert resp.status_code == 401
    assert resp.json() == {"detail": "Credenziali non valide."}
    resp = _login(Actor(email, PASSWORD).client, "nessuno@vault.example.com", "x", scheme=1)
    assert resp.json() == {"detail": "Credenziali non valide."}
