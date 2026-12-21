"""Punti 5, 6 e 9 dell'audit di sicurezza.

5 — il login non deve far capire se un indirizzo esiste;
6 — attivare l'MFA deve costare quanto disattivarla;
9 — gli elenchi nei payload hanno un tetto.
"""
import time
from datetime import timedelta

import pyotp

from app.database import SessionLocal
from app.models import User, utcnow

from .conftest import SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD, Actor, email_code, invite_and_activate


def _login(client, email, password, totp=None):
    body = {"email": email, "password": password}
    if totp:
        body["totp_code"] = totp
    return client.post("/api/auth/login", json=body)


# --- 5. enumerazione utenti ------------------------------------------------

def test_utente_inesistente_e_password_sbagliata_indistinguibili(db_reset):
    """Il canale più semplice: due risposte diverse per due situazioni che un
    estraneo non deve poter distinguere."""
    client = Actor("x@vault.example.com", "x").client
    ghost = _login(client, "ghost@vault.example.com", "QualsiasiCosa123!")
    wrong = _login(client, SUPERADMIN_EMAIL, "QualsiasiCosa123!")
    assert ghost.status_code == wrong.status_code == 401
    assert ghost.json() == wrong.json()


def test_account_disattivato_non_si_rivela_con_password_sbagliata(superadmin, outbox):
    """Prima l'account disattivato rispondeva 403 PRIMA di guardare la password:
    bastava provare un indirizzo per sapere che esisteva."""
    vittima = invite_and_activate(superadmin, outbox, "spenta@vault.example.com")
    disable = {"is_active": False}
    assert superadmin.patch(f"/api/users/{vittima.user['id']}", disable).status_code == 200

    client = Actor("x@vault.example.com", "x").client
    resp = _login(client, "spenta@vault.example.com", "PasswordSbagliata999!")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Credenziali non valide."


def test_account_disattivato_lo_scopre_chi_ha_la_password(superadmin, outbox):
    """Chi la password ce l'ha è il titolare: dirgli che l'account è spento non
    rivela niente, e senza quel messaggio non capirebbe perché non entra."""
    vittima = invite_and_activate(superadmin, outbox, "spenta2@vault.example.com")
    disable = {"is_active": False}
    assert superadmin.patch(f"/api/users/{vittima.user['id']}", disable).status_code == 200

    client = Actor("x@vault.example.com", "x").client
    resp = _login(client, "spenta2@vault.example.com", "UserPassword123!")
    assert resp.status_code == 403
    assert "disattivato" in resp.json()["detail"].lower()


def test_account_bloccato_non_si_rivela_con_password_sbagliata(superadmin, outbox):
    """Stesso discorso per il 429 del lockout: era un oracolo gratuito, bastava
    far scattare il blocco su un indirizzo per sapere che esisteva."""
    vittima = invite_and_activate(superadmin, outbox, "bloccata@vault.example.com")
    with SessionLocal() as db:
        u = db.get(User, vittima.user["id"])
        u.locked_until = utcnow() + timedelta(minutes=15)
        db.commit()

    client = Actor("x@vault.example.com", "x").client
    bloccata = _login(client, "bloccata@vault.example.com", "PasswordSbagliata999!")
    fantasma = _login(client, "mai-esistita@vault.example.com", "PasswordSbagliata999!")
    assert bloccata.status_code == fantasma.status_code == 401
    assert bloccata.json() == fantasma.json()


def test_durante_il_blocco_la_password_giusta_non_si_distingue(superadmin, outbox):
    """Il blocco non deve dire a nessuno se la password era quella giusta.

    Rispondere 429 solo a chi indovinava trasformava la finestra di blocco in un
    oracolo: i tentativi lì dentro non si contano, quindi chi aveva fatto
    scattare il blocco apposta poteva provare a raffica e leggere nella
    differenza fra 401 e 429 quale fosse la password, per usarla a blocco
    scaduto."""
    vittima = invite_and_activate(superadmin, outbox, "bloccata2@vault.example.com")
    with SessionLocal() as db:
        u = db.get(User, vittima.user["id"])
        u.locked_until = utcnow() + timedelta(minutes=15)
        db.commit()

    client = Actor("x@vault.example.com", "x").client
    giusta = _login(client, "bloccata2@vault.example.com", "UserPassword123!")
    sbagliata = _login(client, "bloccata2@vault.example.com", "TotalmenteAltra999!")
    fantasma = _login(client, "mai-vista@vault.example.com", "TotalmenteAltra999!")

    assert giusta.status_code == sbagliata.status_code == fantasma.status_code == 401
    assert giusta.json() == sbagliata.json() == fantasma.json()


def test_il_blocco_non_si_autoestende(superadmin, outbox):
    """Durante il blocco i tentativi sbagliati non vengono contati: era così
    anche prima, quando si usciva ancora prima di guardare la password."""
    vittima = invite_and_activate(superadmin, outbox, "bloccata3@vault.example.com")
    scadenza = utcnow() + timedelta(minutes=15)
    with SessionLocal() as db:
        u = db.get(User, vittima.user["id"])
        u.locked_until = scadenza
        u.failed_login_count = 0
        db.commit()

    client = Actor("x@vault.example.com", "x").client
    for _ in range(5):
        _login(client, "bloccata3@vault.example.com", "AncoraSbagliata123!")

    with SessionLocal() as db:
        u = db.get(User, vittima.user["id"])
        assert u.failed_login_count == 0
        assert abs((u.locked_until - scadenza).total_seconds()) < 1


def test_il_lockout_scatta_ancora(superadmin, outbox):
    """Il riordino non deve aver disattivato la protezione anti-brute-force."""
    vittima = invite_and_activate(superadmin, outbox, "lockout@vault.example.com")
    client = Actor("x@vault.example.com", "x").client
    from app.config import get_settings

    for _ in range(get_settings().login_max_failures):
        assert _login(client, "lockout@vault.example.com", "Sbagliata123!").status_code == 401

    with SessionLocal() as db:
        u = db.get(User, vittima.user["id"])
        assert u.locked_until is not None and u.locked_until > utcnow()

    # E ora nemmeno la password giusta entra, finché il blocco non scade — e la
    # risposta non lascia capire che era quella giusta.
    assert _login(client, "lockout@vault.example.com", "UserPassword123!").status_code == 401


# --- 6. attivare l'MFA richiede la password --------------------------------

def test_mfa_setup_senza_password_rifiutato(superadmin):
    assert superadmin.post("/api/auth/mfa/setup", {}).status_code == 422


def test_mfa_setup_con_password_sbagliata_rifiutato(superadmin):
    """Il caso vero: sessione valida (cookie rubato) ma password ignota. Prima
    bastava la sessione per legare l'MFA al proprio authenticator."""
    resp = superadmin.post("/api/auth/mfa/setup", {"password": "NonLaSo123!"})
    assert resp.status_code == 401
    with SessionLocal() as db:
        u = db.query(User).filter(User.email == SUPERADMIN_EMAIL).first()
        assert u.mfa_secret is None  # nessun segreto generato
        assert u.mfa_enabled is False


def test_mfa_setup_con_password_corretta_funziona(superadmin, outbox):
    resp = superadmin.post("/api/auth/mfa/setup", {"password": SUPERADMIN_PASSWORD})
    assert resp.status_code == 200
    secret = resp.json()["secret"]
    code = pyotp.TOTP(secret).at(int(time.time()))
    assert superadmin.post("/api/auth/mfa/enable", {
        "code": code, "email_code": email_code(superadmin, outbox, "mfa_enable")}).status_code == 200


# --- 9. tetto sugli elenchi ------------------------------------------------

def test_share_batch_rifiuta_troppi_entries(superadmin):
    from app.schemas import MAX_BATCH_ENTRIES

    troppe = [
        {"item_id": 1, "wrapped_key": "a" * 10} for _ in range(MAX_BATCH_ENTRIES + 1)
    ]
    resp = superadmin.post(
        "/api/vault/shares/batch",
        {
            "user_id": superadmin.user["id"],
            "permission": "read",
            "root_item_id": 1,
            "entries": troppe,
            "pending_item_ids": [],
        },
    )
    assert resp.status_code == 422


def test_share_batch_rifiuta_troppi_pending(superadmin):
    from app.schemas import MAX_BATCH_ENTRIES

    resp = superadmin.post(
        "/api/vault/shares/batch",
        {
            "user_id": superadmin.user["id"],
            "permission": "read",
            "root_item_id": 1,
            "entries": [],
            "pending_item_ids": list(range(MAX_BATCH_ENTRIES + 1)),
        },
    )
    assert resp.status_code == 422


def test_fulfill_rifiuta_troppi_entries(superadmin):
    from app.schemas import MAX_BATCH_ENTRIES

    resp = superadmin.post(
        "/api/vault/pending/fulfill",
        {
            "item_shares": [
                {"pending_id": i, "wrapped_key": "a" * 10}
                for i in range(MAX_BATCH_ENTRIES + 1)
            ],
            "group_members": [],
        },
    )
    assert resp.status_code == 422


def test_create_item_rifiuta_troppe_chiavi(superadmin):
    from app.schemas import MAX_ITEM_KEYS

    resp = superadmin.post(
        "/api/vault/items",
        {
            "item_type": "credential",
            "meta_ciphertext": "x" * 50,
            "keys": [
                {"user_id": i, "wrapped_key": "a" * 10, "permission": "write"}
                for i in range(MAX_ITEM_KEYS + 1)
            ],
        },
    )
    assert resp.status_code == 422


def test_un_batch_al_limite_passa_la_validazione(superadmin):
    """Il tetto non deve rifiutare un invio della dimensione che il client
    manda davvero: 422 significherebbe schema, qui ci si aspetta di arrivare
    alla logica (che risponde 404 perché l'item non esiste)."""
    from app.schemas import MAX_BATCH_ENTRIES

    resp = superadmin.post(
        "/api/vault/shares/batch",
        {
            "user_id": superadmin.user["id"],
            "permission": "read",
            "root_item_id": 999999,
            "entries": [
                {"item_id": i, "wrapped_key": "a" * 10} for i in range(MAX_BATCH_ENTRIES)
            ],
            "pending_item_ids": [],
        },
    )
    assert resp.status_code != 422


# --- 11. il reset forzato non tocca il super-admin -------------------------

def test_reset_forzato_rifiutato_sul_superadmin(superadmin, outbox):
    """Un admin poteva farsi dare un link di reset per il super-admin e entrare
    nel suo account, lasciando dietro una riga `password_reset_forced` uguale a
    quelle che genera ogni giorno. La strada che resta aperta (prendersi il
    ruolo con transfer_superadmin) nel registro non si confonde con niente."""
    altro_admin = invite_and_activate(
        superadmin, outbox, "admin-reset@vault.example.com", role="admin"
    )
    resp = altro_admin.post(f"/api/users/{superadmin.user['id']}/reset-password", {})
    assert resp.status_code == 403
    assert "super-admin" in resp.json()["detail"].lower()


def test_reset_forzato_funziona_sugli_altri(superadmin, outbox):
    vittima = invite_and_activate(superadmin, outbox, "reset-ok@vault.example.com")
    resp = superadmin.post(
        f"/api/users/{vittima.user['id']}/reset-password", {}
    )
    assert resp.status_code == 200
    # The link goes to the user only, never back to the admin.
    assert "reset_link" not in resp.json()
    assert outbox[-1]["to"] == vittima.email and "/reset-password?token=" in outbox[-1]["body"]


def test_il_superadmin_puo_resettare_se_stesso(superadmin, outbox):
    """Bloccare anche questo non aggiungerebbe sicurezza e toglierebbe una via
    d'uscita a chi ha già il ruolo."""
    resp = superadmin.post(
        f"/api/users/{superadmin.user['id']}/reset-password", {}
    )
    assert resp.status_code == 200


# --- Rilievi di una scansione dinamica (DAST) ----------------------------------

def test_errore_di_validazione_non_rimanda_indietro_i_valori(db_reset):
    """Il 422 di default di FastAPI ricopiava ogni valore rifiutato in `input`:
    un'email malformata alla registrazione restituiva nel corpo della risposta
    anche la password appena digitata."""
    client = Actor("x@vault.example.com", "x").client
    segreto = "PasswordSegretissima123!"
    resp = client.post(
        "/api/auth/register",
        json={"email": "<script>alert(1)</script>", "password": segreto},
    )
    assert resp.status_code == 422
    assert segreto not in resp.text
    assert "<script>" not in resp.text
    errore = resp.json()["detail"][0]
    assert set(errore) == {"type", "loc", "msg"}
    assert errore["loc"] == ["body", "email"]


def test_le_risposte_api_hanno_coop_e_corp(db_reset):
    client = Actor("x@vault.example.com", "x").client
    for resp in (client.get("/api/health"), _login(client, "ghost@vault.example.com", "x")):
        assert resp.headers["Cross-Origin-Opener-Policy"] == "same-origin"
        assert resp.headers["Cross-Origin-Resource-Policy"] == "same-origin"
