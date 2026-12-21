"""app.admin_waiting: the server-side timer that emails the super-admin when an
admin's keys have gone undelivered past a grace period."""
from datetime import timedelta

from app import emailer
from app.admin_waiting import notify_waiting_admins
from app.database import SessionLocal
from app.models import VaultPendingShare

from .conftest import SUPERADMIN_EMAIL, invite_and_activate


def _nuovo_admin_in_attesa(superadmin, outbox, email, enroll=True):
    # Items exist BEFORE the admin does, so their keys can only reach them
    # through pending shares that a key holder has to fulfil.
    superadmin.create_item("folder", {"title": "Esistente"})
    superadmin.create_item("credential", {"title": "Altra", "password": "x"})
    admin = invite_and_activate(superadmin, outbox, email, role="admin", enroll=enroll)
    # Any admin's reconcile covers every admin; the super-admin's will do.
    resp = superadmin.post("/api/vault/admin/reconcile")
    assert resp.status_code == 200 and resp.json()["pending_created"] >= 2
    return admin


def _invecchia_attesa(actor, minutes=10):
    with SessionLocal() as db:
        for p in db.query(VaultPendingShare).filter(
            VaultPendingShare.target_user_id == actor.user["id"]
        ):
            p.created_at = p.created_at - timedelta(minutes=minutes)
        db.commit()


def _giro():
    with SessionLocal() as db:
        return notify_waiting_admins(db)


def _avvisi(outbox):
    return [m for m in outbox if "attende l'accesso" in m["subject"]]


def test_niente_email_durante_la_finestra_di_grazia(superadmin, outbox):
    _nuovo_admin_in_attesa(superadmin, outbox, "wait-a@vault.example.com")
    assert _giro() == 0
    assert _avvisi(outbox) == []


def test_dopo_la_grazia_avvisa_solo_il_superadmin_una_volta(superadmin, outbox):
    """The waiting admin need not be online: logging in once was enough."""
    admin = _nuovo_admin_in_attesa(superadmin, outbox, "wait-b@vault.example.com")
    _invecchia_attesa(admin)

    assert _giro() == 1
    avvisi = _avvisi(outbox)
    assert [m["to"] for m in avvisi] == [SUPERADMIN_EMAIL]
    assert "wait-b@vault.example.com" in avvisi[0]["body"]

    # The next rounds stay quiet for a day.
    assert _giro() == 0
    assert len(_avvisi(outbox)) == 1


def test_consegnate_nessuna_email(superadmin, outbox):
    admin = _nuovo_admin_in_attesa(superadmin, outbox, "wait-c@vault.example.com")
    _invecchia_attesa(admin)
    superadmin.fulfill_pending()  # the super-admin opens KeyWard
    assert _giro() == 0
    assert _avvisi(outbox) == []


def test_admin_mai_entrato_non_risulta_in_attesa(superadmin, outbox):
    """No keypair yet, so nothing can be delivered: telling the super-admin
    "they are waiting" would be wrong — they have to log in first."""
    admin = _nuovo_admin_in_attesa(superadmin, outbox, "wait-d@vault.example.com", enroll=False)
    _invecchia_attesa(admin)
    assert _giro() == 0


def test_attese_di_un_utente_normale_ignorate(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "wait-e@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "wait-f@vault.example.com", enroll=False)
    item = alice.create_item("credential", {"title": "Per Bob", "password": "x"})
    alice.share_with_user(item, bob, "read")  # pending: Bob has no key yet
    bob.enroll()
    _invecchia_attesa(bob)
    assert _giro() == 0


def test_email_fallita_si_riprova(superadmin, outbox, monkeypatch):
    admin = _nuovo_admin_in_attesa(superadmin, outbox, "wait-g@vault.example.com")
    _invecchia_attesa(admin)

    def giu(*a, **kw):
        raise emailer.EmailDeliveryError("down")

    monkeypatch.setattr(emailer, "_send", giu)
    assert _giro() == 0

    sent = []
    monkeypatch.setattr(emailer, "_send", lambda to, subject, body, html=None: sent.append(to))
    assert _giro() == 1
    assert sent == [SUPERADMIN_EMAIL]
