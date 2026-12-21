"""La cancellazione a cascata non deve portarsi via roba di altri.

Il permesso di scrittura veniva controllato solo sulla radice, poi si cancellava
tutto il sottoalbero. Un item può appartenere a qualcun altro pur trovandosi
dentro una cartella nostra — `move_item` non cambia il proprietario, e un
elemento NASCOSTO creato lì dentro resta per definizione privato di chi l'ha
fatto — quindi cancellare la cartella distruggeva dati su cui non si aveva
nessun diritto, chiavi comprese e senza ritorno.
"""
from app.database import SessionLocal
from app.models import VaultItem

from .conftest import invite_and_activate


def _exists(item_id: int) -> bool:
    with SessionLocal() as db:
        return db.get(VaultItem, item_id) is not None


def test_admin_non_cancella_la_cartella_con_dentro_un_nascosto_altrui(superadmin, outbox):
    """Il caso peggiore: un elemento nascosto è privato per definizione, e
    l'admin non ha nessuna chiave per leggerlo — ma poteva distruggerlo."""
    bob = invite_and_activate(superadmin, outbox, "delbob@vault.example.com")

    cartella = superadmin.create_item("folder", {"title": "Condivisa"})
    superadmin.share_with_user(cartella, bob, "write")
    nascosto = bob.create_item(
        "credential", {"title": "Roba di Bob"}, parent_id=cartella["id"], hidden=True
    )

    resp = superadmin.delete(f"/api/vault/items/{cartella['id']}")
    assert resp.status_code == 403
    assert "altri utenti" in resp.json()["detail"]
    assert _exists(nascosto["id"])
    assert _exists(cartella["id"])


def test_batch_segnala_le_cartelle_bloccate(superadmin, outbox):
    bob = invite_and_activate(superadmin, outbox, "delbob2@vault.example.com")

    cartella = superadmin.create_item("folder", {"title": "Condivisa2"})
    superadmin.share_with_user(cartella, bob, "write")
    nascosto = bob.create_item(
        "credential", {"title": "Privata"}, parent_id=cartella["id"], hidden=True
    )
    libera = superadmin.create_item("folder", {"title": "Solo mia"})

    resp = superadmin.post(
        "/api/vault/items/delete-batch", {"ids": [cartella["id"], libera["id"]]}
    )
    assert resp.status_code == 200
    body = resp.json()
    # La cartella libera se ne va, l'altra no, e il chiamante lo viene a sapere.
    assert body["blocked"] == 1
    assert body["deleted"] == 1
    assert _exists(cartella["id"])
    assert _exists(nascosto["id"])
    assert not _exists(libera["id"])


def test_la_cancellazione_normale_continua_a_funzionare(superadmin):
    """Il controllo non deve rendere inservibile il caso comune: un albero
    tutto proprio si cancella come prima, discendenti inclusi."""
    radice = superadmin.create_item("folder", {"title": "Mia"})
    figlio = superadmin.create_item("folder", {"title": "Sotto"}, parent_id=radice["id"])
    nipote = superadmin.create_item(
        "credential", {"title": "Dentro"}, parent_id=figlio["id"]
    )

    resp = superadmin.delete(f"/api/vault/items/{radice['id']}")
    assert resp.status_code == 200
    assert not _exists(radice["id"])
    assert not _exists(figlio["id"])
    assert not _exists(nipote["id"])


def test_il_proprietario_del_nascosto_puo_cancellare_il_suo(superadmin, outbox):
    """Chi possiede l'elemento nascosto non è bloccato dal proprio item."""
    bob = invite_and_activate(superadmin, outbox, "delbob3@vault.example.com")
    cartella = bob.create_item("folder", {"title": "Di Bob"})
    nascosto = bob.create_item(
        "credential", {"title": "Sua", "x": 1}, parent_id=cartella["id"], hidden=True
    )

    resp = bob.delete(f"/api/vault/items/{cartella['id']}")
    assert resp.status_code == 200
    assert not _exists(cartella["id"])
    assert not _exists(nascosto["id"])
