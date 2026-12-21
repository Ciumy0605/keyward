"""POST /api/vault/items/delta must let a client rebuild EXACTLY the full
listing — same rows, same bytes, same order — from what it held plus what the
delta sends, through every way a row can change or disappear: edit, delete,
new share, revocation, hide, leaving a group, a rotation."""
import json

from . import crypto_helpers as ch
from .conftest import invite_and_activate


class Client:
    """What the web app keeps between loads: rows plus the digest each came with."""

    def __init__(self, actor):
        self.actor = actor
        self.rows: dict[int, dict] = {}
        self.digests: dict[int, str] = {}
        self.order: list[int] = []

    def load(self) -> dict:
        have = ",".join(f"{i}:{d}" for i, d in self.digests.items())
        r = self.actor.post("/api/vault/items/delta", {"have": have})
        assert r.status_code == 200, r.text
        body = r.json()
        assert len(body["rows"]) == len(body["digests"])
        for row, digest in zip(body["rows"], body["digests"]):
            self.rows[row["id"]] = row
            self.digests[row["id"]] = digest
        self.order = body["order"]
        # Only the ids still listed survive, as in the client's merge.
        self.rows = {i: self.rows[i] for i in self.order}
        self.digests = {i: self.digests[i] for i in self.order}
        return body

    def assert_matches_full_listing(self):
        full = self.actor.get("/api/vault/items")
        assert full.status_code == 200
        assembled = [self.rows[i] for i in self.order]
        assert json.dumps(assembled) == json.dumps(full.json())


def test_delta_rebuilds_the_full_listing_through_every_change(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "delta-alice@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "delta-bob@vault.example.com")
    folder = alice.create_item("folder", {"title": "F"})
    items = [
        alice.create_item("credential", {"title": f"c{n}", "password": "x"}, parent_id=folder["id"])
        for n in range(4)
    ]
    shared = alice.create_item("note", {"title": "per bob"})
    alice.share_with_user(shared, bob)
    group = superadmin.create_group("Delta Team")
    superadmin.add_group_member(group["id"], bob)
    via_group = superadmin.create_item("note", {"title": "del gruppo"})
    superadmin.share_with_group(via_group, group["id"])

    alice_c, bob_c, admin_c = Client(alice), Client(bob), Client(superadmin)
    for c in (alice_c, bob_c, admin_c):
        first = c.load()
        assert len(first["rows"]) == len(first["order"])  # nothing held: everything sent
        c.assert_matches_full_listing()
        again = c.load()
        assert again["rows"] == [] and again["digests"] == []  # nothing changed: nothing sent
        c.assert_matches_full_listing()

    # Edit one item, delete another.
    alice.list_items()
    target = alice.find_item(items[0]["id"])
    key = alice.item_key_for(target)
    r = alice.patch(f"/api/vault/items/{target['id']}", {
        "meta_ciphertext": ch.encrypt_meta(key, {"title": "c0-bis", "password": "y"}),
        "version": target["version"],
    })
    assert r.status_code == 200, r.text
    r = alice.post("/api/vault/items/delete-batch", {"ids": [items[1]["id"]]})
    assert r.status_code == 200, r.text
    body = alice_c.load()
    sent = {row["id"] for row in body["rows"]}
    assert items[0]["id"] in sent and items[1]["id"] not in body["order"]
    assert len(sent) < len(body["order"])  # unchanged rows not re-sent
    alice_c.assert_matches_full_listing()
    admin_c.load()
    admin_c.assert_matches_full_listing()

    # Revocation: bob loses the shared note.
    r = alice.post(f"/api/vault/shares/{shared['id']}/revoke", {"user_id": bob.user["id"], "recursive": True})
    assert r.status_code == 200, r.text
    bob_c.load()
    assert shared["id"] not in bob_c.order
    bob_c.assert_matches_full_listing()
    alice_c.load()  # the owner's row changes too: no longer "shared"
    alice_c.assert_matches_full_listing()

    # Hidden: the item leaves the admin's view.
    r = alice.post(f"/api/vault/items/{items[2]['id']}/hidden", {"hidden": True})
    assert r.status_code == 200, r.text
    admin_c.load()
    assert items[2]["id"] not in admin_c.order
    admin_c.assert_matches_full_listing()
    alice_c.load()
    alice_c.assert_matches_full_listing()

    # Leaving a group (with rotation): bob loses the group's item.
    assert via_group["id"] in bob_c.order
    superadmin.remove_group_members_with_rotation(group["id"], [bob.user["id"]])
    bob_c.load()
    assert via_group["id"] not in bob_c.order
    bob_c.assert_matches_full_listing()
    admin_c.load()
    admin_c.assert_matches_full_listing()


def test_delta_ignores_malformed_and_foreign_entries(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "delta-mal@vault.example.com")
    mine = alice.create_item("note", {"title": "mia"})
    other = superadmin.create_item("note", {"title": "non sua"})
    c = Client(alice)
    c.load()
    good = c.digests[mine["id"]]
    have = f"garbage,{mine['id']}:{good},{other['id']}:{'0' * 16},:,{mine['id']}x:{good},12:short"
    r = alice.post("/api/vault/items/delta", {"have": have})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["rows"] == []  # the one valid digest held, nothing else counts
    assert other["id"] not in body["order"]  # naming an id grants nothing
    r = alice.post("/api/vault/items/delta", {"have": "x" * 4_000_001})
    assert r.status_code == 422
