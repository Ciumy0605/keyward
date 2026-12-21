"""Groups are ADMIN-managed: only admins create groups, add/remove members and
rotate keys. Technicians can belong to groups and use them, but cannot manage."""
from .conftest import invite_and_activate


def test_group_share_and_member_access(superadmin, outbox):
    heidi = invite_and_activate(superadmin, outbox, "heidi@vault.example.com")

    group = superadmin.create_group("Team Rete")
    superadmin.add_group_member(group["id"], heidi)

    item = superadmin.create_item("credential", {"title": "Switch", "password": "pw"})
    superadmin.share_with_group(item, group["id"], "write")

    heidi_view = heidi.find_item(item["id"])
    assert heidi_view is not None
    assert heidi_view["permission"] == "write"
    assert heidi_view["wrapped_key"] is None  # access is via the group chain
    assert heidi.decrypt_meta(heidi_view)["title"] == "Switch"


def test_member_removal_rotates_group_key(superadmin, outbox):
    heidi = invite_and_activate(superadmin, outbox, "heidi2@vault.example.com")

    group = superadmin.create_group("Team Server")
    superadmin.add_group_member(group["id"], heidi)
    item = superadmin.create_item("credential", {"title": "ESXi", "password": "pw"})
    superadmin.share_with_group(item, group["id"], "read")
    assert heidi.decrypt_meta(heidi.find_item(item["id"]))["title"] == "ESXi"

    old_public_key = group["public_key"]
    result = superadmin.remove_group_members_with_rotation(group["id"], [heidi.user["id"]])

    # Real rotation: new keypair, bumped version, re-wrapped item keys.
    assert result["key_version"] == 2
    assert result["public_key"] != old_public_key
    assert all(m["user_id"] != heidi.user["id"] for m in result["members"])

    # Heidi has lost all access (server-side and crypto-side).
    heidi.group_private_cache.clear()
    heidi.item_key_cache.clear()
    assert heidi.find_item(item["id"]) is None
    assert heidi.get(f"/api/vault/items/{item['id']}/content").status_code == 403


def test_removing_active_member_requires_rotation_payload(superadmin, outbox):
    heidi = invite_and_activate(superadmin, outbox, "enzo3@vault.example.com")
    group = superadmin.create_group("Team Backup")
    superadmin.add_group_member(group["id"], heidi)

    resp = superadmin.post(f"/api/groups/{group['id']}/members/{heidi.user['id']}/remove", None)
    assert resp.status_code == 400  # no silent DB-only removal


def test_pending_group_membership_fulfilled_after_enroll(superadmin, outbox):
    judy = invite_and_activate(superadmin, outbox, "judy4@vault.example.com", enroll=False)

    group = superadmin.create_group("Team WiFi")
    superadmin.add_group_member(group["id"], judy)  # pending: judy has no keys yet
    item = superadmin.create_item("credential", {"title": "AP", "password": "pw"})
    superadmin.share_with_group(item, group["id"], "read")

    # Pending member has no access, not even server-side.
    judy.enroll()
    assert judy.find_item(item["id"]) is None

    # The admin's client fulfills the group membership.
    assert superadmin.fulfill_pending() >= 1
    view = judy.find_item(item["id"])
    assert view is not None
    assert judy.decrypt_meta(view)["title"] == "AP"


def test_technician_cannot_manage_groups(superadmin, outbox):
    tech = invite_and_activate(superadmin, outbox, "tech-grp@vault.example.com")
    other = invite_and_activate(superadmin, outbox, "other-grp@vault.example.com")

    # Cannot create a group (admin-only).
    from . import crypto_helpers as ch
    gpriv, gpub = ch.generate_rsa_keypair()
    resp = tech.post(
        "/api/groups",
        {
            "name": "Hack Team",
            "public_key": ch.public_key_to_b64(gpub),
            "wrapped_group_private_key": ch.hybrid_wrap(
                tech.private_key.public_key(), ch.private_key_to_pkcs8(gpriv)
            ),
        },
    )
    assert resp.status_code == 403

    # Admin creates a group with the technician as plain member.
    group = superadmin.create_group("Team Print")
    superadmin.add_group_member(group["id"], tech)

    # Member technician cannot add others, cannot delete, cannot remove.
    resp = tech.post(
        f"/api/groups/{group['id']}/members",
        {"user_id": other.user["id"], "wrapped_group_private_key": None, "is_manager": False},
    )
    assert resp.status_code == 403
    resp = tech.delete(f"/api/groups/{group['id']}")
    assert resp.status_code == 403
    resp = tech.post(f"/api/groups/{group['id']}/members/{tech.user['id']}/remove", None)
    assert resp.status_code == 403

    # Technician has full read visibility over ALL groups (directory data), but
    # cannot manage them: am_manager is false and management endpoints 403.
    superadmin.create_group("Team Segreto")
    listed = tech.get("/api/groups").json()
    visible = {g["name"] for g in listed}
    assert "Team Print" in visible
    assert "Team Segreto" in visible
    assert all(g["am_manager"] is False for g in listed)
    # A group the technician does not belong to leaks no group private key.
    segreto = next(g for g in listed if g["name"] == "Team Segreto")
    assert segreto["my_wrapped_private_key"] is None


def test_state_token_moves_for_the_other_members_when_a_group_key_rotates(superadmin, outbox):
    """A rotation must be visible to a member who is polling.

    Rotating replaces the group keypair and re-wraps every key the group owns.
    It changes no count and touches no item row, so the digest behind the vault
    polling never moved: a member with a tab open kept using the group key they
    already held, could not open anything wrapped since, and was told those
    items were "waiting for their key".
    """
    alice = invite_and_activate(superadmin, outbox, "rot-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "rot-b@vault.example.com")
    group = superadmin.create_group("Team Rotazione")
    superadmin.add_group_member(group["id"], alice)
    superadmin.add_group_member(group["id"], bob)

    def alice_token() -> str:
        resp = alice.get("/api/vault/items/summary")
        assert resp.status_code == 200, resp.text
        return resp.json()["state_token"]

    before = alice_token()
    # Removing bob rotates the key; alice stays in, with a new wrap.
    superadmin.remove_group_members_with_rotation(group["id"], [bob.user["id"]])
    assert alice_token() != before, "the rotation left alice's token unchanged"


def test_renaming_a_group_keeps_everything_else(superadmin, outbox):
    """A name is a label: no key material moves, so nothing may be disturbed."""
    alice = invite_and_activate(superadmin, outbox, "ren-a@vault.example.com")
    group = superadmin.create_group("Nome Vecchio")
    superadmin.add_group_member(group["id"], alice)
    item = superadmin.create_item("credential", {"title": "Del gruppo", "password": "pw"})
    superadmin.share_with_group(item, group["id"], "read")
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Del gruppo"

    resp = superadmin.patch(f"/api/groups/{group['id']}", {"name": "Nome Nuovo"})
    assert resp.status_code == 200, resp.text
    renamed = resp.json()
    assert renamed["name"] == "Nome Nuovo"
    assert renamed["key_version"] == group["key_version"]
    assert renamed["public_key"] == group["public_key"]
    assert {m["user_id"] for m in renamed["members"]} == {
        m["user_id"] for m in group["members"]
    } | {alice.user["id"]}

    # The member still reads what the group shares, with the same key.
    alice.item_key_cache.clear()
    alice.group_private_cache.clear()
    assert alice.decrypt_meta(alice.find_item(item["id"]))["title"] == "Del gruppo"

    # The label every item owned by the group is shown under follows the rename,
    # and the polling digest moves so an open client actually reloads to see it.
    owned = superadmin.create_item("credential", {"title": "Di proprieta", "password": "pw"})
    superadmin.share_with_group(owned, group["id"], "write")
    resp = superadmin.post(
        f"/api/vault/items/{owned['id']}/transfer-ownership",
        {"new_owner_group_id": group["id"]},
    )
    assert resp.status_code == 200, resp.text
    assert superadmin.find_item(owned["id"])["owner_label"] == "Nome Nuovo"
    before = superadmin.get("/api/vault/items/summary").json()["state_token"]
    assert superadmin.patch(f"/api/groups/{group['id']}", {"name": "Nome Ancora"}).status_code == 200
    assert superadmin.find_item(owned["id"])["owner_label"] == "Nome Ancora"
    assert (
        superadmin.get("/api/vault/items/summary").json()["state_token"] != before
    ), "the rename left the polling digest unchanged"

    # A name already taken is refused, and an empty one too.
    superadmin.create_group("Occupato")
    assert superadmin.patch(f"/api/groups/{group['id']}", {"name": "Occupato"}).status_code == 409
    assert superadmin.patch(f"/api/groups/{group['id']}", {"name": "   "}).status_code == 400
    # A plain member cannot rename.
    assert alice.patch(f"/api/groups/{group['id']}", {"name": "Mio"}).status_code == 403
