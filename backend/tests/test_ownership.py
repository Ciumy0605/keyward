"""Ownership hand-over: an item must never stay stuck with an owner who left,
and a group-owned item must follow the group's current owner."""
from .conftest import invite_and_activate


def transfer(actor, item, expect: int = 200, **body):
    resp = actor.post(f"/api/vault/items/{item['id']}/transfer-ownership", body)
    assert resp.status_code == expect, resp.text
    return resp


def test_transfer_to_user_requires_the_new_owner_to_hold_the_key(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice-own1@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob-own1@vault.example.com")

    item = alice.create_item("credential", {"title": "Passaggio", "password": "pw"})

    # Bob has no key: handing the item over would strand it.
    transfer(alice, item, expect=400, new_owner_user_id=bob.user["id"])

    alice.share_with_user(item, bob, "read")
    transfer(alice, item, new_owner_user_id=bob.user["id"])

    # Ownership carries write, whatever the old share said.
    bob_view = bob.find_item(item["id"])
    assert bob_view is not None
    assert bob_view["is_owner"] is True
    assert bob_view["permission"] == "write"
    assert bob.decrypt_meta(bob_view)["title"] == "Passaggio"

    # The previous owner keeps nothing.
    assert alice.find_item(item["id"]) is None


def test_new_owner_can_share_old_owner_cannot(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice-own2@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob-own2@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, "carol-own2@vault.example.com")

    item = alice.create_item("credential", {"title": "X", "password": "pw"})
    alice.share_with_user(item, bob, "read")
    alice_view = alice.find_item(item["id"])
    transfer(alice, item, new_owner_user_id=bob.user["id"], keep_old_access=True)

    # Alice kept the key but not the ownership: no re-sharing.
    alice.share_with_user(alice_view, carol, "read", expect=403)
    bob.share_with_user(bob.find_item(item["id"]), carol, "read")
    assert carol.find_item(item["id"]) is not None


def test_hidden_item_cannot_change_owner(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice-own3@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob-own3@vault.example.com")

    item = alice.create_item("note", {"title": "Segreta"}, hidden=True)
    # Nobody else can ever hold its key, so the transfer would destroy it.
    transfer(alice, item, expect=400, new_owner_user_id=bob.user["id"])


def test_group_owned_item_follows_the_group_owner(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice-own4@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "bob-own4@vault.example.com")
    carol = invite_and_activate(superadmin, outbox, "carol-own4@vault.example.com")

    # Creating groups is admin-only; the admin then hands this one to Alice.
    group = superadmin.create_group("Team Ownership")
    superadmin.add_group_member(group["id"], alice)
    superadmin.add_group_member(group["id"], bob)
    resp = superadmin.post(
        f"/api/groups/{group['id']}/transfer-ownership",
        {"new_owner_user_id": alice.user["id"]},
    )
    assert resp.status_code == 200, resp.text

    item = alice.create_item("credential", {"title": "Del team", "password": "pw"})
    alice.share_with_group(item, group["id"], "write")
    transfer(alice, item, new_owner_group_id=group["id"])

    alice_view = alice.find_item(item["id"])
    assert alice_view["owner_group_id"] == group["id"]
    assert alice_view["owner_label"] == "Team Ownership"
    # The group's owner holds the ownership rights...
    assert alice_view["is_owner"] is True
    # ...a plain member does not, even with the group's write access.
    bob_view = bob.find_item(item["id"])
    assert bob_view["is_owner"] is False
    assert bob_view["permission"] == "write"
    bob.share_with_user(bob_view, carol, "read", expect=403)

    # Hand the GROUP over: the rights move with it, with no item ever touched.
    resp = alice.post(
        f"/api/groups/{group['id']}/transfer-ownership",
        {"new_owner_user_id": bob.user["id"]},
    )
    assert resp.status_code == 200, resp.text

    assert alice.find_item(item["id"])["is_owner"] is False
    assert bob.find_item(item["id"])["is_owner"] is True
    # The new owner can share; the old one no longer can.
    alice.share_with_user(alice.find_item(item["id"]), carol, "read", expect=403)
    bob.share_with_user(bob.find_item(item["id"]), carol, "read")
    assert carol.find_item(item["id"]) is not None


def test_cascade_hands_over_the_whole_subtree_but_never_the_hidden(superadmin, outbox):
    # Handing a parent over and leaving a child behind is the split this is
    # meant to undo: a folder owned by the group with a subfolder still owned by
    # whoever made it. Hidden items stay out — hiding means private.
    alice = invite_and_activate(superadmin, outbox, "casc-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "casc-b@vault.example.com")

    root = alice.create_item("folder", {"title": "IT"})
    alice.share_with_user(root, bob, "write")
    # A subfolder made by someone else inside it: the admin's cascade takes it.
    bobs_sub = bob.create_item("folder", {"title": "ACME"}, parent_id=root["id"])
    alices_sub = alice.create_item("folder", {"title": "Globex"}, parent_id=root["id"])
    secret = alice.create_item(
        "note", {"title": "Segreta"}, parent_id=root["id"], hidden=True
    )

    # The super-admin can hand over everything it reaches.
    superadmin.share_with_user(superadmin.find_item(root["id"]), bob, "write")
    resp = superadmin.post(
        f"/api/vault/items/{root['id']}/transfer-ownership",
        {"new_owner_user_id": bob.user["id"], "cascade": True, "keep_old_access": True},
    )
    assert resp.status_code == 200, resp.text

    by_id = {i["id"]: i for i in bob.list_items()}
    assert by_id[root["id"]]["is_owner"] is True
    assert by_id[alices_sub["id"]]["is_owner"] is True  # inherited, though Alice made it
    assert by_id[bobs_sub["id"]]["is_owner"] is True
    # The hidden note never moved, and never reached Bob at all.
    assert secret["id"] not in by_id
    assert alice.find_item(secret["id"])["is_owner"] is True


def test_transfer_can_be_rerun_to_repair_a_drifted_subtree(superadmin, outbox):
    # Judging "already the owner" by the root alone refused the repair for a
    # subtree that had drifted — exactly when you need to re-run it.
    alice = invite_and_activate(superadmin, outbox, "redo-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "redo-b@vault.example.com")

    root = alice.create_item("folder", {"title": "Radice"})
    alice.share_with_user(root, bob, "write")
    transfer(alice, root, new_owner_user_id=bob.user["id"], keep_old_access=True)

    # A child drifts in afterwards, still owned by Alice. A freshly *created*
    # child would now inherit the root's (Bob's) ownership, so the drift is made
    # the only way it still can be: Alice creates it in her own space — she owns
    # it — and moves it under the now-Bob-owned root. Move keeps the owner.
    drifted = alice.create_item("credential", {"title": "Dopo", "password": "pw"})
    resp = alice.post(f"/api/vault/items/{drifted['id']}/move", {"new_parent_id": root["id"]})
    assert resp.status_code == 200, resp.text
    assert alice.find_item(drifted["id"])["is_owner"] is True

    # Re-running the same transfer must be allowed, and must pull it in line. The
    # cascade only hands over items the target can already decrypt, so Bob is
    # given a key on both the root and the drifted child first (move carried the
    # child in but not a key for Bob — creation used to, ownership no longer does).
    superadmin.share_with_user(superadmin.find_item(root["id"]), bob, "write")
    alice.share_with_user(drifted, bob, "write")
    resp = superadmin.post(
        f"/api/vault/items/{root['id']}/transfer-ownership",
        {"new_owner_user_id": bob.user["id"], "cascade": True, "keep_old_access": True},
    )
    assert resp.status_code == 200, resp.text
    assert bob.find_item(drifted["id"])["is_owner"] is True


def test_new_item_in_a_shared_folder_belongs_to_the_root_owner(superadmin, outbox):
    # A file added to (or imported into) a shared folder belongs to the folder's
    # ROOT, not to whoever added it. The creator keeps working access; the root
    # owns it. Ownership follows the top of the tree, not the immediate parent.
    alice = invite_and_activate(superadmin, outbox, "rootown-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "rootown-b@vault.example.com")

    root = alice.create_item("folder", {"title": "Condivisa"})
    alice.share_with_user(root, bob, "write")

    # Bob adds a nested subfolder and a file two levels down.
    sub = bob.create_item("folder", {"title": "sub"}, parent_id=root["id"])
    item = bob.create_item(
        "credential", {"title": "Aggiunta di Bob", "password": "pw"}, parent_id=sub["id"]
    )

    alice_view = alice.find_item(item["id"])
    assert alice_view["owner_id"] == alice.user["id"]
    assert alice_view["is_owner"] is True
    assert alice.decrypt_meta(alice_view)["title"] == "Aggiunta di Bob"
    # created_by still records who actually added it.
    assert alice_view["created_by_id"] == bob.user["id"]
    # The subfolder Bob made along the way is Alice's too.
    assert alice.find_item(sub["id"])["is_owner"] is True

    # Bob keeps working access but is not the owner.
    bob_view = bob.find_item(item["id"])
    assert bob_view["is_owner"] is False
    assert bob_view["permission"] == "write"


def test_new_item_in_a_group_owned_folder_belongs_to_the_group(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "grpown-a@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "grpown-b@vault.example.com")

    group = superadmin.create_group("Team Root")
    superadmin.add_group_member(group["id"], alice)
    superadmin.add_group_member(group["id"], bob)
    superadmin.post(
        f"/api/groups/{group['id']}/transfer-ownership",
        {"new_owner_user_id": alice.user["id"]},
    )

    # A folder owned by the group.
    root = alice.create_item("folder", {"title": "Del team"})
    alice.share_with_group(root, group["id"], "write")
    transfer(alice, root, new_owner_group_id=group["id"])

    # Bob, a plain member, adds a file inside: it belongs to the GROUP, not Bob.
    item = bob.create_item(
        "credential", {"title": "Contributo", "password": "pw"}, parent_id=root["id"]
    )
    bob_view = bob.find_item(item["id"])
    assert bob_view["owner_group_id"] == group["id"]
    assert bob_view["owner_label"] == "Team Root"
    assert bob.decrypt_meta(bob_view)["title"] == "Contributo"
    # The group's current owner (Alice) holds ownership rights; Bob does not.
    assert alice.find_item(item["id"])["is_owner"] is True
    assert bob_view["is_owner"] is False


def test_remove_several_members_rotates_the_key_once(superadmin, outbox):
    heidi = invite_and_activate(superadmin, outbox, "batch-e@vault.example.com")
    judy = invite_and_activate(superadmin, outbox, "batch-f@vault.example.com")
    ivan = invite_and_activate(superadmin, outbox, "batch-g@vault.example.com")

    group = superadmin.create_group("Team Batch")
    for m in (heidi, judy, ivan):
        superadmin.add_group_member(group["id"], m)
    item = superadmin.create_item("credential", {"title": "Del team", "password": "pw"})
    superadmin.share_with_group(item, group["id"], "read")
    assert heidi.find_item(item["id"]) is not None

    before = next(g for g in superadmin.get("/api/groups").json() if g["id"] == group["id"])
    superadmin.remove_group_members_with_rotation(group["id"], [heidi.user["id"], judy.user["id"]])
    after = next(g for g in superadmin.get("/api/groups").json() if g["id"] == group["id"])

    # One rotation for both, not one each.
    assert after["key_version"] == before["key_version"] + 1
    assert {m["user_id"] for m in after["members"]} == {
        superadmin.user["id"],
        ivan.user["id"],
    }
    for gone in (heidi, judy):
        gone.item_key_cache.clear()
        gone.group_private_cache.clear()
        assert gone.find_item(item["id"]) is None
    # Whoever stays keeps reading through the new key.
    ivan.item_key_cache.clear()
    ivan.group_private_cache.clear()
    assert ivan.decrypt_meta(ivan.find_item(item["id"]))["title"] == "Del team"


def test_batch_removal_refuses_the_group_owner(superadmin, outbox):
    heidi = invite_and_activate(superadmin, outbox, "batch-own@vault.example.com")
    group = superadmin.create_group("Team Batch Owner")
    superadmin.add_group_member(group["id"], heidi)
    resp = superadmin.post(
        f"/api/groups/{group['id']}/members/remove-batch",
        {"user_ids": [superadmin.user["id"], heidi.user["id"]]},
    )
    assert resp.status_code == 400, resp.text


def test_owning_group_cannot_be_stripped_of_its_key(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "alice-own5@vault.example.com")

    group = superadmin.create_group("Team Revoca")
    superadmin.add_group_member(group["id"], alice)
    superadmin.post(
        f"/api/groups/{group['id']}/transfer-ownership",
        {"new_owner_user_id": alice.user["id"]},
    )

    item = alice.create_item("credential", {"title": "Y", "password": "pw"})
    alice.share_with_group(item, group["id"], "write")
    transfer(alice, item, new_owner_group_id=group["id"])

    # Revoking the owning group's share would leave the item with an owner that
    # cannot decrypt it.
    resp = alice.post(
        f"/api/vault/shares/{item['id']}/revoke",
        {"group_id": group["id"], "recursive": False},
    )
    assert resp.status_code == 400, resp.text
