"""GET /api/users/{id}/access: the folder map behind the admin's user panel."""
from .conftest import invite_and_activate


def _access(admin, user_id):
    resp = admin.get(f"/api/users/{user_id}/access")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    return body, {f["item_id"]: f for f in body["folders"]}


def test_solo_admin(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "acc-alice@vault.example.com")
    assert alice.get(f"/api/users/{alice.user['id']}/access").status_code == 403
    assert superadmin.get("/api/users/999999/access").status_code == 404


def test_proprietario_diretto_e_gruppo(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "acc-alice2@vault.example.com")
    bob = invite_and_activate(superadmin, outbox, "acc-bob2@vault.example.com")

    mia = alice.create_item("folder", {"title": "Di Alice"})
    diretta = alice.create_item("folder", {"title": "Diretta"})
    di_gruppo = alice.create_item("folder", {"title": "Del gruppo"})
    estranea = alice.create_item("folder", {"title": "Non per Bob"})

    alice.share_with_user(diretta, bob, "read")
    group = superadmin.create_group("acc-team")
    superadmin.add_group_member(group["id"], bob)
    alice.share_with_group(di_gruppo, group["id"], "write")

    body, folders = _access(superadmin, bob.user["id"])
    assert [g["name"] for g in body["groups"]] == ["acc-team"]

    assert folders[diretta["id"]]["permission"] == "read"
    assert folders[diretta["id"]]["direct"] is True
    assert folders[di_gruppo["id"]]["permission"] == "write"
    assert folders[di_gruppo["id"]]["group_ids"] == [group["id"]]
    assert estranea["id"] not in folders
    assert mia["id"] not in folders

    _, alice_folders = _access(superadmin, alice.user["id"])
    assert alice_folders[mia["id"]]["owner"] is True
    assert alice_folders[mia["id"]]["permission"] == "write"
    # Her own key on her own folder is ownership, not a share.
    assert alice_folders[mia["id"]]["direct"] is False


def test_admin_vede_tutto_tranne_i_nascosti_altrui(superadmin, outbox):
    alice = invite_and_activate(superadmin, outbox, "acc-alice3@vault.example.com")
    admin2 = invite_and_activate(superadmin, outbox, "acc-admin3@vault.example.com", role="admin")

    normale = alice.create_item("folder", {"title": "Normale"})
    nascosta = alice.create_item("folder", {"title": "Privata"}, hidden=True)

    _, folders = _access(superadmin, admin2.user["id"])
    assert folders[normale["id"]]["admin"] is True
    assert folders[normale["id"]]["permission"] == "write"
    # The key the admin got for being admin is the role, not a share.
    assert folders[normale["id"]]["direct"] is False
    assert nascosta["id"] not in folders


def test_i_nascosti_non_trapelano_a_chi_chiede(superadmin, outbox):
    """Alice's hidden folder is hers alone: the admin asking about Alice must
    not even learn it exists."""
    alice = invite_and_activate(superadmin, outbox, "acc-alice4@vault.example.com")
    nascosta = alice.create_item("folder", {"title": "Segreta"}, hidden=True)
    visibile = alice.create_item("folder", {"title": "Pubblica"})

    _, folders = _access(superadmin, alice.user["id"])
    assert nascosta["id"] not in folders
    assert visibile["id"] in folders

    # The owner herself, were she an admin asking, would see it.
    mia_nascosta = superadmin.create_item("folder", {"title": "Mia privata"}, hidden=True)
    _, own = _access(superadmin, superadmin.user["id"])
    assert own[mia_nascosta["id"]]["owner"] is True
