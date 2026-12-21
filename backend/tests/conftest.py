"""Test setup: the suite runs against a REAL SQL Server (production parity —
no SQLite anywhere). Connection resolution:

1. TEST_ODBC env var (ODBC string WITHOUT Database=) — used by CI, which
   points it at a throwaway SQL Server service container on GitHub runners.
2. Otherwise, derived from AZURE_SQL_CONNECTION_STRING with the Database
   swapped for a dedicated `vault_test` DB on the same server (created
   automatically as Basic edition if missing). Tests DROP every table on
   each run, so they always refuse to touch a database whose name does not
   contain "test".
"""
import os
import time

import pyodbc

TEST_DB_NAME = "vault_test"


def _resolve_odbc_base() -> str:
    odbc = os.environ.get("TEST_ODBC", "")
    if not odbc:
        base = os.environ.get("AZURE_SQL_CONNECTION_STRING", "")
        if not base:
            raise RuntimeError(
                "Config test mancante: imposta TEST_ODBC (stringa ODBC senza Database=) "
                "oppure AZURE_SQL_CONNECTION_STRING (il Database verrà sostituito con "
                f"'{TEST_DB_NAME}')."
            )
        # Strip any Database=... — tests must never run on the configured DB.
        odbc = ";".join(
            p for p in base.split(";") if p and not p.lower().startswith("database=")
        )
    return odbc.rstrip(";") + ";"


_ODBC_BASE = _resolve_odbc_base()
assert "test" in TEST_DB_NAME  # tests wipe tables: only ever on a *test* database


def _ensure_test_database() -> None:
    """Create the test database if missing, waiting for the server."""
    is_azure = "database.windows.net" in _ODBC_BASE.lower()
    last_error: Exception | None = None
    for _ in range(30):
        try:
            with pyodbc.connect(
                _ODBC_BASE + "Database=master;", autocommit=True, timeout=8
            ) as conn:
                row = conn.execute(
                    "SELECT state_desc FROM sys.databases WHERE name = ?", TEST_DB_NAME
                ).fetchone()
                if row is None:
                    if is_azure:
                        # Explicit cheapest tier — a bare CREATE DATABASE on
                        # Azure SQL would default to an expensive vCore SLO.
                        conn.execute(
                            f"CREATE DATABASE [{TEST_DB_NAME}] "
                            "(EDITION = 'Basic', SERVICE_OBJECTIVE = 'Basic')"
                        )
                    else:
                        conn.execute(f"CREATE DATABASE [{TEST_DB_NAME}]")
                elif row[0] == "ONLINE":
                    return
            # Azure creates asynchronously: poll until ONLINE.
            time.sleep(5 if is_azure else 2)
        except pyodbc.Error as exc:
            last_error = exc
            time.sleep(3)
    raise RuntimeError(
        f"SQL Server di test non pronto ({_ODBC_BASE.split('Pwd=')[0]}...): {last_error}"
    )


_ensure_test_database()

os.environ["ENVIRONMENT"] = "development"
os.environ.pop("DATABASE_URL", None)
os.environ["AZURE_SQL_CONNECTION_STRING"] = _ODBC_BASE + f"Database={TEST_DB_NAME};"
os.environ["SUPERADMIN_EMAIL"] = "root@vault.example.com"
os.environ["SUPERADMIN_PASSWORD"] = "RootPassword123!"
os.environ["SESSION_SECRET"] = "test-secret"
os.environ["FRONTEND_URL"] = "http://testserver"

import re

import pytest
from fastapi.testclient import TestClient

from app import emailer
from app.bootstrap import ensure_superadmin
from app.database import Base, SessionLocal, engine
from app.deps import limiter
from app.main import app
from app import security

# The login secret is derived with PBKDF2 (security.derive_auth_key). Clients do
# it in production; here the Actor still sends the plain password (scheme 1),
# so the server derives it on every login and activation. 600 000 rounds each
# would add minutes to the suite and test nothing extra.
security.AUTH_KDF_ITERATIONS = 1_000

from . import crypto_helpers as ch

limiter.enabled = False

SUPERADMIN_EMAIL = "root@vault.example.com"
SUPERADMIN_PASSWORD = "RootPassword123!"


@pytest.fixture()
def outbox(monkeypatch):
    sent: list[dict] = []

    def fake_send(to: str, subject: str, body: str, html: str | None = None) -> None:
        sent.append({"to": to, "subject": subject, "body": body, "html": html})

    monkeypatch.setattr(emailer, "_send", fake_send)
    return sent


def extract_code(body: str) -> str:
    match = re.search(r"\b(\d{6})\b", body)
    assert match, f"no verification code in email body: {body}"
    return match.group(1)


def email_code(actor: "Actor", outbox: list, purpose: str, **target) -> str:
    """Ask the server to email `actor` a verification code and read it back."""
    resp = actor.post("/api/auth/verification-code", {"purpose": purpose, **target})
    assert resp.status_code == 200, resp.text
    assert outbox[-1]["to"] == actor.email
    return extract_code(outbox[-1]["body"])


def extract_token(body: str) -> str:
    match = re.search(r"token=([A-Za-z0-9_\-]+)", body)
    assert match, f"no token in email body: {body}"
    return match.group(1)


@pytest.fixture()
def db_reset():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        ensure_superadmin(db)
    yield


class Actor:
    """A simulated browser client: own cookie jar, own RSA keypair, performs
    the same client-side crypto as the real frontend."""

    def __init__(self, email: str, password: str):
        self.client = TestClient(app)
        self.email = email
        self.password = password
        self.private_key = None
        self.public_key = None
        self.csrf: str | None = None
        self.user: dict | None = None
        self.item_key_cache: dict[int, bytes] = {}
        self.group_private_cache: dict[int, object] = {}

    # ---------- HTTP helpers ----------

    def _headers(self) -> dict:
        return {"x-csrf-token": self.csrf} if self.csrf else {}

    def get(self, url: str, **kw):
        return self.client.get(url, **kw)

    def post(self, url: str, json_body=None, **kw):
        return self.client.post(url, json=json_body, headers=self._headers(), **kw)

    def patch(self, url: str, json_body=None, **kw):
        return self.client.patch(url, json=json_body, headers=self._headers(), **kw)

    def delete(self, url: str, json_body=None, **kw):
        if json_body is None:
            return self.client.delete(url, headers=self._headers(), **kw)
        return self.client.request("DELETE", url, json=json_body, headers=self._headers(), **kw)

    # ---------- Auth ----------

    def login(self, totp_code: str | None = None, expect: int = 200):
        body = {"email": self.email, "password": self.password}
        if totp_code:
            body["totp_code"] = totp_code
        resp = self.client.post("/api/auth/login", json=body)
        assert resp.status_code == expect, resp.text
        if expect == 200:
            data = resp.json()
            if not data.get("mfa_required"):
                self.csrf = data["csrf_token"]
                self.user = data["user"]
        return resp

    def activate(self, token: str):
        resp = self.client.post(
            "/api/auth/activate", json={"token": token, "password": self.password}
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        self.csrf = data["csrf_token"]
        self.user = data["user"]
        return resp

    # ---------- Vault keys ----------

    def enroll(self, expect: int = 200):
        self.private_key, self.public_key = ch.generate_rsa_keypair()
        resp = self.post(
            "/api/vault/keys/enroll",
            {
                "public_key": ch.public_key_to_b64(self.public_key),
                "encrypted_private_key": ch.encrypt_private_key(self.private_key, self.password),
                "kdf": "PBKDF2-SHA256",
                "kdf_iterations": ch.TEST_KDF_ITERATIONS,
            },
        )
        assert resp.status_code == expect, resp.text
        if expect == 200:
            self.item_key_cache.clear()
            self.group_private_cache.clear()
        return resp

    def unlock(self):
        """Fetch encrypted private key and decrypt with the login password â€”
        exactly what the real client does at vault unlock."""
        resp = self.get("/api/vault/keys/me")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["enrolled"], "not enrolled"
        self.private_key = ch.decrypt_private_key(data["encrypted_private_key"], self.password)
        return data

    # ---------- Items ----------

    def create_item(
        self,
        item_type: str,
        meta: dict,
        parent_id: int | None = None,
        content: bytes | None = None,
        hidden: bool = False,
    ) -> dict:
        params: dict = {"hidden": str(hidden).lower()}
        if parent_id is not None:
            params["parent_id"] = parent_id
        resp = self.get("/api/vault/items/recipients", params=params)
        assert resp.status_code == 200, resp.text
        recipients = resp.json()

        item_key = ch.new_item_key()
        keys = []
        seen = set()
        for r in recipients["users"]:
            if r["user_id"] in seen:
                continue
            seen.add(r["user_id"])
            perm = "write" if r["user_id"] == self.user["id"] else r["permission"]
            keys.append(
                {
                    "user_id": r["user_id"],
                    "wrapped_key": ch.wrap_key(ch.public_key_from_b64(r["public_key"]), item_key),
                    "permission": perm,
                }
            )
        group_keys = [
            {
                "group_id": g["group_id"],
                "wrapped_key": ch.wrap_key(ch.public_key_from_b64(g["public_key"]), item_key),
                "permission": g["permission"],
            }
            for g in recipients["groups"]
        ]
        body = {
            "item_type": item_type,
            "parent_id": parent_id,
            "hidden": hidden,
            "meta_ciphertext": ch.encrypt_meta(item_key, meta),
            "content_ciphertext": ch.encrypt_payload(item_key, content) if content else None,
            "keys": keys,
            "group_keys": group_keys,
        }
        resp = self.post("/api/vault/items", body)
        assert resp.status_code == 201, resp.text
        item = resp.json()
        self.item_key_cache[item["id"]] = item_key
        return item

    def list_items(self) -> list[dict]:
        resp = self.get("/api/vault/items")
        assert resp.status_code == 200, resp.text
        return resp.json()

    def get_group_private(self, group_id: int):
        if group_id in self.group_private_cache:
            return self.group_private_cache[group_id]
        resp = self.get("/api/groups")
        assert resp.status_code == 200
        for g in resp.json():
            if g["id"] == group_id:
                assert g["my_wrapped_private_key"], "no group key for me"
                pkcs8 = ch.hybrid_unwrap(self.private_key, g["my_wrapped_private_key"])
                priv = ch.private_key_from_pkcs8(pkcs8)
                self.group_private_cache[group_id] = priv
                return priv
        raise AssertionError(f"group {group_id} not visible")

    def item_key_for(self, item: dict) -> bytes:
        if item["id"] in self.item_key_cache:
            return self.item_key_cache[item["id"]]
        if item.get("wrapped_key"):
            key = ch.unwrap_key(self.private_key, item["wrapped_key"])
        elif item.get("group_wraps"):
            gw = item["group_wraps"][0]
            gpriv = self.get_group_private(gw["group_id"])
            key = ch.unwrap_key(gpriv, gw["wrapped_key"])
        else:
            raise AssertionError(f"no key material for item {item['id']}")
        self.item_key_cache[item["id"]] = key
        return key

    def decrypt_meta(self, item: dict) -> dict:
        return ch.decrypt_meta(self.item_key_for(item), item["meta_ciphertext"])

    def read_content(self, item: dict) -> bytes:
        resp = self.get(f"/api/vault/items/{item['id']}/content")
        assert resp.status_code == 200, resp.text
        blob = resp.json()["content_ciphertext"]
        return ch.decrypt_payload(self.item_key_for(item), blob)

    def find_item(self, item_id: int) -> dict | None:
        for it in self.list_items():
            if it["id"] == item_id:
                return it
        return None

    # ---------- Sharing ----------

    def share_with_user(
        self, item: dict, target: "Actor", permission: str = "read", expect: int = 200
    ):
        pk_resp = self.get(f"/api/users/{target.user['id']}/public-key")
        item_key = self.item_key_for(item)
        if pk_resp.status_code == 404:
            body = {
                "user_id": target.user["id"],
                "permission": permission,
                "root_item_id": item["id"],
                "entries": [],
                "pending_item_ids": [item["id"]],
            }
        else:
            target_pub = ch.public_key_from_b64(pk_resp.json()["public_key"])
            body = {
                "user_id": target.user["id"],
                "permission": permission,
                "root_item_id": item["id"],
                "entries": [
                    {"item_id": item["id"], "wrapped_key": ch.wrap_key(target_pub, item_key)}
                ],
                "pending_item_ids": [],
            }
        resp = self.post("/api/vault/shares/batch", body)
        assert resp.status_code == expect, resp.text
        return resp

    def share_with_group(self, item: dict, group_id: int, permission: str = "read"):
        resp = self.get("/api/groups")
        group = next(g for g in resp.json() if g["id"] == group_id)
        item_key = self.item_key_for(item)
        body = {
            "group_id": group_id,
            "permission": permission,
            "root_item_id": item["id"],
            "entries": [
                {
                    "item_id": item["id"],
                    "wrapped_key": ch.wrap_key(
                        ch.public_key_from_b64(group["public_key"]), item_key
                    ),
                }
            ],
        }
        r = self.post("/api/vault/shares/batch", body)
        assert r.status_code == 200, r.text
        return r

    def fulfill_pending(self) -> int:
        resp = self.get("/api/vault/pending/fulfillable")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        item_shares = []
        for p in data["item_shares"]:
            if p["my_wrapped_key"]:
                item_key = ch.unwrap_key(self.private_key, p["my_wrapped_key"])
            else:
                gw = p["my_group_wrap"]
                gpriv = self.get_group_private(gw["group_id"])
                item_key = ch.unwrap_key(gpriv, gw["wrapped_key"])
            target_pub = ch.public_key_from_b64(p["target_public_key"])
            item_shares.append(
                {"pending_id": p["pending_id"], "wrapped_key": ch.wrap_key(target_pub, item_key)}
            )
        group_members = []
        for gm in data["group_members"]:
            gpriv_pkcs8 = ch.hybrid_unwrap(
                self.private_key, gm["my_wrapped_group_private_key"]
            )
            target_pub = ch.public_key_from_b64(gm["target_public_key"])
            group_members.append(
                {
                    "group_id": gm["group_id"],
                    "user_id": gm["target_user_id"],
                    "wrapped_group_private_key": ch.hybrid_wrap(target_pub, gpriv_pkcs8),
                }
            )
        if not item_shares and not group_members:
            return 0
        resp = self.post(
            "/api/vault/pending/fulfill",
            {"item_shares": item_shares, "group_members": group_members},
        )
        assert resp.status_code == 200, resp.text
        return resp.json()["fulfilled"]

    # ---------- Groups ----------

    def create_group(self, name: str) -> dict:
        gpriv, gpub = ch.generate_rsa_keypair()
        body = {
            "name": name,
            "public_key": ch.public_key_to_b64(gpub),
            "wrapped_group_private_key": ch.hybrid_wrap(
                self.private_key.public_key(), ch.private_key_to_pkcs8(gpriv)
            ),
        }
        resp = self.post("/api/groups", body)
        assert resp.status_code == 201, resp.text
        group = resp.json()
        self.group_private_cache[group["id"]] = gpriv
        return group

    def add_group_member(self, group_id: int, target: "Actor"):
        gpriv = self.get_group_private(group_id)
        pk_resp = self.get(f"/api/users/{target.user['id']}/public-key")
        if pk_resp.status_code == 404:
            wrapped = None  # pending membership
        else:
            target_pub = ch.public_key_from_b64(pk_resp.json()["public_key"])
            wrapped = ch.hybrid_wrap(target_pub, ch.private_key_to_pkcs8(gpriv))
        resp = self.post(
            f"/api/groups/{group_id}/members",
            {"user_id": target.user["id"], "wrapped_group_private_key": wrapped},
        )
        assert resp.status_code == 200, resp.text
        return resp.json()

    def remove_group_members_with_rotation(self, group_id: int, target_user_ids: list[int]):
        """Batch removal: ONE rotation covering everyone selected."""
        data_resp = self.get(
            f"/api/groups/{group_id}/rotation-data",
            params=[("exclude_user_ids", uid) for uid in target_user_ids],
        )
        assert data_resp.status_code == 200, data_resp.text
        data = data_resp.json()
        old_gpriv = self.get_group_private(group_id)

        new_gpriv, new_gpub = ch.generate_rsa_keypair()
        member_wraps = [
            {
                "user_id": m["user_id"],
                "wrapped_group_private_key": ch.hybrid_wrap(
                    ch.public_key_from_b64(m["public_key"]), ch.private_key_to_pkcs8(new_gpriv)
                ),
            }
            for m in data["remaining_members"]
        ]
        item_wraps = []
        for entry in data["items"]:
            raw = ch.unwrap_key(old_gpriv, entry["wrapped_key"])
            item_wraps.append(
                {"item_id": entry["item_id"], "wrapped_key": ch.wrap_key(new_gpub, raw)}
            )
        resp = self.post(
            f"/api/groups/{group_id}/members/remove-batch",
            {
                "user_ids": target_user_ids,
                "new_public_key": ch.public_key_to_b64(new_gpub),
                "member_wraps": member_wraps,
                "item_wraps": item_wraps,
            },
        )
        assert resp.status_code == 200, resp.text
        self.group_private_cache[group_id] = new_gpriv
        return resp.json()


@pytest.fixture()
def superadmin(db_reset) -> Actor:
    actor = Actor(SUPERADMIN_EMAIL, SUPERADMIN_PASSWORD)
    actor.login()
    actor.enroll()
    return actor


def invite_and_activate(
    admin: Actor, outbox: list, email: str, role: str = "technician",
    password: str = "UserPassword123!", enroll: bool = True,
) -> Actor:
    body = {"email": email, "display_name": email.split("@")[0], "role": role}
    if role == "admin":
        body["email_code"] = email_code(admin, outbox, "admin_invite", target_email=email)
    resp = admin.post("/api/users", body)
    assert resp.status_code == 201, resp.text
    token = extract_token(outbox[-1]["body"])
    actor = Actor(email, password)
    actor.activate(token)
    if enroll:
        actor.enroll()
    return actor
