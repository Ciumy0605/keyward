"""The engine runs with pyodbc's fast_executemany, which binds a whole batch of
rows in one round trip. Ciphertext and wrapped keys live in NVARCHAR(max)
columns, and a silently truncated wrap is an item nobody can open again: these
tests write mixed batches the way a key rotation or a subtree transfer does and
read every byte back. Also: the index migration must survive a second instance
creating the same index at the same moment."""
import hashlib

from sqlalchemy import text

from app import bootstrap
from app.database import SessionLocal, engine
from app.models import User, VaultItem


def _digest(v: str | None) -> str | None:
    return None if v is None else hashlib.sha256(v.encode("utf-8")).hexdigest()


def test_bulk_update_keeps_every_byte(superadmin):
    # Lengths far apart, an empty string, values past the 4000/8000 thresholds,
    # and NULL as the first value of a column. ASCII only, like every value
    # these VARCHAR(max) columns hold (base64 inside JSON).
    metas = ["", "a", "x" * 9000, "+/=" * 1500, "{\"v\":1}" * 2000, "z" * 4001]
    contents = [None, "c" * 12000, None, "A/b+" * 5000, "", "k" * 70000]
    with SessionLocal() as db:
        owner = db.query(User).first().id
        rows = [VaultItem(item_type="note", owner_id=owner, meta_ciphertext="seed") for _ in metas]
        db.add_all(rows)
        db.commit()
        ids = [r.id for r in rows]
        # One flush updating the same columns on every row: an executemany.
        for r, m, c in zip(rows, metas, contents):
            r.meta_ciphertext = m
            r.content_ciphertext = c
        db.commit()
    with SessionLocal() as db:
        got = {i.id: i for i in db.query(VaultItem).filter(VaultItem.id.in_(ids))}
        for i, m, c in zip(ids, metas, contents):
            assert _digest(got[i].meta_ciphertext) == _digest(m)
            assert _digest(got[i].content_ciphertext) == _digest(c)


def test_index_migration_tolerates_a_concurrent_create(superadmin, monkeypatch):
    def indexes() -> set[str]:
        with engine.connect() as conn:
            return {
                r[0]
                for r in conn.execute(text("SELECT name FROM sys.indexes WHERE name IS NOT NULL"))
            }

    wanted = {name for _, name in bootstrap._ADDED_INDEXES}
    assert wanted <= indexes()
    # Every existence check answers "missing", as it would for an instance that
    # looked a moment before another one created them: each CREATE then fails.
    real_text = bootstrap.text
    monkeypatch.setattr(
        bootstrap, "text", lambda sql: real_text("SELECT 1 WHERE 1 = 0") if "sys.indexes" in sql else real_text(sql)
    )
    bootstrap._apply_index_migrations()  # must not raise
    monkeypatch.undo()
    assert wanted <= indexes()


def test_superseded_index_is_dropped_once_replaced(superadmin):
    def names() -> set[str]:
        with engine.connect() as conn:
            return {r[0] for r in conn.execute(text(
                "SELECT name FROM sys.indexes WHERE object_id = OBJECT_ID('vault_item_keys')"))}

    # An existing database still carries the old single-column index.
    with engine.begin() as conn:
        if "ix_vault_item_keys_user_id" not in names():
            conn.execute(text("CREATE INDEX ix_vault_item_keys_user_id ON vault_item_keys (user_id)"))
    assert "ix_vault_item_keys_user_id" in names()
    bootstrap._apply_index_migrations()
    assert "ix_vault_item_keys_user_id" not in names()
    assert "ix_vault_item_keys_user_covering" in names()
    bootstrap._apply_index_migrations()  # second run: nothing to do
