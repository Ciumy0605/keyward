"""Startup bootstrap: schema creation and the fixed super-admin account."""
import logging

from sqlalchemy import text
from sqlalchemy.orm import Session as DbSession

from datetime import timedelta

from .config import get_settings
from .database import Base, engine
from .models import (
    AuditLog,
    EmailToken,
    RegistrationRequest,
    ROLE_ADMIN,
    Session as SessionModel,
    User,
    VerificationCode,
    utcnow,
)
from .security import AUTH_SCHEME_DERIVED, derive_auth_key, hash_password

logger = logging.getLogger("vault.bootstrap")

# Columns added after the first release. create_all() never ALTERs an existing
# table, so add them idempotently here (SQL Server syntax; the app is
# SQL-Server-only). Kept tiny and additive — no data migration needed.
_ADDED_COLUMNS: list[tuple[str, str, str]] = [
    ("vault_items", "content_in_blob", "BIT NOT NULL DEFAULT 0"),
    ("vault_items", "hidden", "BIT NOT NULL DEFAULT 0"),
    ("vault_items", "created_by_id", "INT NULL"),
    ("vault_items", "owner_group_id", "INT NULL"),
    ("vault_items", "updated_by_id", "INT NULL"),
    ("vault_item_keys", "auto", "BIT NOT NULL DEFAULT 0"),
    ("vault_pending_shares", "auto", "BIT NOT NULL DEFAULT 0"),
    ("users", "mfa_last_timestep", "BIGINT NULL"),
    ("users", "auth_scheme", "INT NOT NULL DEFAULT 1"),
    ("registration_requests", "auth_scheme", "INT NOT NULL DEFAULT 1"),
    ("vault_user_keys", "recovery_private_key", "VARCHAR(MAX) NULL"),
    ("verification_codes", "requester_ip", "VARCHAR(64) NULL"),
]


def _apply_column_migrations() -> None:
    with engine.begin() as conn:
        for table, column, ddl in _ADDED_COLUMNS:
            exists = conn.execute(
                text(
                    "SELECT 1 FROM sys.columns "
                    "WHERE object_id = OBJECT_ID(:t) AND name = :c"
                ),
                {"t": table, "c": column},
            ).first()
            if not exists:
                conn.execute(text(f"ALTER TABLE [{table}] ADD [{column}] {ddl}"))
                logger.info("Migrated: added %s.%s", table, column)


# Indexes added after the first release, same reason as above: create_all()
# makes them on a new database but never on an existing table. Defined in
# models.py; created here by name when missing.
_ADDED_INDEXES: list[tuple[str, str]] = [
    ("vault_items", "ix_vault_items_updated_at"),
    ("vault_item_keys", "ix_vault_item_keys_user_covering"),
    ("audit_logs", "ix_audit_logs_action_created_at"),
]

# Superseded indexes: dropped once their replacement exists, so every key
# insert stops maintaining two indexes on the same leading column.
_DROPPED_INDEXES: list[tuple[str, str, str]] = [
    ("vault_item_keys", "ix_vault_item_keys_user_id", "ix_vault_item_keys_user_covering"),
]


def _apply_index_migrations() -> None:
    with engine.begin() as conn:
        for table, name in _ADDED_INDEXES:
            exists = conn.execute(
                text(
                    "SELECT 1 FROM sys.indexes "
                    "WHERE object_id = OBJECT_ID(:t) AND name = :n"
                ),
                {"t": table, "n": name},
            ).first()
            if not exists:
                index = next(i for i in Base.metadata.tables[table].indexes if i.name == name)
                # Two instances starting together (a slot swap, a scale-out) can
                # both see it missing: the loser's CREATE fails, and that must
                # not stop the app from starting.
                try:
                    with conn.begin_nested():
                        index.create(conn)
                    logger.info("Migrated: added index %s.%s", table, name)
                except Exception:
                    logger.warning("Index %s.%s not created (already being created?)", table, name, exc_info=True)
        for table, name, replacement in _DROPPED_INDEXES:
            have = {
                r[0]
                for r in conn.execute(
                    text("SELECT name FROM sys.indexes WHERE object_id = OBJECT_ID(:t) AND name IN (:a, :b)"),
                    {"t": table, "a": name, "b": replacement},
                )
            }
            if name in have and replacement in have:
                try:
                    with conn.begin_nested():
                        conn.execute(text(f"DROP INDEX IF EXISTS [{name}] ON [{table}]"))
                    logger.info("Migrated: dropped index %s.%s", table, name)
                except Exception:
                    logger.warning("Index %s.%s not dropped", table, name, exc_info=True)


def create_schema() -> None:
    Base.metadata.create_all(bind=engine)
    _apply_column_migrations()
    _apply_index_migrations()


def purge_old_data(db: DbSession) -> dict[str, int]:
    """GDPR storage limitation + hygiene: delete audit logs past the retention
    window (default 90 days) and clear expired sessions and used/expired email
    tokens. Runs at startup and once a day. Safe to call repeatedly."""
    settings = get_settings()
    now = utcnow()
    audit_cutoff = now - timedelta(days=settings.audit_retention_days)

    audit_deleted = (
        db.query(AuditLog)
        .filter(AuditLog.created_at < audit_cutoff)
        .delete(synchronize_session=False)
    )
    sessions_deleted = (
        db.query(SessionModel)
        .filter(SessionModel.expires_at < now)
        .delete(synchronize_session=False)
    )
    tokens_deleted = (
        db.query(EmailToken)
        .filter(EmailToken.expires_at < now)
        .delete(synchronize_session=False)
    )
    # Kept for a day after issue, not just until expiry: the daily cap on
    # wrong guesses (verification.py) counts them.
    codes_deleted = (
        db.query(VerificationCode)
        .filter(VerificationCode.created_at < now - timedelta(days=1))
        .delete(synchronize_session=False)
    )
    registrations_deleted = (
        db.query(RegistrationRequest)
        .filter(RegistrationRequest.created_at < now - timedelta(days=settings.registration_retention_days))
        .delete(synchronize_session=False)
    )
    db.commit()
    result = {
        "audit": audit_deleted,
        "sessions": sessions_deleted,
        "email_tokens": tokens_deleted,
        "verification_codes": codes_deleted,
        "registrations": registrations_deleted,
    }
    if any(result.values()):
        logger.info("purge_old_data removed %s", result)
    return result


def ensure_superadmin(db: DbSession) -> None:
    """Creates the one fixed super-admin if missing. This account can never be
    deleted, demoted or disabled — the system always keeps a working admin."""
    settings = get_settings()
    # `== True` (not `.is_(True)`): SQL Server has no boolean literal, and
    # `.is_()` renders "IS 1" which is invalid T-SQL. `== True` renders "= 1".
    existing = db.query(User).filter(User.is_superadmin == True).first()  # noqa: E712
    if existing:
        return
    if not settings.superadmin_password:
        # No development default: the super-admin password must always come
        # from the environment, exactly like in production.
        raise RuntimeError(
            "FATAL: no super-admin exists and SUPERADMIN_PASSWORD is not set."
        )
    password = settings.superadmin_password
    db.add(
        User(
            email=settings.superadmin_email.lower(),
            display_name=settings.superadmin_name,
            password_hash=hash_password(derive_auth_key(settings.superadmin_email, password)),
            auth_scheme=AUTH_SCHEME_DERIVED,
            role=ROLE_ADMIN,
            is_superadmin=True,
            is_active=True,
        )
    )
    db.commit()
    logger.info("Super-admin %s created.", settings.superadmin_email)
