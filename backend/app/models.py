"""SQLAlchemy models.

Azure SQL notes:
- No ON DELETE CASCADE anywhere: multiple FK paths to the same table (users)
  cause "multiple cascade paths" errors on SQL Server. All child-row cleanup
  is done explicitly in application code.
- Columns like created_by_id on secondary tables are plain integers (no FK
  constraint) for the same reason.
- All ciphertext columns store base64/JSON text produced client-side; the
  server never sees plaintext vault content.
"""
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    # Naive UTC so values compare consistently across SQLite and SQL Server.
    return datetime.now(timezone.utc).replace(tzinfo=None)


ROLE_ADMIN = "admin"
ROLE_TECHNICIAN = "technician"

PERM_READ = "read"
PERM_WRITE = "write"

ITEM_FOLDER = "folder"
ITEM_CREDENTIAL = "credential"
ITEM_NOTE = "note"
ITEM_FILE = "file"
ITEM_TYPES = {ITEM_FOLDER, ITEM_CREDENTIAL, ITEM_NOTE, ITEM_FILE}


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(200), default="")
    # NULL until the user activates their account via invite link.
    password_hash: Mapped[str | None] = mapped_column(String(300), nullable=True)
    role: Mapped[str] = mapped_column(String(20), default=ROLE_TECHNICIAN)
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False)
    # 1 = password_hash is Argon2(password); 2 = Argon2(client-derived auth key).
    # See security.check_secret.
    auth_scheme: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Set after an admin/self password reset: old private key is unusable,
    # the next vault access must re-enroll with a fresh keypair.
    needs_reenroll: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # Last TOTP timestep accepted for this user. A code stays valid for the
    # whole tolerance window, so without remembering the step it can be
    # replayed within it (RFC 6238 §5.2 forbids accepting one twice).
    mfa_last_timestep: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    keys: Mapped["VaultUserKey | None"] = relationship(
        back_populates="user", uselist=False
    )


class RegistrationRequest(Base):
    """Candidates are not users and cannot be activated by an ordinary admin."""

    __tablename__ = "registration_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str | None] = mapped_column(String(300), nullable=True)
    auth_scheme: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    status: Mapped[str] = mapped_column(String(20), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reviewed_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    decision_notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    csrf_token: Mapped[str] = mapped_column(String(128))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(400), default="")


class EmailToken(Base):
    """Invite / password-reset tokens. Only the hash is stored."""

    __tablename__ = "email_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    purpose: Mapped[str] = mapped_column(String(20))  # "invite" | "reset"
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VerificationCode(Base):
    """Six-digit codes emailed to confirm a sensitive action (see verification.py).

    Only a salted HMAC of the code is stored. `purpose` names the action and,
    where there is one, its target ("admin_role:42"): a code asked for one
    action never confirms another. `attempts` counts wrong guesses only."""

    __tablename__ = "verification_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    purpose: Mapped[str] = mapped_column(String(64))
    code_hash: Mapped[str] = mapped_column(String(128))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    # Client address that asked for the code on the no-session reset flow; NULL
    # for codes asked from a session. See verification.py.
    requester_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)


class VaultUserKey(Base):
    __tablename__ = "vault_user_keys"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    public_key: Mapped[str] = mapped_column(Text)  # SPKI base64
    encrypted_private_key: Mapped[str] = mapped_column(Text)  # JSON {salt,iter,iv,ct}
    # The same private key, encrypted (same format) under the user's recovery
    # code instead of the password: what lets a forgotten password be reset
    # without losing the items only this user holds a key for.
    recovery_private_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    kdf: Mapped[str] = mapped_column(String(40), default="PBKDF2-SHA256")
    kdf_iterations: Mapped[int] = mapped_column(Integer, default=600_000)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    user: Mapped[User] = relationship(back_populates="keys")


class VaultItem(Base):
    __tablename__ = "vault_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_type: Mapped[str] = mapped_column(String(20), index=True)
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("vault_items.id"), nullable=True, index=True
    )
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    # When set, the item belongs to the GROUP, not to owner_id: ownership rights
    # (share, transfer, hide, delete) follow the group's current owner, so they
    # move by themselves when the group is handed over and never need a data
    # migration. owner_id stays filled but is inert — it only records which user
    # held the item last. See access.is_owner, the single source of truth.
    owner_group_id: Mapped[int | None] = mapped_column(
        ForeignKey("vault_groups.id"), nullable=True, index=True
    )
    # Encrypted JSON: {title, username, password, url, notes, filename, mime, size}
    meta_ciphertext: Mapped[str] = mapped_column(Text)
    # Encrypted body (note markdown / file bytes). Fetched on demand, never in list.
    # When content lives in Azure Blob, this holds the blob name instead of the
    # ciphertext and content_in_blob is True.
    content_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_in_blob: Mapped[bool] = mapped_column(Boolean, default=False)
    content_size: Mapped[int] = mapped_column(Integer, default=0)
    # Hidden items are visible ONLY to the owner and to users/groups with an
    # explicit share — NOT via admin auto-access (hidden even from admins).
    hidden: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK
    updated_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    # Indexed for the MAX() in the state token every client polls; without it
    # each poll scans the table. Existing databases: bootstrap._ADDED_INDEXES.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, index=True
    )


class VaultItemKey(Base):
    """Item-key wrapped with a user's RSA public key."""

    __tablename__ = "vault_item_keys"
    __table_args__ = (
        UniqueConstraint("item_id", "user_id", name="uq_item_user"),
        # Covers "every key of this user" (the vault listing, pending shares):
        # through the plain user_id index each of those rows cost a lookup into
        # the table. Existing databases: bootstrap._ADDED_INDEXES.
        Index(
            "ix_vault_item_keys_user_covering", "user_id", "item_id",
            mssql_include=["wrapped_key", "permission", "auto", "created_at"],
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("vault_items.id"), index=True)
    # Indexed by ix_vault_item_keys_user_covering (user_id first).
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    wrapped_key: Mapped[str] = mapped_column(Text)
    permission: Mapped[str] = mapped_column(String(10), default=PERM_READ)
    # Provenance: True when the grant comes from admin auto-access (role-based),
    # False for an explicit user/owner share. On demotion admin→technician the
    # auto grants are purged; explicit ones survive.
    auto: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VaultGroup(Base):
    __tablename__ = "vault_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    public_key: Mapped[str] = mapped_column(Text)
    created_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VaultGroupMember(Base):
    """Membership. wrapped_group_private_key is NULL while the membership is
    pending (no client holding the group key has re-wrapped it yet)."""

    __tablename__ = "vault_group_members"
    __table_args__ = (UniqueConstraint("group_id", "user_id", name="uq_group_user"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("vault_groups.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    wrapped_group_private_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Vestigial: it granted nothing (managing a group is the owner's or an
    # admin's — see groups._can_manage), so it is no longer set or shown. The
    # column stays because dropping it buys nothing and costs a migration.
    is_manager: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VaultItemGroupKey(Base):
    """Item-key wrapped with a group's RSA public key."""

    __tablename__ = "vault_item_group_keys"
    __table_args__ = (UniqueConstraint("item_id", "group_id", name="uq_item_group"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("vault_items.id"), index=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("vault_groups.id"), index=True)
    wrapped_key: Mapped[str] = mapped_column(Text)
    permission: Mapped[str] = mapped_column(String(10), default=PERM_READ)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VaultPendingShare(Base):
    """Share granted to a user whose client has not wrapped the item-key yet
    (target not enrolled, or re-enrolled after password reset). Contains no
    secrets; fulfilled by the first client that holds the item-key."""

    __tablename__ = "vault_pending_shares"
    __table_args__ = (
        UniqueConstraint("item_id", "target_user_id", name="uq_pending_item_user"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("vault_items.id"), index=True)
    target_user_id: Mapped[int] = mapped_column(Integer, index=True)  # no FK (cascade paths)
    permission: Mapped[str] = mapped_column(String(10), default=PERM_READ)
    # True for admin auto-access pending shares (see VaultItemKey.auto).
    auto: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VaultItemAssociation(Base):
    """Optional link between a file item and a related credential item."""

    __tablename__ = "vault_item_associations"
    __table_args__ = (
        UniqueConstraint("file_item_id", "credential_item_id", name="uq_assoc"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    file_item_id: Mapped[int] = mapped_column(ForeignKey("vault_items.id"), index=True)
    credential_item_id: Mapped[int] = mapped_column(Integer, index=True)  # no FK (2nd path)
    status: Mapped[str] = mapped_column(String(20), default="to_verify")  # confirmed | to_verify
    source: Mapped[str] = mapped_column(String(20), default="manual")  # manual | heuristic | ai
    created_by_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    # The dashboard counts by action over a time window (audit/stats).
    __table_args__ = (Index("ix_audit_logs_action_created_at", "action", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)  # no FK
    action: Mapped[str] = mapped_column(String(60), index=True)
    target_type: Mapped[str] = mapped_column(String(30), default="")
    target_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    details: Mapped[str] = mapped_column(String(1000), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
