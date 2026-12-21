"""Pydantic request/response schemas. All vault payloads are ciphertext blobs
produced client-side; the server validates shape and size, never content."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

MAX_CIPHERTEXT_META = 64 * 1024  # 64 KB encrypted metadata cap
MAX_WRAPPED_KEY = 4 * 1024


# ---------- Auth ----------

class LoginRequest(BaseModel):
    # Plain string: this is a lookup, not an address we create/send to —
    # strict validation here would lock out accounts like *@*.local.
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)
    totp_code: str | None = Field(default=None, max_length=10)
    # 2 = `password` is the client-derived auth key (security.derive_auth_key);
    # 1 = it is the plain password (clients not yet updated).
    scheme: int = Field(default=1, ge=1, le=2)
    # Scheme 2 only: the plain password, sent once to move an account still on
    # scheme 1. Ignored for accounts already on scheme 2.
    legacy_password: str | None = Field(default=None, max_length=1024)


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr = Field(max_length=320)
    password: str = Field(min_length=1, max_length=1024)
    # 2 = `password` is the client-derived auth key (security.derive_auth_key);
    # 1 = it is the plain password (clients not yet updated).
    scheme: int = Field(default=1, ge=1, le=2)


class RegistrationDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]


class RegistrationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    status: Literal["pending", "approved", "rejected"]
    created_at: datetime
    reviewed_at: datetime | None
    notified_at: datetime | None
    decision_notified_at: datetime | None


class LoginResponse(BaseModel):
    mfa_required: bool = False
    user: "UserOut | None" = None
    csrf_token: str | None = None


class ActivateRequest(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(min_length=1, max_length=1024)
    # 2 = `password` is the client-derived auth key (security.derive_auth_key);
    # 1 = it is the plain password (clients not yet updated).
    scheme: int = Field(default=1, ge=1, le=2)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


# A six-digit code from the account's mailbox (verification.py). Free text so
# spaces or dashes pasted with it don't fail validation; only digits count.
def EmailCode():
    return Field(default=None, max_length=32)


class ResetPasswordRequest(BaseModel):
    # Either the link an admin's forced reset produced (`token`), or the address
    # and the code the forgotten-password page emailed (`email` + `code`).
    token: str | None = Field(default=None, min_length=10, max_length=200)
    email: str | None = Field(default=None, min_length=3, max_length=320)
    code: str | None = EmailCode()
    password: str = Field(min_length=1, max_length=1024)
    # 2 = `password` is the client-derived auth key (security.derive_auth_key);
    # 1 = it is the plain password (clients not yet updated).
    scheme: int = Field(default=1, ge=1, le=2)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=1024)
    new_password: str = Field(max_length=1024)
    # 2 = `password` is the client-derived auth key (security.derive_auth_key);
    # 1 = it is the plain password (clients not yet updated).
    scheme: int = Field(default=1, ge=1, le=2)
    # Scheme 2 only: the plain password, sent once to move an account still on
    # scheme 1. Ignored for accounts already on scheme 2.
    legacy_password: str | None = Field(default=None, max_length=1024)
    # Private key re-wrapped client-side with the new password (voluntary
    # change: no re-enroll needed). Optional if the user is not enrolled yet.
    encrypted_private_key: str | None = Field(default=None, max_length=MAX_CIPHERTEXT_META)
    kdf_iterations: int | None = None
    email_code: str | None = EmailCode()


class MfaSetupRequest(BaseModel):
    """La password serve anche per ATTIVARE l'MFA, non solo per toglierla: vedi
    la docstring di mfa_setup."""
    password: str = Field(max_length=1024)
    # 2 = `password` is the client-derived auth key (security.derive_auth_key);
    # 1 = it is the plain password (clients not yet updated).
    scheme: int = Field(default=1, ge=1, le=2)
    # Scheme 2 only: the plain password, sent once to move an account still on
    # scheme 1. Ignored for accounts already on scheme 2.
    legacy_password: str | None = Field(default=None, max_length=1024)


class MfaSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str


class MfaEnableRequest(BaseModel):
    code: str = Field(min_length=6, max_length=10)
    email_code: str | None = EmailCode()


class MfaDisableRequest(BaseModel):
    code: str = Field(min_length=6, max_length=10)
    email_code: str | None = EmailCode()
    password: str = Field(max_length=1024)
    # 2 = `password` is the client-derived auth key (security.derive_auth_key);
    # 1 = it is the plain password (clients not yet updated).
    scheme: int = Field(default=1, ge=1, le=2)
    # Scheme 2 only: the plain password, sent once to move an account still on
    # scheme 1. Ignored for accounts already on scheme 2.
    legacy_password: str | None = Field(default=None, max_length=1024)


# ---------- Users ----------

class UserOut(BaseModel):
    id: int
    email: str
    display_name: str
    role: str
    is_superadmin: bool
    is_active: bool
    mfa_enabled: bool
    needs_reenroll: bool
    enrolled: bool = False
    auth_scheme: int = 1
    created_at: datetime

    class Config:
        from_attributes = True


class UserCreateRequest(BaseModel):
    email: EmailStr
    display_name: str = Field(default="", max_length=200)
    role: str = Field(pattern="^(admin|technician)$")
    # Required when inviting straight to admin.
    email_code: str | None = EmailCode()


class VerificationCodeRequest(BaseModel):
    purpose: Literal[
        "password_change",
        "recovery_code",
        "mfa_enable",
        "mfa_disable",
        "admin_role",
        "admin_invite",
        "superadmin",
    ]
    # admin_role / superadmin: the user the action is about.
    target_user_id: int | None = None
    # admin_invite: the address being invited.
    target_email: EmailStr | None = None


class EmailCodeBody(BaseModel):
    """Body of an admin action that takes nothing but its confirmation code."""

    email_code: str | None = EmailCode()


class UserAccessGroupOut(BaseModel):
    id: int
    name: str


class UserFolderAccessOut(BaseModel):
    """One folder the user can open, and every reason they can. The reasons are
    not exclusive: a folder shared with a group and with the user directly
    lists both, so revoking one does not look like it closes the folder."""
    item_id: int
    permission: str  # "read" | "write"
    owner: bool = False
    admin: bool = False  # reached through the admin role, not a share
    direct: bool = False
    group_ids: list[int] = []


class UserAccessOut(BaseModel):
    user_id: int
    role: str
    groups: list[UserAccessGroupOut]
    folders: list[UserFolderAccessOut]


class UserUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=200)
    role: str | None = Field(default=None, pattern="^(admin|technician)$")
    is_active: bool | None = None
    # Required when promoting to admin or disabling an account.
    email_code: str | None = EmailCode()


class PublicKeyOut(BaseModel):
    user_id: int
    public_key: str


# ---------- Vault keys / enroll ----------

class EnrollRequest(BaseModel):
    public_key: str = Field(min_length=100, max_length=MAX_CIPHERTEXT_META)
    encrypted_private_key: str = Field(min_length=50, max_length=MAX_CIPHERTEXT_META)
    kdf: str = Field(default="PBKDF2-SHA256", max_length=40)
    kdf_iterations: int = Field(default=600_000, ge=10_000, le=5_000_000)


class MyKeysOut(BaseModel):
    enrolled: bool
    needs_reenroll: bool
    public_key: str | None = None
    encrypted_private_key: str | None = None
    kdf: str | None = None
    kdf_iterations: int | None = None
    has_recovery: bool = False
    # Only while a reset is pending: the one moment the client needs it.
    recovery_private_key: str | None = None


class RecoverySetRequest(BaseModel):
    recovery_private_key: str = Field(min_length=50, max_length=MAX_CIPHERTEXT_META)
    # Required to REPLACE an existing recovery copy (not to create the first).
    email_code: str | None = EmailCode()


class RecoveryRestoreRequest(BaseModel):
    # The private key the recovery code opened, re-encrypted with the new password.
    encrypted_private_key: str = Field(min_length=50, max_length=MAX_CIPHERTEXT_META)
    kdf: str = Field(default="PBKDF2-SHA256", max_length=40)
    kdf_iterations: int = Field(default=600_000, ge=10_000, le=5_000_000)


# ---------- Items ----------

class KeyGrant(BaseModel):
    user_id: int
    wrapped_key: str = Field(max_length=MAX_WRAPPED_KEY)
    permission: str = Field(default="read", pattern="^(read|write)$")


class GroupKeyGrant(BaseModel):
    group_id: int
    wrapped_key: str = Field(max_length=MAX_WRAPPED_KEY)
    permission: str = Field(default="read", pattern="^(read|write)$")


# Tetto sugli elenchi che il client manda in un colpo solo. Il corpo della
# richiesta è già limitato a 18 MB, ma con voci piccole ci stanno decine di
# migliaia di elementi, e queste liste vengono percorse con una query per voce
# (share_batch, fulfill_pending): senza un tetto, una sola richiesta autenticata
# si moltiplica in decine di migliaia di query verso Azure SQL.
#
# 500 è lo stesso numero già usato da ItemDeleteBatchRequest. Il client spezza
# gli invii più grandi in più richieste (vaultStore: pushUserShare,
# pushGroupShare, fulfillPending).
MAX_BATCH_ENTRIES = 500
# I destinatari di un singolo item: un wrap per utente o per gruppo. Non c'è
# ragione perché superino la dimensione dell'anagrafica.
MAX_ITEM_KEYS = 500
MAX_ITEM_GROUP_KEYS = 200


class ItemCreateRequest(BaseModel):
    item_type: str = Field(pattern="^(folder|credential|note|file)$")
    parent_id: int | None = None
    meta_ciphertext: str = Field(min_length=1, max_length=MAX_CIPHERTEXT_META)
    content_ciphertext: str | None = None  # size-capped in the route
    # Hidden items skip admin auto-access: only the owner (and explicit shares)
    # can see them. Admins are NOT added as recipients for a hidden item.
    hidden: bool = False
    # Wrapped item-keys: must include the creator; the server additionally
    # guarantees admin coverage (auto-share) by adding pending shares for any
    # enrolled/non-enrolled admin not covered (skipped when hidden).
    keys: list[KeyGrant] = Field(max_length=MAX_ITEM_KEYS)
    group_keys: list[GroupKeyGrant] = Field(default=[], max_length=MAX_ITEM_GROUP_KEYS)


class ItemUpdateRequest(BaseModel):
    meta_ciphertext: str | None = Field(default=None, max_length=MAX_CIPHERTEXT_META)
    content_ciphertext: str | None = None
    version: int | None = None  # optimistic concurrency (optional)


class ItemMoveRequest(BaseModel):
    new_parent_id: int | None = None


class ItemHiddenRequest(BaseModel):
    hidden: bool


class ItemTransferOwnershipRequest(BaseModel):
    """Exactly one target. The new owner must already have been granted access
    by the caller's client — the server holds no key it could wrap."""

    new_owner_user_id: int | None = None
    new_owner_group_id: int | None = None
    # Apply to the whole subtree (only the items with the same current owner).
    cascade: bool = False
    # Leave the previous owner a standing key instead of revoking it.
    keep_old_access: bool = False


class ItemDeleteBatchRequest(BaseModel):
    """Ids to delete. Validated like every other payload rather than by hand
    inside the route: a raw dict is the one shape no schema is checking."""

    ids: list[int] = Field(min_length=1, max_length=500)


class ItemOut(BaseModel):
    id: int
    item_type: str
    parent_id: int | None
    owner_id: int
    # Set when a GROUP owns the item: ownership rights then belong to the group's
    # current owner, and owner_id only records who held it last.
    owner_group_id: int | None = None
    owner_label: str | None = None  # display name of the owner (user or group)
    meta_ciphertext: str
    has_content: bool
    content_size: int
    hidden: bool = False
    version: int
    permission: str  # effective permission of the requesting user
    is_owner: bool = False
    shared: bool = False  # has any user/group share beyond the owner+admin-auto
    # True only when THIS user was given explicit access (direct share or one of
    # their groups) — never for the owner, and never for plain admin auto-access.
    # `shared` alone can't tell "shared with me" from "shared with someone else".
    shared_with_me: bool = False
    # Shared with ANY group (not only the caller's): a team share reads as
    # "condivisa" for everyone who can see the item, membership aside.
    shared_with_group: bool = False
    # Someone else still holds a key for this item, so a wrap missing for us can
    # be restored by their client. False => the key is gone for good.
    key_recoverable: bool = False
    # A pending share for THIS user exists on this item, i.e. somebody's client
    # is expected to hand the key over. Without one, an item we hold no key for
    # is not "arriving" — it is stuck until someone shares it again, and saying
    # otherwise leaves a spinner promising a delivery that nothing will make.
    restore_pending: bool = False
    wrapped_key: str | None  # direct user wrap, if any
    group_wraps: list["ItemGroupWrap"] = []
    created_by: str | None = None  # display name/email, for the details panel
    updated_by: str | None = None
    # Ids alongside the labels: two people can share a display name, so the UI
    # resolves the email from these to tell them apart.
    created_by_id: int | None = None
    updated_by_id: int | None = None
    created_at: datetime
    updated_at: datetime


class ItemGroupWrap(BaseModel):
    group_id: int
    wrapped_key: str


class ItemContentOut(BaseModel):
    id: int
    content_ciphertext: str | None
    version: int


class VaultSummaryOut(BaseModel):
    state_token: str  # cheap change indicator for polling


class VaultDeltaRequest(BaseModel):
    # "id:digest,id:digest…" for the rows the client holds, as the last delta
    # handed them out. Opaque to the client; malformed entries count as absent.
    have: str = Field(default="", max_length=4_000_000)


class VaultDeltaOut(BaseModel):
    state_token: str
    order: list[int]  # every row of the full listing, in its order
    rows: list[ItemOut]  # only those the client lacks or holds in another version
    digests: list[str]  # digest of each row in `rows`, same position


class RecipientOut(BaseModel):
    user_id: int
    public_key: str
    permission: str
    is_admin: bool


class GroupRecipientOut(BaseModel):
    group_id: int
    public_key: str
    permission: str


class RecipientsOut(BaseModel):
    users: list[RecipientOut]
    groups: list[GroupRecipientOut]
    pending_admin_ids: list[int]  # admins without keys (will get pending shares)


# ---------- Shares ----------

class ShareBatchEntry(BaseModel):
    item_id: int
    wrapped_key: str = Field(max_length=MAX_WRAPPED_KEY)


class ShareBatchRequest(BaseModel):
    """Share one item (and optionally its descendants) with a user or a group."""
    user_id: int | None = None
    group_id: int | None = None
    permission: str = Field(pattern="^(read|write)$")
    root_item_id: int
    # Spezzate dal client in blocchi da MAX_BATCH_ENTRIES: una condivisione
    # ricorsiva su una cartella grande supera tranquillamente il tetto.
    entries: list[ShareBatchEntry] = Field(default=[], max_length=MAX_BATCH_ENTRIES)
    pending_item_ids: list[int] = Field(default=[], max_length=MAX_BATCH_ENTRIES)
    # Set by a move into a shared folder: it only ADDS access, so an existing
    # "write" on some item of the tree is never lowered to the folder's "read".
    keep_write: bool = False


class ShareRevokeRequest(BaseModel):
    user_id: int | None = None
    group_id: int | None = None
    recursive: bool = True


class ItemShareOut(BaseModel):
    user_id: int | None = None
    group_id: int | None = None
    name: str
    permission: str
    pending: bool = False
    is_owner: bool = False


class PendingFulfillableItem(BaseModel):
    pending_id: int
    item_id: int
    target_user_id: int
    target_public_key: str
    permission: str
    my_wrapped_key: str | None  # via direct key
    my_group_wrap: ItemGroupWrap | None = None  # or via group


class PendingGroupFulfillable(BaseModel):
    group_id: int
    target_user_id: int
    target_public_key: str
    my_wrapped_group_private_key: str


class PendingFulfillablesOut(BaseModel):
    item_shares: list[PendingFulfillableItem]
    group_members: list[PendingGroupFulfillable]


class FulfillItemShare(BaseModel):
    pending_id: int
    wrapped_key: str = Field(max_length=MAX_WRAPPED_KEY)


class FulfillGroupMember(BaseModel):
    group_id: int
    user_id: int
    wrapped_group_private_key: str = Field(max_length=MAX_CIPHERTEXT_META)


class FulfillRequest(BaseModel):
    item_shares: list[FulfillItemShare] = Field(default=[], max_length=MAX_BATCH_ENTRIES)
    group_members: list[FulfillGroupMember] = Field(default=[], max_length=MAX_BATCH_ENTRIES)


# ---------- Groups ----------

class GroupCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    public_key: str = Field(min_length=100, max_length=MAX_CIPHERTEXT_META)
    # Creator's own membership wrap (creator client generated the group keypair).
    wrapped_group_private_key: str = Field(min_length=50, max_length=MAX_CIPHERTEXT_META)


class GroupRenameRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class GroupOut(BaseModel):
    id: int
    name: str
    public_key: str
    key_version: int
    created_by_id: int | None
    members: list["GroupMemberOut"] = []
    my_wrapped_private_key: str | None = None
    am_manager: bool = False


class GroupMemberOut(BaseModel):
    user_id: int
    display_name: str
    email: str
    pending: bool


class GroupAddMemberRequest(BaseModel):
    user_id: int
    # Wrapped by the caller for the new member; None → pending membership.
    wrapped_group_private_key: str | None = Field(default=None, max_length=MAX_CIPHERTEXT_META)


class GroupAddMembersRequest(BaseModel):
    """Add several members in one call: one transaction, one audit line, and at
    most one notification email instead of one per person."""
    members: list[GroupAddMemberRequest] = Field(min_length=1, max_length=200)


class GroupRotationDataOut(BaseModel):
    group_id: int
    remaining_members: list[PublicKeyOut]
    items: list[ShareBatchEntry]  # current group-wrapped item keys


class MemberWrap(BaseModel):
    user_id: int
    wrapped_group_private_key: str = Field(max_length=MAX_CIPHERTEXT_META)


class GroupRemoveMemberRequest(BaseModel):
    """Removing a member requires a full cryptographic rotation: new keypair,
    re-wrap for remaining members, re-wrap of all group item-keys."""
    new_public_key: str = Field(min_length=100, max_length=MAX_CIPHERTEXT_META)
    member_wraps: list[MemberWrap]
    item_wraps: list[ShareBatchEntry]


class GroupRemoveMembersRequest(BaseModel):
    """Same rotation, several members at once. `new_public_key` may be omitted
    only when every selected member is still pending: they never held the key,
    so there is nothing to rotate away from them."""

    user_ids: list[int]
    new_public_key: str | None = Field(
        default=None, min_length=100, max_length=MAX_CIPHERTEXT_META
    )
    member_wraps: list[MemberWrap] = []
    item_wraps: list[ShareBatchEntry] = []


class GroupTransferOwnershipRequest(BaseModel):
    """Reassign group ownership. The new owner must already be an active
    (fulfilled) member; they become a manager and the protected creator."""
    new_owner_user_id: int


# ---------- Associations ----------

class AssociationCreateRequest(BaseModel):
    file_item_id: int
    credential_item_id: int
    status: str = Field(default="to_verify", pattern="^(confirmed|to_verify)$")
    # "import" is what the KeePass importer sends: an attachment that was
    # already filed under its entry in the source database, so the link is a
    # fact carried over, not a guess. It was missing here, which made every one
    # of those calls fail validation — the files came in, the links never did.
    source: str = Field(default="manual", pattern="^(manual|heuristic|ai|import)$")


class AssociationOut(BaseModel):
    id: int
    file_item_id: int
    credential_item_id: int
    status: str
    source: str


# ---------- Audit ----------

class ExportAuditIn(BaseModel):
    """Client-reported plaintext export (the data itself never reaches us)."""

    format: str = Field(max_length=20)
    items: int = Field(default=0, ge=0)


class AuditLogOut(BaseModel):
    id: int
    user_id: int | None
    action: str
    target_type: str
    target_id: int | None
    # Who or what the action was about, by name; None for items (encrypted
    # titles) and for anything since deleted.
    target_label: str | None = None
    details: str
    ip: str
    created_at: datetime

    class Config:
        from_attributes = True


class AuditStatsOut(BaseModel):
    """Counts over a rolling window (default 24h) for the audit dashboard."""

    window_hours: int
    total: int
    logins: int
    vault_changes: int
    exports: int


LoginResponse.model_rebuild()
ItemOut.model_rebuild()
GroupOut.model_rebuild()
