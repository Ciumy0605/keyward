export interface User {
  id: number;
  email: string;
  display_name: string;
  role: "admin" | "technician";
  is_superadmin: boolean;
  is_active: boolean;
  mfa_enabled: boolean;
  needs_reenroll: boolean;
  enrolled: boolean;
  created_at: string;
  /** 2 = logs in with a client-derived key (crypto/authKey.ts); 1 = not moved yet. */
  auth_scheme?: number;
}

export interface RegistrationRequest {
  id: number;
  email: string;
  status: "pending" | "approved" | "rejected";
  created_at: string;
  reviewed_at: string | null;
  notified_at: string | null;
  decision_notified_at: string | null;
}

export interface LoginResponse {
  mfa_required: boolean;
  user: User | null;
  csrf_token: string | null;
}

export interface MyKeys {
  enrolled: boolean;
  needs_reenroll: boolean;
  public_key: string | null;
  encrypted_private_key: string | null;
  kdf: string | null;
  kdf_iterations: number | null;
  has_recovery?: boolean;
  /** Only while a password reset is pending. */
  recovery_private_key?: string | null;
}

export type ItemType = "folder" | "credential" | "note" | "file";

export interface GroupWrap {
  group_id: number;
  wrapped_key: string;
}

export interface VaultItem {
  id: number;
  item_type: ItemType;
  parent_id: number | null;
  owner_id: number;
  /** Set when a GROUP owns the item: ownership rights (share, transfer, hide)
   * then belong to the group's current owner, and owner_id only records who
   * held it last. */
  owner_group_id: number | null;
  /** Display name of the owner — the group's name when group-owned. */
  owner_label: string | null;
  meta_ciphertext: string;
  has_content: boolean;
  content_size: number;
  hidden: boolean;
  version: number;
  permission: "read" | "write";
  is_owner: boolean;
  /** Shared with anyone (not necessarily me). */
  shared: boolean;
  /** Explicit access granted to ME (direct share or one of my groups). False for
   * my own items and for items I only see through admin auto-access. */
  shared_with_me: boolean;
  /** Shared with any group (not necessarily one of mine). */
  shared_with_group: boolean;
  /** Someone else still holds a key: a wrap missing for me can be restored. */
  key_recoverable: boolean;
  /** A pending share is queued for me on this item, so a key really is on its
   * way. Owning an item does not put one there. */
  restore_pending: boolean;
  wrapped_key: string | null;
  group_wraps: GroupWrap[];
  created_by: string | null;
  updated_by: string | null;
  /** Ids behind the labels above: used to look the person's email up, since a
   * display name alone can't tell two namesakes apart. */
  created_by_id: number | null;
  updated_by_id: number | null;
  created_at: string;
  updated_at: string;
}

/** Decrypted metadata (client-side only, never sent in clear). */
export interface ItemMeta {
  title: string;
  username?: string;
  password?: string;
  url?: string;
  notes?: string;
  filename?: string;
  mime?: string;
  size?: number;
  /** Optional TOTP secret (otpauth:// URI or raw base32), e.g. from KeePass import. */
  totp?: string;
  /** Optional custom icon as a data: URL (e.g. KeePass custom icons). */
  icon?: string;
}

export interface Recipient {
  user_id: number;
  public_key: string;
  permission: "read" | "write";
  is_admin: boolean;
}

export interface GroupRecipient {
  group_id: number;
  public_key: string;
  permission: "read" | "write";
}

export interface Recipients {
  users: Recipient[];
  groups: GroupRecipient[];
  pending_admin_ids: number[];
}

export interface ItemShare {
  user_id: number | null;
  group_id: number | null;
  name: string;
  permission: "read" | "write";
  pending: boolean;
  is_owner: boolean;
}

export interface GroupMember {
  user_id: number;
  display_name: string;
  email: string;
  pending: boolean;
}

export interface Group {
  id: number;
  name: string;
  public_key: string;
  key_version: number;
  created_by_id: number | null;
  members: GroupMember[];
  my_wrapped_private_key: string | null;
  am_manager: boolean;
}

export interface PendingFulfillableItem {
  pending_id: number;
  item_id: number;
  target_user_id: number;
  target_public_key: string;
  permission: string;
  my_wrapped_key: string | null;
  my_group_wrap: GroupWrap | null;
}

export interface PendingGroupFulfillable {
  group_id: number;
  target_user_id: number;
  target_public_key: string;
  my_wrapped_group_private_key: string;
}

export interface PendingFulfillables {
  item_shares: PendingFulfillableItem[];
  group_members: PendingGroupFulfillable[];
}

export interface AssociationOut {
  id: number;
  file_item_id: number;
  credential_item_id: number;
  status: string;
  source: string;
}

export interface AuditLog {
  id: number;
  user_id: number | null;
  action: string;
  target_type: string;
  target_id: number | null;
  details: string;
  ip: string;
  created_at: string;
}

export interface AuditStats {
  window_hours: number;
  total: number;
  logins: number;
  vault_changes: number;
  exports: number;
}
