import { create } from "zustand";
import { api, ApiError } from "../api/client";
import type {
  Group,
  ItemMeta,
  ItemType,
  MyKeys,
  PendingFulfillableItem,
  PendingFulfillables,
  ItemShare,
  Recipients,
  User,
  VaultItem,
} from "../api/types";
import * as vc from "../crypto/vaultCrypto";
import { terminateUnwrapPool, unwrapMany } from "../crypto/unwrapPool";
import * as offlineDb from "../offline/db";
import { useAuthStore } from "./authStore";
import { useOfflineStore } from "./offlineStore";
import { useReauthStore } from "./reauthStore";

const AUTO_LOCK_MS = 45 * 60 * 1000; // vault locks before the HTTP session dies
const POLL_MS = 12_000;
/** Waits before each re-probe that must also fail before a live vault turns
 * into the read-only copy. */
const OFFLINE_CONFIRM_MS = [2_000, 5_000];

/** One failed request is not "offline". After a sleep, an idle Wi-Fi or a VPN
 * reconnect the first fetch often fails (net::ERR_NETWORK_CHANGED), and the
 * proxy answers 502 while the backend wakes up: switching to the snapshot on
 * that single failure put an idle tab in read-only mode for nothing. Ask the
 * server again first; offline only if it stays away. A 4xx is an answer. */
async function confirmedUnreachable(e: unknown): Promise<boolean> {
  if (e instanceof ApiError && e.status < 500) return false;
  if (typeof navigator !== "undefined" && navigator.onLine === false) return true;
  for (const ms of OFFLINE_CONFIRM_MS) {
    await new Promise((r) => setTimeout(r, ms));
    // Left the tab meanwhile: the next visible poll decides.
    if (document.hidden) return false;
    try {
      await api.get("/api/vault/items/summary");
      return false;
    } catch (err) {
      if (err instanceof ApiError && err.status < 500) return false;
    }
  }
  return true;
}
// The admin reconcile is a server-side consistency job over every item/admin.
// It must not run on every mutation: throttle it, the pending shares it creates
// are cooperative and get fulfilled by whichever client holds the keys.
const RECONCILE_MIN_MS = 60_000;
let lastReconcileAt = 0;

interface VaultState {
  locked: boolean;
  enrolled: boolean;
  needsReenroll: boolean;
  keysChecked: boolean;
  /** True when the last key-state fetch FAILED (network). The state is then
   * UNKNOWN — never treat it as "not enrolled" or the gate would offer to
   * re-enroll and clobber the existing keypair. */
  keysError: boolean;
  /** Human-readable detail of the last key-state failure (HTTP status / network),
   * shown on the gate so a failure is diagnosable even on a phone. */
  keysErrorDetail: string;
  /** The server holds a copy of the private key under a recovery code. */
  hasRecovery: boolean;
  /** A recovery code just made, waiting to be shown to the user once. */
  recoveryCodeToShow: string | null;
  /** The private key under recoveryCodeToShow, not yet on the server: it is
   * sent when the user closes the dialog, so a tab closed before that leaves
   * has_recovery false and the next unlock offers a new code. Null when the
   * copy is already stored (a replacement, confirmed by email up front). */
  recoveryBlobToSave: string | null;
  loading: boolean;
  /** True when the vault is being served from the local offline snapshot rather
   * than from the API. The whole app is READ-ONLY in this state: every mutation
   * needs the server (to re-wrap keys, bump versions, write the audit row), so
   * they are refused here rather than queued — a sync queue would have to
   * reconcile crypto material it cannot see. */
  offline: boolean;
  /** Age of the snapshot being displayed, so the UI can say how stale it is. */
  offlineSavedAt: number | null;
  /** True when the server lists items for us that we hold no key for yet (e.g. a
   * freshly promoted admin waiting for another client to fulfill the reconcile
   * shares). Such items are NOT rendered as "non decifrabile" — they surface as
   * soon as their key arrives on the next poll. */
  preparing: boolean;
  /** How many items are still waiting, so the notice can show progress instead
   * of an indefinite spinner: a count that falls is the difference between
   * "keys are arriving" and "nothing is happening". */
  awaitingCount: number;
  /** Items we hold no key for, that nobody is going to send: no pending share
   * is queued, yet someone else can still read them. Typically items we own
   * inside a folder we lost access to. Only a fresh share brings them back, so
   * the UI says so instead of promising an arrival — and never offers to delete
   * them: other people are still reading them. */
  stuckIds: number[];
  /** Items we'll never be able to read: no key for us and nobody else holds one
   * either (typically hidden items after a password reset dropped our wraps).
   * Kept as ids, not a count, so the UI can offer to delete them — they are
   * filtered out of the list and would otherwise be unreachable. */
  lostIds: number[];
  items: VaultItem[];
  metas: Record<number, ItemMeta>;
  groups: Group[];
  /** The directory of users, cached so share/owner dialogs open instantly
      instead of each fetching /api/users on mount. Refreshed by loadAll. */
  users: User[];
  stateToken: string;

  privateKey: CryptoKey | null;
  /** The password-wrapped private key exactly as the server stores it. Kept so
   * the offline snapshot can carry it: without it there is nothing to unlock
   * against when the API is unreachable. It is ciphertext, not a secret in the
   * clear. */
  encryptedPrivateKeyBlob: string | null;
  /** The account's public key as the server holds it. Used to check that a
   * session restored from sessionStorage really belongs to this account. */
  publicKeyBlob: string | null;
  itemKeys: Record<number, Uint8Array>;
  groupPrivates: Record<number, CryptoKey>;
  /** The wrap each cached group private key was derived from, so a key that the
   * server has since replaced — a rotation, or a membership handed back after a
   * password reset — is re-derived instead of silently kept. */
  groupWraps: Record<number, string>;

  checkKeys: () => Promise<MyKeys>;
  enroll: (password: string) => Promise<void>;
  unlock: (password: string) => Promise<void>;
  /** After a password reset: open the recovery copy with the code, keep the
   * same keys under the new password, nothing lost. */
  restoreWithRecovery: (code: string, newPassword: string) => Promise<void>;
  /** Make (or replace) the recovery code and queue it to be shown. Replacing
   * an existing one needs `emailCode` (backend verification.py) and is stored
   * at once; a first code is stored by dismissRecoveryCode. */
  createRecoveryCode: (emailCode?: string) => Promise<string>;
  /** The user closed the code dialog: store the pending copy, then hide it.
   * Throws (dialog stays) when the server could not be reached. */
  dismissRecoveryCode: () => Promise<void>;
  verifyPassword: (password: string) => Promise<boolean>;
  tryRestore: () => Promise<boolean>;
  lock: () => void;
  /** Lock AND forget what was learned about this account's keys. For the end
   * of a session (expiry, logout) — an idle lock keeps the session and so keeps
   * the key state, which is still true. */
  endSession: () => void;
  loadAll: () => Promise<void>;
  /** Render the local snapshot. Returns false when there is none, it expired,
   * or it belongs to another user. */
  loadFromSnapshot: () => Promise<boolean>;
  startPolling: () => void;
  stopPolling: () => void;

  itemKeyFor: (item: VaultItem) => Promise<Uint8Array>;
  createItem: (
    type: ItemType,
    meta: ItemMeta,
    parentId: number | null,
    contentBytes?: Uint8Array,
    hidden?: boolean
  ) => Promise<VaultItem>;
  updateItemMeta: (item: VaultItem, meta: ItemMeta) => Promise<void>;
  updateItemContent: (item: VaultItem, bytes: Uint8Array) => Promise<void>;
  getContent: (item: VaultItem) => Promise<Uint8Array>;
  moveItem: (item: VaultItem, newParentId: number | null) => Promise<void>;
  /** After a move into `parentId`: give the moved tree the folder's audience
   * (users and groups with their permission), as a new item there would get.
   * Additive only — nobody loses access, nobody is downgraded. Returns how many
   * users/groups were added. */
  inheritFolderAccess: (item: VaultItem, parentId: number) => Promise<number>;
  setItemHidden: (item: VaultItem, hidden: boolean) => Promise<void>;
  deleteItems: (ids: number[]) => Promise<void>;
  deleteFolderKeepChildren: (folderId: number) => Promise<void>;

  shareWithUser: (root: VaultItem, userId: number, permission: "read" | "write") => Promise<void>;
  shareWithGroup: (root: VaultItem, groupId: number, permission: "read" | "write") => Promise<void>;
  /** Share with several users and/or groups at one permission, with a single
   * reload at the end instead of one per target. */
  shareWithMany: (
    root: VaultItem,
    targets: { user_id?: number; group_id?: number }[],
    permission: "read" | "write"
  ) => Promise<void>;
  revokeShare: (item: VaultItem, target: { user_id?: number; group_id?: number }) => Promise<void>;
  /** Hand an item (and its subtree) to another user or to a group. Shares first,
   * then flips the owner: the server can't wrap keys on its own. */
  transferOwnership: (
    root: VaultItem,
    target: { user_id?: number; group_id?: number },
    keepOldAccess: boolean
  ) => Promise<void>;

  createGroup: (name: string) => Promise<void>;
  /** Add one or more members at once. Resolves to how many stayed PENDING
   * because this client doesn't hold the group key (only a member's client can
   * complete those). */
  addGroupMembers: (group: Group, userIds: number[]) => Promise<number>;
  /** Remove one or more members with a single group-key rotation. */
  removeGroupMembers: (group: Group, userIds: number[]) => Promise<void>;
  /** Change a group's name. A label only: no key material moves, so nothing is
   * re-wrapped and every membership and share survives untouched. */
  renameGroup: (groupId: number, name: string) => Promise<void>;
  transferGroupOwnership: (groupId: number, newOwnerUserId: number) => Promise<void>;
  deleteGroup: (groupId: number) => Promise<void>;

  fulfillPending: () => Promise<number>;
  descendantsOf: (id: number) => VaultItem[];
}

const SESSION_KEY = "vault_pk"; // sessionStorage key for the decrypted private key

/** Bumped by `endSession`. A key check compares the value it started with, so
 * a request still in flight when the session ended cannot write its outcome
 * into the state the next session begins from. */
let sessionEpoch = 0;

/** When checkKeys last read the key state successfully, and in which session.
 * The login gate calls checkKeys and then unlock a moment later: within a few
 * seconds the blob it read is the server's answer, and asking again was one
 * more round trip before the vault could open. */
let keysReadAt: { epoch: number; at: number } | null = null;
const KEYS_FRESH_MS = 10_000;

type Listing = [{ data: VaultItem[]; etag: string | null }, Group[], User[]];

/** The digest the server gave each row it sent through the delta listing,
 * keyed by the very object received. Rows never change in place, so a row
 * that is still this object is still that version; a row replaced locally (an
 * edit's response, the offline snapshot) has no digest and is simply asked
 * for again. Forgotten at the end of a session. */
let digestOf = new WeakMap<VaultItem, string>();
/** Set when the server has no delta endpoint (an older backend): the full
 * listing is used from then on, as before. */
let deltaUnsupported = false;

type VaultDelta = { state_token: string; order: number[]; rows: VaultItem[]; digests: string[] };

/** Rebuild the listing from the rows we hold plus the delta. Null when the
 * answer does not add up — the caller then falls back to the full listing. */
function mergeDelta(held: VaultItem[], d: VaultDelta): VaultItem[] | null {
  if (!Array.isArray(d?.order) || !Array.isArray(d.rows) || !Array.isArray(d.digests)) return null;
  if (d.rows.length !== d.digests.length || typeof d.state_token !== "string") return null;
  const byId = new Map<number, VaultItem>();
  for (const i of held) if (digestOf.has(i)) byId.set(i.id, i);
  d.rows.forEach((row, n) => {
    digestOf.set(row, d.digests[n]);
    byId.set(row.id, row);
  });
  const out: VaultItem[] = [];
  for (const id of d.order) {
    const row = byId.get(id);
    if (!row) return null;
    out.push(row);
  }
  return out;
}

/** The vault listing: only the rows that changed since what we hold, through
 * /items/delta, or the whole of it whenever that is not possible. Anything a
 * user can no longer reach is absent from the delta's `order` and dropped. */
async function fetchItems(held: VaultItem[]): Promise<{ data: VaultItem[]; etag: string | null }> {
  if (!deltaUnsupported) {
    const have = held.flatMap((i) => {
      const d = digestOf.get(i);
      return d ? [`${i.id}:${d}`] : [];
    });
    try {
      const d = await api.post<VaultDelta>("/api/vault/items/delta", { have: have.join(",") });
      const merged = mergeDelta(held, d);
      if (merged) return { data: merged, etag: `"${d.state_token}"` };
    } catch (e) {
      // No network or no session: the full listing would fail the same way.
      if (!(e instanceof ApiError) || e.status === 401) throw e;
      if (e.status === 404 || e.status === 405) deltaUnsupported = true;
    }
  }
  return api.getWithEtag<VaultItem[]>("/api/vault/items");
}

function fetchListing(held: VaultItem[], fallbackUsers: () => User[]): Promise<Listing> {
  return Promise.all([
    fetchItems(held),
    api.get<Group[]>("/api/groups"),
    // Cached for the share/owner dialogs; a failure here must not sink the
    // whole load, so fall back to whatever we already had.
    api.get<User[]>("/api/users").catch(fallbackUsers),
  ]);
}

/** The listing unlock starts while the password KDF runs (the two do not
 * depend on each other), taken by the loadAll that follows. */
let prefetched: { epoch: number; data: Promise<Listing> } | null = null;

let pollTimer: ReturnType<typeof setInterval> | null = null;
/** The window listeners of the running poller, so stopPolling can take them
 * down: left behind, every lock/unlock added one more set and a single focus
 * fired that many ticks — and as many full loads — at once. */
let pollListeners: { wake: () => void; visible: () => void } | null = null;
let lockTimer: ReturnType<typeof setTimeout> | null = null;

function resetLockTimer(lock: () => void) {
  if (lockTimer) clearTimeout(lockTimer);
  lockTimer = setTimeout(lock, AUTO_LOCK_MS);
}

async function persistPrivateKey(key: CryptoKey) {
  // Session-scoped (cleared on tab close + auto-lock). A deliberate tradeoff so
  // a page refresh doesn't force re-entering the password.
  try {
    const pkcs8 = await vc.exportPrivateKeyPkcs8(key);
    sessionStorage.setItem(SESSION_KEY, vc.b64encode(pkcs8));
  } catch {
    /* export may fail on non-extractable keys; unlock still works in-memory */
  }
}

const activityEvents = ["pointerdown", "keydown", "touchstart"] as const;
let activityHandler: (() => void) | null = null;

function armAutoLock(lock: () => void) {
  if (!activityHandler) {
    activityHandler = () => resetLockTimer(lock);
    activityEvents.forEach((e) => window.addEventListener(e, activityHandler!));
  }
  resetLockTimer(lock);
}

/** Where an item's key can be opened from: our own wrap, else the wrap of a
 * group whose private key we hold. Null when no reachable wrap exists. */
function wrapSource(
  privateKey: CryptoKey,
  groupPrivates: Record<number, CryptoKey>,
  item: VaultItem
): [CryptoKey, string] | null {
  if (item.wrapped_key) return [privateKey, item.wrapped_key];
  const gw = item.group_wraps.find((w) => groupPrivates[w.group_id]);
  return gw ? [groupPrivates[gw.group_id], gw.wrapped_key] : null;
}

/** Unwrap many keys at once, grouped by the key that opens them, through the
 * worker pool (see crypto/unwrapPool.ts). Returns raw keys by job id; a wrap
 * that does not open is simply absent. */
async function unwrapBulk(
  jobs: { id: number; key: CryptoKey; wrapped: string }[]
): Promise<Map<number, Uint8Array>> {
  const byKey = new Map<CryptoKey, { ids: number[]; wrapped: string[] }>();
  for (const j of jobs) {
    const b = byKey.get(j.key) ?? { ids: [], wrapped: [] };
    b.ids.push(j.id);
    b.wrapped.push(j.wrapped);
    byKey.set(j.key, b);
  }
  const out = new Map<number, Uint8Array>();
  await Promise.all(
    [...byKey].map(async ([key, b]) => {
      const raws = await unwrapMany(key, b.wrapped);
      raws.forEach((raw, i) => raw && out.set(b.ids[i], raw));
    })
  );
  return out;
}

/** Unwrap every readable item-key in a subtree and cache the new ones in a
 * single store write. Items whose key can't be reached are simply absent from
 * the returned map — the caller decides whether that means "pending" or
 * "error". Keys already in memory cost nothing; the rest go through the worker
 * pool, which is what makes sharing or handing over a big folder stop feeling
 * one-item-at-a-time.
 */
async function unwrapTreeKeys(
  s: VaultState,
  tree: VaultItem[]
): Promise<Map<number, Uint8Array>> {
  const keyById = new Map<number, Uint8Array>();
  const jobs: { id: number; key: CryptoKey; wrapped: string }[] = [];
  for (const item of tree) {
    const cached = s.itemKeys[item.id];
    if (cached) {
      keyById.set(item.id, cached);
      continue;
    }
    const src = wrapSource(s.privateKey!, s.groupPrivates, item);
    if (src) jobs.push({ id: item.id, key: src[0], wrapped: src[1] });
  }
  const fresh = await unwrapBulk(jobs);
  // Locked meanwhile: these keys belong to a session that has ended.
  const now = useVaultStore.getState();
  if (now.locked || now.privateKey !== s.privateKey) throw new Error("Vault bloccato");
  if (fresh.size) {
    fresh.forEach((v, k) => keyById.set(k, v));
    const add = Object.fromEntries(fresh);
    useVaultStore.setState((st) => ({ itemKeys: { ...st.itemKeys, ...add } }));
  }
  return keyById;
}

/** Every mutation needs the server. Called at the top of each one so a stale
 * button, a keyboard shortcut or the extension cannot get past the read-only
 * state by going around the UI. */
function assertWritable(s: VaultState): void {
  if (s.offline) {
    throw new Error("Sei offline: il vault è in sola lettura finché non torni online.");
  }
}

/**
 * Decrypt a whole vault payload: group private keys, item-keys, metadata.
 *
 * Shared by the online load and the offline snapshot load — the two differ only
 * in where the ciphertext comes from, and letting them drift apart is how one
 * of them ends up with subtly different "which items are lost" logic.
 */
/** Does the key sitting in sessionStorage belong to the account this session is
 * logged in as?
 *
 * Restoring used to accept any well-formed PKCS8: import it, mark the vault
 * unlocked, done. Nothing tied it to the identity the session carries. That was
 * not a way to read someone else's data — the server serves only the wraps of
 * the logged-in user, and a foreign key opens none of them — but it produced a
 * state indistinguishable from a real fault: a vault reported as unlocked with
 * every item unreadable, which is what a password reset, a key rotation or a
 * re-enroll also look like. Users chase a bug that isn't there.
 *
 * The check compares the RSA modulus of the restored key with the one of the
 * public key the SERVER holds for this account (the snapshot's copy when the
 * network is gone). No crypto operation, no round trip beyond a call the gate
 * makes anyway.
 *
 * With neither reference available — server unreachable AND no snapshot, or a
 * snapshot written before it carried the public key — the restore is allowed:
 * refusing would send someone offline to a password form that, without a
 * snapshot, has nothing to unlock either. A key that doesn't belong here opens
 * nothing regardless; this check exists to make the failure legible, not to
 * keep anyone out.
 */
async function belongsToThisAccount(privateKey: CryptoKey): Promise<boolean> {
  let publicKey: string | null = null;
  try {
    publicKey = (await api.get<MyKeys>("/api/vault/keys/me")).public_key ?? null;
  } catch {
    const snapshot = await offlineDb
      .usableSnapshot(useAuthStore.getState().user?.id)
      .catch(() => null);
    publicKey = snapshot?.publicKey ?? null;
  }
  if (!publicKey) return true;
  try {
    const [restored, expected] = await Promise.all([
      vc.keyModulus(privateKey),
      vc.importPublicKey(publicKey).then(vc.keyModulus),
    ]);
    return restored === expected;
  } catch {
    return false;
  }
}

async function decryptVault(
  privateKey: CryptoKey,
  items: VaultItem[],
  groups: Group[],
  prev: {
    metas: Record<number, ItemMeta>;
    items: VaultItem[];
    itemKeys: Record<number, Uint8Array>;
    groupPrivates: Record<number, CryptoKey>;
    groupWraps: Record<number, string>;
  }
): Promise<{
  groupPrivates: Record<number, CryptoKey>;
  groupWraps: Record<number, string>;
  itemKeys: Record<number, Uint8Array>;
  metas: Record<number, ItemMeta>;
  awaitingKeys: number;
  stuckIds: number[];
  lostIds: number[];
}> {
  // Group private keys first (needed to open group-shared items).
  //
  // A cached key is reused only while it still comes from the wrap the server
  // is serving. The wrap changes under two ordinary events — a rotation, and a
  // membership handed back after a password reset — and holding on to the old
  // key through either left items unopenable, reported as "waiting for a key"
  // that had in fact already arrived.
  const groupPrivates: Record<number, CryptoKey> = { ...prev.groupPrivates };
  const groupWraps: Record<number, string> = { ...prev.groupWraps };
  for (const g of groups) {
    const wrap = g.my_wrapped_private_key;
    if (!wrap) {
      // Membership pending: nothing to open this group with until a member
      // hands the key back.
      delete groupPrivates[g.id];
      delete groupWraps[g.id];
      continue;
    }
    if (groupPrivates[g.id] && groupWraps[g.id] === wrap) continue;
    try {
      const pkcs8 = await vc.hybridUnwrap(privateKey, wrap);
      const gpriv = await vc.importPrivateKeyPkcs8(pkcs8);
      // Another member delivered this wrap: trust it only if it is the group's
      // own key. A forged one would silently hide the group's items and be
      // relayed to the next pending members.
      const [have, want] = await Promise.all([
        vc.keyModulus(gpriv),
        vc.importPublicKey(g.public_key).then(vc.keyModulus),
      ]);
      if (have !== want) throw new Error("group key does not match the group's public key");
      groupPrivates[g.id] = gpriv;
      groupWraps[g.id] = wrap;
    } catch {
      // Wrapped with a keypair we no longer have; another member re-issues it.
      delete groupPrivates[g.id];
      delete groupWraps[g.id];
    }
  }

  // Keys not in memory yet are unwrapped in bulk first, through the worker
  // pool: Chrome runs a page's Web Crypto calls in series, so the per-item pass
  // below would otherwise pay one RSA decrypt after another for every item.
  // Whatever the bulk pass could not open, the per-item pass retries as before.
  const cold = await unwrapBulk(
    items.flatMap((item) => {
      if (prev.itemKeys[item.id]) return [];
      const src = wrapSource(privateKey, groupPrivates, item);
      return src ? [{ id: item.id, key: src[0], wrapped: src[1] }] : [];
    })
  );

  // Decrypt metadata (small) for every accessible item; heavy content stays
  // remote until requested. Done under Promise.all so the main thread is never
  // held by the whole vault at once.
  //
  // Metadata already decrypted stays decrypted: the ciphertext is the exact
  // test for "did this change", so unchanged items cost nothing on a reload.
  const prevCiphertext = new Map(prev.items.map((i) => [i.id, i.meta_ciphertext]));
  type Decrypted = { id: number; raw?: Uint8Array; meta?: ItemMeta; awaiting?: boolean };
  const results: Decrypted[] = await Promise.all(
    items.map(async (item): Promise<Decrypted> => {
      try {
        let raw = prev.itemKeys[item.id] ?? cold.get(item.id);
        if (!raw) {
          if (item.wrapped_key) {
            raw = await vc.unwrapKey(privateKey, item.wrapped_key);
          } else if (item.group_wraps.length) {
            const gw = item.group_wraps.find((w) => groupPrivates[w.group_id]);
            if (!gw) return { id: item.id, awaiting: true }; // group key not held yet
            raw = await vc.unwrapKey(groupPrivates[gw.group_id], gw.wrapped_key);
          } else {
            return { id: item.id, awaiting: true }; // no wrap for us yet
          }
        }
        const unchanged =
          prevCiphertext.get(item.id) === item.meta_ciphertext ? prev.metas[item.id] : undefined;
        return {
          id: item.id,
          raw,
          meta: unchanged ?? (await vc.decryptJson<ItemMeta>(raw, item.meta_ciphertext)),
        };
      } catch {
        // A key that does not open the item (stale or forged delivery): report
        // it like a missing key instead of silently dropping the item.
        return { id: item.id, awaiting: true };
      }
    })
  );

  const itemKeys: Record<number, Uint8Array> = { ...prev.itemKeys };
  const metas: Record<number, ItemMeta> = {};
  // Items the server lists for us but for which no key has been delivered yet.
  // Three different situations, and telling them apart is the whole point:
  //  - a pending share is queued: a key really is on its way;
  //  - no pending share, but someone else holds a key: nothing is going to
  //    happen on its own — somebody has to share it again. This is what an
  //    owner is left with after losing every key to their own items (ownership
  //    outlives the keys, e.g. a password reset plus losing access to the
  //    folder). It used to be reported as "arriving", which is why a notice
  //    could sit there for days over items nobody was sending;
  //  - nobody holds a key at all: unreadable for good.
  const byId = new Map(items.map((i) => [i.id, i]));
  let awaitingKeys = 0;
  const stuckIds: number[] = [];
  const lostIds: number[] = [];
  for (const r of results) {
    if (r.awaiting) {
      const item = byId.get(r.id);
      if (item?.restore_pending) awaitingKeys++;
      else if (item?.key_recoverable) stuckIds.push(r.id);
      else lostIds.push(r.id);
      continue;
    }
    if (r.raw) itemKeys[r.id] = r.raw;
    if (r.meta) metas[r.id] = r.meta;
  }
  return { groupPrivates, groupWraps, itemKeys, metas, awaitingKeys, stuckIds, lostIds };
}

/** Server-side cap on how many entries one batch request may carry
 * (`MAX_BATCH_ENTRIES` in backend/app/schemas.py). Sharing a large folder, or
 * fulfilling the backlog after a re-enroll, goes well past it — so anything
 * bigger is sent as several requests rather than one the server refuses. */
const BATCH_LIMIT = 500;

function inBatches<T>(rows: T[], size = BATCH_LIMIT): T[][] {
  if (rows.length <= size) return rows.length ? [rows] : [];
  const out: T[][] = [];
  for (let i = 0; i < rows.length; i += size) out.push(rows.slice(i, i + size));
  return out;
}

/** Wrap a subtree's item-keys for a user and push them, WITHOUT reloading.
 *
 * The reload belongs to the caller: `transferOwnership` shares and then flips
 * the owner, and reloading between the two made it pay for two full vault
 * reloads — refetch, unwrap, decrypt everything — to show one result.
 */
async function pushUserShare(
  s: VaultState,
  root: VaultItem,
  userId: number,
  permission: "read" | "write",
  keepWrite = false
): Promise<void> {
  if (root.hidden) throw new Error("Gli elementi nascosti non possono essere condivisi.");
  // Hidden descendants stay private even inside a shared folder.
  const tree = [root, ...s.descendantsOf(root.id)].filter((i) => !i.hidden);
  let targetPub: CryptoKey | null = null;
  try {
    const pk = await api.get<{ public_key: string }>(`/api/users/${userId}/public-key`);
    targetPub = await vc.importPublicKey(pk.public_key);
  } catch {
    targetPub = null; // not enrolled → pending share
  }
  const keyById = targetPub ? await unwrapTreeKeys(s, tree) : new Map<number, Uint8Array>();
  const entries: { item_id: number; wrapped_key: string }[] = [];
  const pending_item_ids: number[] = [];
  await Promise.all(
    tree.map(async (item) => {
      const key = keyById.get(item.id);
      if (targetPub && key) {
        entries.push({ item_id: item.id, wrapped_key: await vc.wrapKey(targetPub, key) });
      } else {
        pending_item_ids.push(item.id);
      }
    })
  );
  // Entries and pending ids are capped separately server-side, so they are
  // batched separately: zipping them would make the request size the sum of two
  // independent limits.
  const requests = [
    ...inBatches(entries).map((chunk) => ({ entries: chunk, pending_item_ids: [] as number[] })),
    ...inBatches(pending_item_ids).map((chunk) => ({
      entries: [] as typeof entries,
      pending_item_ids: chunk,
    })),
  ];
  // A tree with nothing to send still needs one call: the server records the
  // share event from it.
  if (!requests.length) requests.push({ entries: [], pending_item_ids: [] });
  for (const payload of requests) {
    await api.post("/api/vault/shares/batch", {
      user_id: userId,
      permission,
      root_item_id: root.id,
      ...payload,
      ...(keepWrite ? { keep_write: true } : {}),
    });
  }
}

/** Same as pushUserShare, for a group. No reload — see above. */
async function pushGroupShare(
  s: VaultState,
  root: VaultItem,
  groupId: number,
  permission: "read" | "write",
  keepWrite = false
): Promise<void> {
  const group = s.groups.find((g) => g.id === groupId);
  if (!group) throw new Error("Gruppo non trovato");
  if (root.hidden) throw new Error("Gli elementi nascosti non possono essere condivisi.");
  const gpub = await vc.importPublicKey(group.public_key);
  const tree = [root, ...s.descendantsOf(root.id)].filter((i) => !i.hidden);
  const keyById = await unwrapTreeKeys(s, tree);
  const entries = await Promise.all(
    tree.map(async (item) => {
      const key = keyById.get(item.id);
      if (!key) throw new Error("Chiave non disponibile");
      return { item_id: item.id, wrapped_key: await vc.wrapKey(gpub, key) };
    })
  );
  const chunks = inBatches(entries);
  if (!chunks.length) chunks.push([]);
  for (const chunk of chunks) {
    await api.post("/api/vault/shares/batch", {
      group_id: groupId,
      permission,
      root_item_id: root.id,
      entries: chunk,
      pending_item_ids: [],
      ...(keepWrite ? { keep_write: true } : {}),
    });
  }
}

/** The state token inside a listing ETag (`"<24 hex>"`, possibly weak), or null. */
function tokenFromEtag(etag: string | null): string | null {
  const m = etag?.match(/^(?:W\/)?"([0-9a-f]{24})"$/);
  return m ? m[1] : null;
}

/** Parent links of the current `items`, built once per list. descendantsOf runs
 * in render paths and once per selected id, and scanning every item at every
 * level made a 2000-item folder cost that many passes over the whole vault. */
let childIndex: {
  items: VaultItem[];
  byParent: Map<number, VaultItem[]>;
  pos: Map<number, number>;
} | null = null;

function childIndexOf(items: VaultItem[]) {
  if (childIndex?.items !== items) {
    const byParent = new Map<number, VaultItem[]>();
    const pos = new Map<number, number>();
    items.forEach((i, n) => {
      pos.set(i.id, n);
      if (i.parent_id == null) return;
      const kids = byParent.get(i.parent_id);
      if (kids) kids.push(i);
      else byParent.set(i.parent_id, [i]);
    });
    childIndex = { items, byParent, pos };
  }
  return childIndex;
}

/** Everyone gets a recovery code once, after an unlock or enroll that finds
 * none on the server: without it a forgotten password costs every item nobody
 * else holds a key for. Offline or failing, it simply waits for the next one. */
async function offerRecoveryCode(): Promise<void> {
  const s = useVaultStore.getState();
  if (s.hasRecovery || s.locked || s.offline || s.recoveryCodeToShow) return;
  await s.createRecoveryCode().catch(() => undefined);
}

let fulfilling: Promise<number> | null = null;
let fulfillAgain = false;

/** One pass over the pending shares this client can complete: re-wrap each
 * item key (or group key) for its target and hand them to the server. */
async function fulfillOnce(s: VaultState): Promise<number> {
  assertWritable(s);
  if (s.locked || !s.privateKey) return 0;
  const data = await api.get<PendingFulfillables>("/api/vault/pending/fulfillable");
  if (!data.item_shares.length && !data.group_members.length) return 0;

  // The same target appears once per pending row: import each public key once.
  const pubs = new Map<string, Promise<CryptoKey>>();
  const pub = (b64: string) => {
    let k = pubs.get(b64);
    if (!k) {
      k = vc.importPublicKey(b64);
      pubs.set(b64, k);
    }
    return k;
  };

  const item_shares = (
    await Promise.all(
      data.item_shares.map(async (p) => {
        // Relay only keys proven to open the item (in memory after decrypting its
        // metadata), never a fresh unwrap: that could pass on a forged key.
        const raw = s.itemKeys[p.item_id];
        if (!raw) return null; // not opened here yet: a later round retries
        try {
          return {
            pending_id: p.pending_id,
            wrapped_key: await vc.wrapKey(await pub(p.target_public_key), raw),
          };
        } catch {
          return null;
        }
      })
    )
  ).filter((x): x is { pending_id: number; wrapped_key: string } => x !== null);

  const pkcs8ByGroup = new Map<number, Promise<Uint8Array>>();
  const group_members = (
    await Promise.all(
      data.group_members.map(async (gm) => {
        const gpriv = s.groupPrivates[gm.group_id];
        if (!gpriv) return null;
        try {
          let pkcs8 = pkcs8ByGroup.get(gm.group_id);
          if (!pkcs8) {
            pkcs8 = vc.exportPrivateKeyPkcs8(gpriv);
            pkcs8ByGroup.set(gm.group_id, pkcs8);
          }
          return {
            group_id: gm.group_id,
            user_id: gm.target_user_id,
            wrapped_group_private_key: await vc.hybridWrap(await pub(gm.target_public_key), await pkcs8),
          };
        } catch {
          return null;
        }
      })
    )
  ).filter((x): x is { group_id: number; user_id: number; wrapped_group_private_key: string } => x !== null);

  if (!item_shares.length && !group_members.length) return 0;
  // Locked while re-wrapping: nothing more goes out for a session that ended.
  const now = useVaultStore.getState();
  if (now.locked || now.privateKey !== s.privateKey) return 0;
  // After a re-enroll the backlog is one pending row per item the user had:
  // routinely more than one request's worth.
  let fulfilled = 0;
  for (const chunk of inBatches(item_shares)) {
    const r = await api.post<{ fulfilled: number }>("/api/vault/pending/fulfill", {
      item_shares: chunk,
      group_members: [],
    });
    fulfilled += r.fulfilled;
  }
  for (const chunk of inBatches(group_members)) {
    const r = await api.post<{ fulfilled: number }>("/api/vault/pending/fulfill", {
      item_shares: [],
      group_members: chunk,
    });
    fulfilled += r.fulfilled;
  }
  return fulfilled;
}

export const useVaultStore = create<VaultState>((set, get) => ({
  locked: true,
  enrolled: false,
  needsReenroll: false,
  keysChecked: false,
  keysError: false,
  keysErrorDetail: "",
  hasRecovery: false,
  recoveryCodeToShow: null,
  recoveryBlobToSave: null,
  loading: false,
  preparing: false,
  awaitingCount: 0,
  stuckIds: [],
  lostIds: [],
  items: [],
  metas: {},
  groups: [],
  users: [],
  stateToken: "",
  offline: false,
  offlineSavedAt: null,
  privateKey: null,
  encryptedPrivateKeyBlob: null,
  publicKeyBlob: null,
  itemKeys: {},
  groupPrivates: {},
  groupWraps: {},

  checkKeys: async () => {
    // A check belongs to the session it started under. If that session ends
    // while the request is in flight, the answer — success or failure — must
    // not land on the store the next session starts from.
    const epoch = sessionEpoch;
    try {
      // Mobile networks drop requests: retry transient failures a few times
      // before declaring the key state unknown. A real HTTP error (401/403)
      // is not retried — it means the session/auth is the problem, surfaced
      // to the user instead of silently spinning.
      let keys: MyKeys | null = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          keys = await api.get<MyKeys>("/api/vault/keys/me");
          break;
        } catch (e) {
          const status = e instanceof ApiError ? e.status : 0;
          if (status >= 400 && status < 500) throw e; // auth/session error: don't retry
          if (attempt === 2) throw e; // exhausted transient retries
          await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
        }
      }
      if (epoch === sessionEpoch) {
        keysReadAt = { epoch, at: Date.now() };
        set({
          enrolled: keys!.enrolled,
          needsReenroll: keys!.needs_reenroll,
          encryptedPrivateKeyBlob: keys!.encrypted_private_key,
          publicKeyBlob: keys!.public_key ?? null,
          hasRecovery: !!keys!.has_recovery,
          keysError: false,
          keysErrorDetail: "",
        });
      }
      return keys!;
    } catch (e) {
      // UNKNOWN state — do NOT let the gate fall through to the enroll flow.
      const detail =
        e instanceof ApiError
          ? `keys/me: HTTP ${e.status}${e.message ? ` — ${e.message}` : ""}`
          : `keys/me: ${(e as Error)?.message || "rete non raggiungibile"}`;
      // A 401 here fires the session-lost handler from inside the API client,
      // BEFORE this catch runs — so without the epoch guard the reset that
      // handler performs was immediately overwritten by these two writes, and
      // the next login met "Verifica non riuscita" against a correct password.
      if (epoch === sessionEpoch) set({ keysError: true, keysErrorDetail: detail });
      throw e;
    } finally {
      // Mark as checked so the gate stops spinning; keysError tells it the
      // result is untrusted so it defaults to the (safe) unlock flow.
      if (epoch === sessionEpoch) set({ keysChecked: true });
    }
  },

  enroll: async (password) => {
    const kp = await vc.generateKeypair();
    const encryptedPrivateKey = await vc.encryptPrivateKey(kp.privateKey, password);
    const publicKey = await vc.exportPublicKey(kp.publicKey);
    await api.post("/api/vault/keys/enroll", {
      public_key: publicKey,
      encrypted_private_key: encryptedPrivateKey,
      kdf: "PBKDF2-SHA256",
      kdf_iterations: vc.KDF_ITERATIONS,
    });
    await persistPrivateKey(kp.privateKey);
    set({
      privateKey: kp.privateKey,
      encryptedPrivateKeyBlob: encryptedPrivateKey,
      publicKeyBlob: publicKey,
      locked: false,
      enrolled: true,
      needsReenroll: false,
      keysError: false,
      itemKeys: {},
      groupPrivates: {},
      groupWraps: {},
    });
    // A re-enroll invalidates every wrap in the snapshot: the old copy would
    // only produce "non decifrabile" rows until the next sync overwrites it.
    await offlineDb.wipe();
    armAutoLock(get().lock);
    get().startPolling();
    set({ hasRecovery: false }); // a new keypair: any old recovery copy is gone
    await get().loadAll();
    void offerRecoveryCode();
  },

  unlock: async (password) => {
    // Same unwrap either way — only the source of the wrapped key differs. The
    // snapshot is the fallback so the vault still opens with no network.
    let blob: string | null = null;
    const s0 = get();
    const fresh =
      keysReadAt?.epoch === sessionEpoch &&
      Date.now() - keysReadAt.at < KEYS_FRESH_MS &&
      s0.enrolled &&
      !s0.needsReenroll &&
      !s0.keysError;
    try {
      if (fresh && s0.encryptedPrivateKeyBlob) {
        blob = s0.encryptedPrivateKeyBlob;
      } else {
        const keys = await api.get<MyKeys>("/api/vault/keys/me");
        if (!keys.enrolled || !keys.encrypted_private_key) throw new Error("Non enrollato");
        blob = keys.encrypted_private_key;
        set({ hasRecovery: !!keys.has_recovery });
      }
    } catch (e) {
      // A 4xx is an answer, not a missing network: the session is gone or the
      // account is not enrolled, and the local copy must not paper over it.
      if (e instanceof ApiError && e.status >= 400 && e.status < 500) throw e;
      const snapshot = await offlineDb.usableSnapshot(useAuthStore.getState().user?.id);
      if (!snapshot) throw e;
      blob = snapshot.encryptedPrivateKey;
    }
    // A wrong password wastes this download, nothing more: it is ciphertext
    // the session can already read.
    const epoch = sessionEpoch;
    const data = fetchListing(get().items, () => get().users);
    data.catch(() => undefined); // consumed (and its failure handled) by loadAll
    prefetched = { epoch, data };
    let privateKey: CryptoKey;
    try {
      privateKey = await vc.decryptPrivateKey(blob, password);
    } catch (e) {
      prefetched = null;
      throw e;
    }
    await persistPrivateKey(privateKey);
    set({
      privateKey,
      encryptedPrivateKeyBlob: blob,
      locked: false,
      enrolled: true,
      needsReenroll: false,
      keysError: false,
    });
    armAutoLock(get().lock);
    get().startPolling();
    await get().loadAll();
    void offerRecoveryCode();
  },

  restoreWithRecovery: async (code, newPassword) => {
    const canonical = vc.normalizeRecoveryCode(code);
    if (!canonical) throw new Error("Il codice di recupero ha 32 caratteri: controllalo.");
    const keys = await api.get<MyKeys>("/api/vault/keys/me");
    if (!keys.needs_reenroll || !keys.recovery_private_key || !keys.public_key) {
      throw new Error("Per questo account non c'è un recupero da fare.");
    }
    let privateKey: CryptoKey;
    try {
      privateKey = await vc.decryptPrivateKey(keys.recovery_private_key, canonical);
    } catch {
      throw new Error("Codice di recupero non valido.");
    }
    // The copy must open the keypair the server holds, or every wrap stays shut.
    const [mine, theirs] = await Promise.all([
      vc.keyModulus(privateKey),
      vc.importPublicKey(keys.public_key).then(vc.keyModulus),
    ]);
    if (mine !== theirs) throw new Error("Codice di recupero non valido.");
    const blob = await vc.encryptPrivateKey(privateKey, newPassword);
    await api.post("/api/vault/keys/restore", {
      encrypted_private_key: blob,
      kdf: "PBKDF2-SHA256",
      kdf_iterations: vc.KDF_ITERATIONS,
    });
    keysReadAt = null;
    await persistPrivateKey(privateKey);
    set({
      privateKey,
      encryptedPrivateKeyBlob: blob,
      publicKeyBlob: keys.public_key,
      locked: false,
      enrolled: true,
      needsReenroll: false,
      keysError: false,
      hasRecovery: true, // same keypair: the code the user just typed still works
    });
    armAutoLock(get().lock);
    get().startPolling();
    await get().loadAll();
  },

  createRecoveryCode: async (emailCode?: string) => {
    const s = get();
    assertWritable(s);
    if (s.locked || !s.privateKey) throw new Error("Sblocca prima il vault.");
    const code = vc.newRecoveryCode();
    const blob = await vc.encryptPrivateKey(s.privateKey, code);
    if (!emailCode) {
      // A first code: stored only once the user has seen it (dismissRecoveryCode).
      set({ recoveryCodeToShow: code, recoveryBlobToSave: blob });
      return code;
    }
    // A replacement: the mailbox code is checked now, inside the email gate.
    await api.post("/api/vault/keys/recovery", { recovery_private_key: blob, email_code: emailCode });
    set({ hasRecovery: true, recoveryCodeToShow: code, recoveryBlobToSave: null });
    return code;
  },

  dismissRecoveryCode: async () => {
    const blob = get().recoveryBlobToSave;
    if (blob) {
      await api.post("/api/vault/keys/recovery", { recovery_private_key: blob });
      set({ hasRecovery: true });
    }
    set({ recoveryCodeToShow: null, recoveryBlobToSave: null });
  },

  // Verify the master (login) password client-side without exposing anything to
  // the server: succeeds iff it decrypts the stored private key. Used to gate
  // sensitive operations (copy/reveal password, RDP, export, critical delete).
  //
  // Offline this must keep working, or the gate would either lock the user out
  // of their own cached passwords or — far worse — have to be skipped.
  verifyPassword: async (password) => {
    try {
      // The server stays authoritative whenever it is reachable: a voluntary
      // password change re-wraps the private key, and a cached blob would keep
      // accepting the OLD password. Only a failed request falls back locally.
      let blob: string | null = null;
      try {
        blob = (await api.get<MyKeys>("/api/vault/keys/me")).encrypted_private_key;
      } catch {
        blob =
          get().encryptedPrivateKeyBlob ??
          (await offlineDb.usableSnapshot(useAuthStore.getState().user?.id))?.encryptedPrivateKey ??
          null;
      }
      if (!blob) return false;
      await vc.decryptPrivateKey(blob, password);
      return true;
    } catch {
      return false;
    }
  },

  // Restore the unlocked state after a page refresh without re-asking the
  // password: the decrypted private key is kept in sessionStorage (memory-
  // backed, cleared on tab close and on auto-lock). Returns true on success.
  tryRestore: async () => {
    const stored = sessionStorage.getItem(SESSION_KEY);
    if (!stored) return false;
    try {
      const pkcs8 = vc.b64decode(stored);
      const privateKey = await vc.importPrivateKeyPkcs8(pkcs8);
      if (!(await belongsToThisAccount(privateKey))) {
        sessionStorage.removeItem(SESSION_KEY);
        return false;
      }
      set({ privateKey, locked: false, enrolled: true, needsReenroll: false, keysChecked: true, keysError: false });
      // A restore skips checkKeys, which is what reads has_recovery: without
      // this, Settings offered to "create" a code the account already had.
      // None yet (e.g. F5 while the first code was on screen): offer it again.
      api
        .get<MyKeys>("/api/vault/keys/me")
        .then((k) => {
          set({ hasRecovery: !!k.has_recovery });
          if (!k.has_recovery) void offerRecoveryCode();
        })
        .catch(() => undefined);
      armAutoLock(get().lock);
      get().startPolling();
      await get().loadAll();
      return true;
    } catch {
      sessionStorage.removeItem(SESSION_KEY);
      return false;
    }
  },

  lock: () => {
    get().stopPolling();
    if (lockTimer) clearTimeout(lockTimer);
    if (activityHandler) {
      activityEvents.forEach((e) => window.removeEventListener(e, activityHandler!));
      activityHandler = null;
    }
    sessionStorage.removeItem(SESSION_KEY);
    terminateUnwrapPool();
    useReauthStore.getState().reset();
    // The snapshot survives a lock on purpose — it is the thing that makes the
    // next offline unlock possible. What must go is everything decrypted.
    set({
      locked: true, privateKey: null, itemKeys: {}, groupPrivates: {}, groupWraps: {}, metas: {},
      preparing: false, awaitingCount: 0, stuckIds: [], lostIds: [], offline: false, offlineSavedAt: null,
    });
    useOfflineStore.getState().setUsingSnapshot(false);
  },

  endSession: () => {
    sessionEpoch++;
    keysReadAt = null;
    prefetched = null;
    digestOf = new WeakMap();
    get().lock();
    // The key check is only as good as the session it ran under. Left in
    // place, a check that 401'd while the session was dying read as "already
    // verified" on the next login, so the gate skipped the fresh one and acted
    // on the failure instead — "Verifica non riuscita" against a password that
    // was right. Same for a stale blob or enrolled flag: the next gate mount
    // must start from nothing and ask the server again.
    set({
      enrolled: false,
      needsReenroll: false,
      keysChecked: false,
      keysError: false,
      keysErrorDetail: "",
      encryptedPrivateKeyBlob: null,
      publicKeyBlob: null,
      hasRecovery: false,
      recoveryCodeToShow: null,
      recoveryBlobToSave: null,
    });
  },

  loadFromSnapshot: async () => {
    const state = get();
    if (state.locked || !state.privateKey) return false;
    const snapshot = await offlineDb.usableSnapshot(useAuthStore.getState().user?.id);
    if (!snapshot) return false;
    try {
      const { groupPrivates, groupWraps, itemKeys, metas, awaitingKeys, stuckIds, lostIds } = await decryptVault(
        state.privateKey,
        snapshot.items,
        snapshot.groups,
        {
          metas: get().metas,
          items: get().items,
          itemKeys: get().itemKeys,
          groupPrivates: get().groupPrivates,
          groupWraps: get().groupWraps,
        }
      );
      set({
        items: snapshot.items,
        groups: snapshot.groups,
        users: snapshot.users,
        groupPrivates,
        groupWraps,
        itemKeys,
        metas,
        loading: false,
        offline: true,
        offlineSavedAt: snapshot.savedAt,
        preparing: awaitingKeys > 0,
        awaitingCount: awaitingKeys,
        stuckIds,
        lostIds,
      });
      useOfflineStore.getState().setUsingSnapshot(true);
      return true;
    } catch {
      return false;
    }
  },

  loadAll: async () => {
    const state = get();
    if (state.locked || !state.privateKey) return;
    const epoch = sessionEpoch;
    const isCurrent = () => sessionEpoch === epoch && !get().locked && get().privateKey === state.privateKey;
    set({ loading: state.items.length === 0 });
    try {
      const pre = prefetched?.epoch === epoch ? prefetched.data : null;
      prefetched = null;
      const [{ data: items, etag }, groups, users] = await (pre ?? fetchListing(state.items, () => get().users));
      if (!isCurrent()) return;

      // `lock()` drops metas and itemKeys together, so a locked vault can never
      // reuse either as the "unchanged" baseline below.
      const { groupPrivates, groupWraps, itemKeys, metas, awaitingKeys, stuckIds, lostIds } = await decryptVault(
        state.privateKey!,
        items,
        groups,
        {
          metas: get().metas,
          items: get().items,
          itemKeys: get().itemKeys,
          groupPrivates: get().groupPrivates,
          groupWraps: get().groupWraps,
        }
      );

      if (!isCurrent()) return;
      set({
        items,
        groups,
        users,
        // The listing's ETag is the very token /summary polls, computed before
        // the rows were read. Remembering it here stops the next poll from
        // reloading a vault this load has just fetched — after every unlock and
        // after every action of our own, that was a second full load for nothing.
        // Taken only in the token's own shape: an ETag rewritten on the way (a
        // proxy suffix) would never equal /summary and reload at every poll.
        ...(tokenFromEtag(etag) ? { stateToken: tokenFromEtag(etag)! } : {}),
        groupPrivates,
        groupWraps,
        itemKeys,
        metas,
        loading: false,
        offline: false,
        offlineSavedAt: null,
        preparing: awaitingKeys > 0,
        awaitingCount: awaitingKeys,
        stuckIds,
        lostIds,
      });
      useOfflineStore.getState().setUsingSnapshot(false);

      // Everything below runs AFTER the vault is on screen and must not hold
      // the caller: the refresh button spins until this resolves, and it was
      // spinning through a server-side coverage scan and a pass over every
      // pending share — seconds of work on a vault that was already rendered
      // and unchanged. None of it feeds the view; it is housekeeping that
      // reconciles itself on the next load if it fails.
      void (async () => {
        // Refresh the offline copy from the payload we just fetched. Both are
        // fire-and-forget: a full vault is on screen already and neither the
        // snapshot write nor the body downloads should delay it.
        const offline = useOfflineStore.getState();
        if (offline.enabled) {
          const me = useAuthStore.getState().user;
          // The wrapped private key is normally picked up by checkKeys/unlock, but
          // a page refresh unlocks through tryRestore(), which touches neither —
          // so after a refresh the blob is null and the snapshot would be written
          // WITHOUT the one thing that makes an offline unlock possible. Fetch it
          // here rather than skip the save: a snapshot with no key is a vault that
          // silently refuses to open when the network is gone.
          let encryptedPrivateKey = get().encryptedPrivateKeyBlob;
          let publicKey = get().publicKeyBlob;
          if (!encryptedPrivateKey || !publicKey) {
            try {
              const mine = await api.get<MyKeys>("/api/vault/keys/me");
              encryptedPrivateKey = encryptedPrivateKey ?? mine.encrypted_private_key;
              publicKey = publicKey ?? mine.public_key ?? null;
              set({ encryptedPrivateKeyBlob: encryptedPrivateKey, publicKeyBlob: publicKey });
            } catch {
              /* leave it null: the save below is skipped and retried next load */
            }
          }
          if (me && encryptedPrivateKey) {
            offline
              .saveSnapshot({
                me, encryptedPrivateKey, publicKey: publicKey ?? undefined, items, groups, users,
              })
              .catch(() => undefined);
          }
          offline.syncContent(items).catch(() => undefined);
        }

        // Cooperative jobs: fulfill pending shares; admins reconcile coverage.
        // Reconcile is throttled (it scans every item × admin server-side and was
        // running on every single mutation); fulfillPending stays on each load
        // since it's one cheap call and completes shares for other users.
        const user = useAuthStore.getState().user;
        if (user?.role === "admin" && Date.now() - lastReconcileAt > RECONCILE_MIN_MS) {
          lastReconcileAt = Date.now();
          try {
            const r = await api.post<{ pending_created: number }>("/api/vault/admin/reconcile");
            if (r.pending_created > 0) {
              await get().fulfillPending();
              // The list on screen was classified before these deliveries were
              // queued: for a brand-new admin every item read as "stuck, nobody
              // is sending it" until the next poll. Reload so it reads "waiting".
              // No loop — the next load's reconcile is throttled.
              if (get().stuckIds.length > 0) await get().loadAll();
            }
          } catch {
            /* non-fatal */
          }
        }
        await get().fulfillPending().catch(() => 0);
      })();
    } catch (e) {
      // The API is unreachable. With offline access on, fall back to the local
      // snapshot instead of showing an empty vault; without it, nothing changes.
      if (!isCurrent()) return;
      set({ loading: false });
      // Nothing live on screen (start without a network, or already on the
      // copy): the copy at once. A live vault: only once the server stays away.
      const live = state.items.length > 0 && !state.offline;
      if (useOfflineStore.getState().enabled && (!live || (await confirmedUnreachable(e)))) {
        if (!isCurrent()) return;
        await get().loadFromSnapshot().catch(() => false);
      }
    }
  },

  startPolling: () => {
    if (pollTimer) return;
    // Focus and visibilitychange usually fire together: one tick at a time.
    let ticking = false;
    const tick = async () => {
      const s = get();
      if (s.locked || document.hidden || ticking) return;
      ticking = true;
      try {
        const { state_token } = await api.get<{ state_token: string }>("/api/vault/items/summary");
        if (s.offline) {
          // Back online. The page may have started without a network, so the
          // CSRF token and the identity were never confirmed: ask the server
          // now. If the session ran out in the meantime, that is a real end of
          // session — the login page, with the copy still on disk.
          await useAuthStore.getState().bootstrap();
          if (!useAuthStore.getState().user || useAuthStore.getState().serverUnreachable) {
            if (!useAuthStore.getState().user) get().endSession();
            return;
          }
        }
        // Coming back from offline must reload even when the token is unchanged:
        // the token only answers "did the vault change", and after a spell with
        // no network the answer is usually no — which would leave the app stuck
        // on the snapshot, banner and all, until someone else edited something.
        if (state_token !== s.stateToken || s.offline) {
          set({ stateToken: state_token });
          await s.loadAll();
        }
      } catch (e) {
        // The network dropped (or the server is down) while the vault was open:
        // switch to the local copy — read-only, banner on — instead of a vault
        // that silently stops updating and fails on the next save. A 4xx is an
        // answer, not a missing network, and changes nothing here.
        if (
          !get().offline && useOfflineStore.getState().enabled && (await confirmedUnreachable(e)) &&
          !get().locked && !get().offline
        ) {
          await get().loadFromSnapshot().catch(() => false);
        }
      } finally {
        ticking = false;
      }
    };
    pollTimer = setInterval(tick, POLL_MS);
    pollListeners = {
      wake: () => void tick(),
      visible: () => {
        if (!document.hidden) void tick();
      },
    };
    window.addEventListener("focus", pollListeners.wake);
    // Reconnecting should leave read-only mode at once, not up to POLL_MS later,
    // and losing the network should enter it at once.
    window.addEventListener("online", pollListeners.wake);
    window.addEventListener("offline", pollListeners.wake);
    document.addEventListener("visibilitychange", pollListeners.visible);
  },

  stopPolling: () => {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (pollListeners) {
      window.removeEventListener("focus", pollListeners.wake);
      window.removeEventListener("online", pollListeners.wake);
      window.removeEventListener("offline", pollListeners.wake);
      document.removeEventListener("visibilitychange", pollListeners.visible);
      pollListeners = null;
    }
  },

  itemKeyFor: async (item) => {
    const s = get();
    const cached = s.itemKeys[item.id];
    if (cached) return cached;
    let raw: Uint8Array;
    if (item.wrapped_key) {
      raw = await vc.unwrapKey(s.privateKey!, item.wrapped_key);
    } else {
      const gw = item.group_wraps.find((w) => s.groupPrivates[w.group_id]);
      if (!gw) throw new Error("Chiave non disponibile");
      raw = await vc.unwrapKey(s.groupPrivates[gw.group_id], gw.wrapped_key);
    }
    set({ itemKeys: { ...s.itemKeys, [item.id]: raw } });
    return raw;
  },

  createItem: async (type, meta, parentId, contentBytes, hidden = false) => {
    assertWritable(get());
    const qs = new URLSearchParams();
    if (parentId != null) qs.set("parent_id", String(parentId));
    if (hidden) qs.set("hidden", "true");
    const query = qs.toString();
    const recipients = await api.get<Recipients>(
      `/api/vault/items/recipients${query ? `?${query}` : ""}`
    );
    const myId = useAuthStore.getState().user!.id;

    const itemKey = vc.newItemKeyRaw();
    const keys = [];
    const seen = new Set<number>();
    for (const r of recipients.users) {
      if (seen.has(r.user_id)) continue;
      seen.add(r.user_id);
      keys.push({
        user_id: r.user_id,
        wrapped_key: await vc.wrapKey(await vc.importPublicKey(r.public_key), itemKey),
        permission: r.user_id === myId ? "write" : r.permission,
      });
    }
    const group_keys = [];
    for (const g of recipients.groups) {
      group_keys.push({
        group_id: g.group_id,
        wrapped_key: await vc.wrapKey(await vc.importPublicKey(g.public_key), itemKey),
        permission: g.permission,
      });
    }

    const item = await api.post<VaultItem>("/api/vault/items", {
      item_type: type,
      parent_id: parentId,
      hidden,
      meta_ciphertext: await vc.encryptJson(itemKey, meta),
      content_ciphertext: contentBytes ? await vc.encryptBytes(itemKey, contentBytes) : null,
      keys,
      group_keys,
    });

    set((s) => ({
      items: [...s.items, item],
      itemKeys: { ...s.itemKeys, [item.id]: itemKey },
      metas: { ...s.metas, [item.id]: meta },
    }));
    return item;
  },

  updateItemMeta: async (item, meta) => {
    assertWritable(get());
    const epoch = sessionEpoch;
    const privateKey = get().privateKey;
    const isCurrent = () => sessionEpoch === epoch && !get().locked && get().privateKey === privateKey;
    const key = await get().itemKeyFor(item);
    if (!isCurrent()) throw new Error("Sessione cambiata. Ripeti l'operazione dalla sessione corrente.");
    // Optimistic UI: apply immediately, roll back if the server refuses.
    const prevMeta = get().metas[item.id];
    set((s) => ({ metas: { ...s.metas, [item.id]: meta } }));
    try {
      const ciphertext = await vc.encryptJson(key, meta);
      if (!isCurrent()) throw new Error("Sessione cambiata. Ripeti l'operazione dalla sessione corrente.");
      const updated = await api.patch<VaultItem>(`/api/vault/items/${item.id}`, {
        meta_ciphertext: ciphertext,
        version: item.version,
      });
      if (isCurrent()) set((s) => ({ items: s.items.map((i) => (i.id === item.id ? updated : i)) }));
    } catch (e) {
      // A session loss seals the vault while the rejected save unwinds. Never
      // undo that seal by restoring the previous decrypted credential here.
      if (isCurrent()) set((s) => ({ metas: { ...s.metas, [item.id]: prevMeta } }));
      throw e;
    }
  },

  updateItemContent: async (item, bytes) => {
    assertWritable(get());
    const key = await get().itemKeyFor(item);
    const updated = await api.patch<VaultItem>(`/api/vault/items/${item.id}`, {
      content_ciphertext: await vc.encryptBytes(key, bytes),
      version: item.version,
    });
    set((s) => ({ items: s.items.map((i) => (i.id === item.id ? updated : i)) }));
  },

  getContent: async (item) => {
    const key = await get().itemKeyFor(item);
    const offline = useOfflineStore.getState();

    // Offline: the body either got cached before the network went away or it
    // did not — say which, instead of failing with a generic network error.
    if (get().offline) {
      const hit = await offlineDb.getContent(item.id);
      if (!hit) {
        throw new Error("Contenuto non disponibile offline: non era stato scaricato.");
      }
      return vc.decryptBytes(key, hit.ciphertext);
    }

    const resp = await api.get<{ content_ciphertext: string | null }>(
      `/api/vault/items/${item.id}/content`
    );
    if (!resp.content_ciphertext) return new Uint8Array();
    // Opening a body online is the cheapest possible moment to cache it: the
    // bytes are already here. Subject to the same budget as the sync, or a
    // long enough reading session would cache past the ceiling.
    if (offline.enabled) {
      offlineDb
        .putContentWithinBudget({
          itemId: item.id,
          version: item.version,
          ciphertext: resp.content_ciphertext,
          bytes: resp.content_ciphertext.length,
          savedAt: Date.now(),
        })
        .catch(() => undefined);
    }
    return vc.decryptBytes(key, resp.content_ciphertext);
  },

  moveItem: async (item, newParentId) => {
    assertWritable(get());
    const prev = get().items;
    // Optimistic move with rollback.
    set((s) => ({
      items: s.items.map((i) => (i.id === item.id ? { ...i, parent_id: newParentId } : i)),
    }));
    try {
      const updated = await api.post<VaultItem>(`/api/vault/items/${item.id}/move`, {
        new_parent_id: newParentId,
      });
      set((s) => ({ items: s.items.map((i) => (i.id === item.id ? updated : i)) }));
    } catch (e) {
      set({ items: prev });
      throw e;
    }
  },

  inheritFolderAccess: async (item, parentId) => {
    assertWritable(get());
    // Hidden stays private: it never inherits anyone (recipients says the same).
    if (item.hidden) return 0;
    const myId = useAuthStore.getState().user!.id;
    const [audience, current] = await Promise.all([
      api.get<Recipients>(`/api/vault/items/recipients?parent_id=${parentId}`),
      api.get<ItemShare[]>(`/api/vault/items/${item.id}/shares`),
    ]);
    const has = (perm: string | undefined, wanted: string) => perm === "write" || perm === wanted;
    const userPerm = new Map(current.filter((c) => c.user_id != null).map((c) => [c.user_id!, c.permission]));
    const groupPerm = new Map(current.filter((c) => c.group_id != null).map((c) => [c.group_id!, c.permission]));
    // Admins already hold every visible item (auto-access) and I am the mover.
    const users = audience.users.filter(
      (u) => !u.is_admin && u.user_id !== myId && !has(userPerm.get(u.user_id), u.permission)
    );
    const groups = audience.groups.filter((g) => !has(groupPerm.get(g.group_id), g.permission));
    if (!users.length && !groups.length) return 0;
    const s = get();
    // keep_write: a descendant someone already holds with "write" stays "write".
    for (const u of users) await pushUserShare(s, item, u.user_id, u.permission, true);
    for (const g of groups) await pushGroupShare(s, item, g.group_id, g.permission, true);
    get().loadAll().catch(() => undefined);
    return users.length + groups.length;
  },

  setItemHidden: async (item, hidden) => {
    assertWritable(get());
    const updated = await api.post<VaultItem>(`/api/vault/items/${item.id}/hidden`, { hidden });
    // Apply the returned item at once so the flag flips instantly. Un-hiding
    // also creates pending admin shares; fulfilling them + refreshing badges is
    // a reload, but it can run in the background — the visible change is done.
    set((s) => ({ items: s.items.map((i) => (i.id === item.id ? updated : i)) }));
    get().loadAll().catch(() => undefined);
  },

  deleteItems: async (ids) => {
    assertWritable(get());
    const res = await api.post<{ deleted: number; blocked: number }>(
      "/api/vault/items/delete-batch",
      { ids }
    );
    // Il server rifiuta una cartella il cui sottoalbero contiene item di altri.
    // Senza questo ramo la rimozione ottimistica qui sotto li farebbe sparire
    // dalla lista come se fossero stati cancellati, per poi vederli ricomparire
    // al reload: l'utente crede di aver eliminato qualcosa che è ancora lì.
    if (res.blocked) {
      await get().loadAll();
      throw new Error(
        res.blocked === 1
          ? "Una cartella non è stata eliminata: contiene elementi di altri utenti."
          : `${res.blocked} cartelle non sono state eliminate: contengono elementi di altri utenti.`
      );
    }
    // The server deleted these items and their subtrees. Drop them locally right
    // away so the list updates instantly instead of waiting for a full reload;
    // the background reload only refreshes badges/permissions.
    const gone = new Set<number>(ids);
    for (const id of ids) get().descendantsOf(id).forEach((d) => gone.add(d.id));
    set((s) => ({ items: s.items.filter((i) => !gone.has(i.id)) }));
    get().loadAll().catch(() => undefined);
  },

  deleteFolderKeepChildren: async (folderId) => {
    assertWritable(get());
    await api.post(`/api/vault/items/${folderId}/delete-keep-children`, {});
    // Mirror the server: drop the folder, reparent its children one level up.
    const newParent = get().items.find((i) => i.id === folderId)?.parent_id ?? null;
    set((s) => ({
      items: s.items
        .filter((i) => i.id !== folderId)
        .map((i) => (i.parent_id === folderId ? { ...i, parent_id: newParent } : i)),
    }));
    get().loadAll().catch(() => undefined);
  },

  descendantsOf: (id) => {
    const { byParent, pos } = childIndexOf(get().items);
    const result: VaultItem[] = [];
    let frontier = [id];
    while (frontier.length) {
      const children = frontier.flatMap((p) => byParent.get(p) ?? []);
      // Same order as a scan of `items` would give, level by level.
      if (frontier.length > 1) children.sort((a, b) => pos.get(a.id)! - pos.get(b.id)!);
      result.push(...children);
      frontier = children.map((c) => c.id);
    }
    return result;
  },

  shareWithUser: async (root, userId, permission) => {
    assertWritable(get());
    await pushUserShare(get(), root, userId, permission);
    // The share is durable once the push resolves; the reload only refreshes
    // badges, so let it run in the background instead of holding the caller.
    get().loadAll().catch(() => undefined);
  },

  shareWithGroup: async (root, groupId, permission) => {
    assertWritable(get());
    await pushGroupShare(get(), root, groupId, permission);
    get().loadAll().catch(() => undefined);
  },

  shareWithMany: async (root, targets, permission) => {
    assertWritable(get());
    if (targets.length === 0) return;
    const s = get();
    // Each push is independent and already parallel inside; run them in order.
    // The write is done when the last push resolves; refresh in the background.
    for (const t of targets) {
      if (t.user_id != null) await pushUserShare(s, root, t.user_id, permission);
      else if (t.group_id != null) await pushGroupShare(s, root, t.group_id, permission);
    }
    get().loadAll().catch(() => undefined);
  },

  transferOwnership: async (root, target, keepOldAccess) => {
    assertWritable(get());
    const s = get();
    if (root.hidden)
      throw new Error(
        "Un elemento nascosto non può cambiare proprietario: rendilo prima visibile."
      );
    // The server holds no key it could wrap, so the new owner has to be given
    // access first — with write, which is what ownership implies. Share without
    // reloading: only the state after the transfer is worth rendering.
    if (target.group_id != null) await pushGroupShare(s, root, target.group_id, "write");
    else await pushUserShare(s, root, target.user_id!, "write");
    await api.post(`/api/vault/items/${root.id}/transfer-ownership`, {
      new_owner_user_id: target.user_id ?? null,
      new_owner_group_id: target.group_id ?? null,
      cascade: true,
      keep_old_access: keepOldAccess,
    });
    // Ownership has changed on the server; the reload only repaints owner
    // labels and badges, so it need not block the caller.
    get().loadAll().catch(() => undefined);
  },

  revokeShare: async (item, target) => {
    assertWritable(get());
    await api.post(`/api/vault/shares/${item.id}/revoke`, { ...target, recursive: true });
    get().loadAll().catch(() => undefined);
  },

  createGroup: async (name) => {
    assertWritable(get());
    const s = get();
    const kp = await vc.generateKeypair();
    const pkcs8 = await vc.exportPrivateKeyPkcs8(kp.privateKey);
    const myKeys = await api.get<MyKeys>("/api/vault/keys/me");
    const myPub = await vc.importPublicKey(myKeys.public_key!);
    const group = await api.post<Group>("/api/groups", {
      name,
      public_key: await vc.exportPublicKey(kp.publicKey),
      wrapped_group_private_key: await vc.hybridWrap(myPub, pkcs8),
    });
    set((st) => ({
      groups: [...st.groups, group],
      groupPrivates: { ...st.groupPrivates, [group.id]: kp.privateKey },
      // The key is held straight from creation, not derived from a server wrap:
      // record which wrap it corresponds to so the next load doesn't re-derive
      // it for nothing.
      groupWraps: { ...st.groupWraps, [group.id]: group.my_wrapped_private_key ?? "" },
    }));
  },

  addGroupMembers: async (group, userIds) => {
    assertWritable(get());
    const s = get();
    if (userIds.length === 0) return 0;
    const gpriv = s.groupPrivates[group.id];
    // The group key is the same for everyone, so export it once and wrap it for
    // each target in parallel — the fetch + RSA per user no longer queue behind
    // one another. Without the group key every membership is pending anyway.
    const pkcs8 = gpriv ? await vc.exportPrivateKeyPkcs8(gpriv) : null;
    const wraps = await Promise.all(
      userIds.map(async (userId) => {
        if (!pkcs8) return { userId, wrapped: null as string | null };
        try {
          const pk = await api.get<{ public_key: string }>(`/api/users/${userId}/public-key`);
          return {
            userId,
            wrapped: await vc.hybridWrap(await vc.importPublicKey(pk.public_key), pkcs8),
          };
        } catch {
          return { userId, wrapped: null as string | null }; // not enrolled → pending
        }
      })
    );
    // One request for the whole batch: the server inserts them in a single
    // transaction and sends ONE pending-access email listing everybody, instead
    // of a round trip and a separate mail per person.
    const updated = await api.post<Group>(`/api/groups/${group.id}/members/add-batch`, {
      members: wraps.map((w) => ({
        user_id: w.userId,
        wrapped_group_private_key: w.wrapped,
      })),
    });
    set((st) => ({ groups: st.groups.map((g) => (g.id === group.id ? updated : g)) }));
    return wraps.filter((w) => w.wrapped === null).length;
  },

  removeGroupMembers: async (group, userIds) => {
    assertWritable(get());
    const s = get();
    if (userIds.length === 0) return;
    const pendingOnly = userIds.every(
      (id) => group.members.find((m) => m.user_id === id)?.pending
    );
    if (pendingOnly) {
      // They never held the key: nothing to rotate away from them.
      const updated = await api.post<Group>(`/api/groups/${group.id}/members/remove-batch`, {
        user_ids: userIds,
      });
      set((st) => ({ groups: st.groups.map((g) => (g.id === group.id ? updated : g)) }));
      return;
    }
    // ONE cryptographic rotation for the whole selection: new keypair, re-wrap
    // for the remaining members and for every item key shared with the group.
    // Rotating per member would redo that work for each of them, and hand the
    // fresh key to people already on their way out.
    const q = userIds.map((id) => `exclude_user_ids=${id}`).join("&");
    // The new keypair depends on nothing the server sends: generate it while
    // the rotation data is in flight instead of after it lands.
    const [kp, data] = await Promise.all([
      vc.generateKeypair(),
      api.get<{
        remaining_members: { user_id: number; public_key: string }[];
        items: { item_id: number; wrapped_key: string }[];
      }>(`/api/groups/${group.id}/rotation-data?${q}`),
    ]);

    const oldPriv = s.groupPrivates[group.id];
    // Admin non-member fallback: unwrap item keys via own direct wraps.
    let myItemKeys: Record<number, string> = {};
    if (!oldPriv) {
      const mine = await api.get<{ keys: { item_id: number; wrapped_key: string }[] }>(
        `/api/groups/${group.id}/my-item-keys`
      );
      myItemKeys = Object.fromEntries(mine.keys.map((k) => [k.item_id, k.wrapped_key]));
    }

    const newPkcs8 = await vc.exportPrivateKeyPkcs8(kp.privateKey);
    // Every wrap is independent, and Web Crypto runs off the main thread: an
    // await per member and per item serialised hundreds of RSA operations —
    // the whole reason removing someone from a large group felt slow.
    const member_wraps = await Promise.all(
      data.remaining_members.map(async (m) => ({
        user_id: m.user_id,
        wrapped_group_private_key: await vc.hybridWrap(
          await vc.importPublicKey(m.public_key),
          newPkcs8
        ),
      }))
    );
    // A rotation never changes an item key, so one already in memory is the
    // exact key the unwrap would return; only the missing ones are unwrapped.
    const unwrapped = await unwrapBulk(
      data.items.flatMap((entry) => {
        if (s.itemKeys[entry.item_id]) return [];
        if (oldPriv) return [{ id: entry.item_id, key: oldPriv, wrapped: entry.wrapped_key }];
        const mine = myItemKeys[entry.item_id];
        return mine ? [{ id: entry.item_id, key: s.privateKey!, wrapped: mine }] : [];
      })
    );
    const item_wraps = await Promise.all(
      data.items.map(async (entry) => {
        const raw = s.itemKeys[entry.item_id] ?? unwrapped.get(entry.item_id);
        if (!raw) throw new Error("Impossibile ruotare: chiave item non disponibile");
        return { item_id: entry.item_id, wrapped_key: await vc.wrapKey(kp.publicKey, raw) };
      })
    );
    const updated = await api.post<Group>(`/api/groups/${group.id}/members/remove-batch`, {
      user_ids: userIds,
      new_public_key: await vc.exportPublicKey(kp.publicKey),
      member_wraps,
      item_wraps,
    });
    // Apply what changed instead of reloading the vault. A rotation re-wraps
    // keys; it does not change a single item key, so every decrypted title and
    // cached key stays valid — and a full reload here meant downloading the
    // whole vault and decrypting it again before the dialog would close, which
    // is what made removing someone from a large group feel endless. The
    // response already carries the new member list; the new group wraps are the
    // ones we just computed. The next poll reconciles with the server anyway.
    const rewrapped = new Map(item_wraps.map((w) => [w.item_id, w.wrapped_key]));
    set((st) => ({
      groups: st.groups.map((g) => (g.id === group.id ? updated : g)),
      groupPrivates: { ...st.groupPrivates, [group.id]: kp.privateKey },
      // The key just rotated: the freshly wrapped one from the response is what
      // this private key corresponds to now.
      groupWraps: { ...st.groupWraps, [group.id]: updated.my_wrapped_private_key ?? "" },
      items: st.items.map((i) => {
        const fresh = rewrapped.get(i.id);
        if (!fresh || !i.group_wraps.some((w) => w.group_id === group.id)) return i;
        return {
          ...i,
          group_wraps: i.group_wraps.map((w) =>
            w.group_id === group.id ? { ...w, wrapped_key: fresh } : w
          ),
        };
      }),
    }));
  },

  renameGroup: async (groupId, name) => {
    assertWritable(get());
    const updated = await api.patch<Group>(`/api/groups/${groupId}`, { name });
    set((st) => ({
      groups: st.groups.map((g) => (g.id === groupId ? updated : g)),
      // Every item this group owns is labelled with its name in the vault, and
      // that label is computed server-side. Carry the new one over here so the
      // badge changes with the group instead of waiting for the next reload.
      items: st.items.map((i) =>
        i.owner_group_id === groupId ? { ...i, owner_label: updated.name } : i
      ),
    }));
  },

  transferGroupOwnership: async (groupId, newOwnerUserId) => {
    assertWritable(get());
    const updated = await api.post<Group>(`/api/groups/${groupId}/transfer-ownership`, {
      new_owner_user_id: newOwnerUserId,
    });
    set((st) => ({ groups: st.groups.map((g) => (g.id === groupId ? updated : g)) }));
  },

  deleteGroup: async (groupId) => {
    assertWritable(get());
    await api.delete(`/api/groups/${groupId}`);
    set((st) => ({ groups: st.groups.filter((g) => g.id !== groupId) }));
    await get().loadAll();
  },

  fulfillPending: () => {
    // One run at a time: a load, the reconcile after it and the reload that may
    // follow each ask for one, and running them side by side redid the same
    // backlog two or three times over. A request arriving mid-run is folded
    // into one more pass, so pending rows queued meanwhile are not missed.
    if (fulfilling) {
      fulfillAgain = true;
      return fulfilling;
    }
    fulfilling = (async () => {
      let total = 0;
      do {
        fulfillAgain = false;
        total += await fulfillOnce(get());
      } while (fulfillAgain);
      return total;
    })().finally(() => {
      fulfilling = null;
    });
    return fulfilling;
  },
}));
