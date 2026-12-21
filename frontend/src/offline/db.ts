/**
 * Local, encrypted-at-rest vault snapshot for offline read-only access.
 *
 * WHAT IS STORED: exactly what the server sent — `meta_ciphertext`, wrapped
 * item-keys, and the *encrypted* private key blob. Nothing here is readable
 * without the master password, so the zero-knowledge property survives the
 * copy: the disk holds the same ciphertext the server holds, and the browser
 * still does all the decryption in memory.
 *
 * WHAT IS NEVER STORED: the decrypted private key, decrypted item-keys, and
 * decrypted metadata. Those live in memory (and, for the private key, in
 * sessionStorage for the length of a tab) exactly as they do online.
 *
 * THE RESIDUAL RISK, STATED PLAINLY: a stolen device now carries an offline
 * copy of the vault. The only barrier left is the master password through
 * PBKDF2-600k — with no server, there is no lockout and no rate limit to slow
 * a guessing attack. That is why this is opt-in, off by default, wiped on
 * logout (unless the user chose in Settings to keep it after logging out), on the
 * login of another account and on toggle-off, and why the snapshot expires
 * (see SNAPSHOT_TTL_MS).
 */
import type { Group, User, VaultItem } from "../api/types";
import type { OfflineSelection } from "./selection";

const DB_NAME = "keyward-offline";
const DB_VERSION = 1;
const STORE_SNAPSHOT = "snapshot";
const STORE_CONTENT = "content";
const SNAPSHOT_KEY = "vault";

/** Device-level preference. Not a secret, so localStorage is fine; the `vault_`
 * prefix matches the other keys this app owns. */
const ENABLED_KEY = "vault_offline_enabled";

/** Folders picked for offline, when the vault does not fit the budget whole. */
const FOLDERS_KEY = "vault_offline_folders";

/** Keep the copy when logging out, so it can still be opened from the login
 * page with no network. Chosen once in Settings → Accesso offline (off by
 * default), not asked at every logout. Device-level, like the switch above. */
const KEEP_ON_LOGOUT_KEY = "vault_offline_keep_on_logout";

/** Set by an explicit logout, cleared by the next login. Tells a start with no
 * network apart: the user who LEFT goes through the login page (and its "Apri
 * copia offline"), the user whose network merely dropped goes straight back to
 * the copy, as if nothing happened. */
const SIGNED_OUT_KEY = "vault_offline_signed_out";

export function isSignedOut(): boolean {
  try {
    return localStorage.getItem(SIGNED_OUT_KEY) === "1";
  } catch {
    return false;
  }
}

export function setSignedOut(on: boolean): void {
  try {
    if (on) localStorage.setItem(SIGNED_OUT_KEY, "1");
    else localStorage.removeItem(SIGNED_OUT_KEY);
  } catch {
    /* storage disabled: a start with no network then shows the login page */
  }
}

/** A snapshot older than this refuses to open and is wiped: an abandoned
 * laptop should not stay a readable vault forever. */
export const SNAPSHOT_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 giorni

/*
 * Ceiling for cached item content (note bodies + file bytes). Metadata for the
 * whole vault is cached unconditionally — it is small — but content is not:
 * cache past what the origin is allowed to keep and the browser evicts the
 * whole database, snapshot included. Newest items win the space.
 *
 * The ceiling is derived from the quota the browser actually grants, not from a
 * fixed number: that quota is a share of the disk (~60% on Chromium, ~10% on
 * Firefox), so the same constant is either wasteful on a workstation or too
 * generous on a nearly-full laptop.
 */

/** Share of the origin quota to spend on bodies. Half leaves room for the
 * metadata snapshot and for the quota to shrink as the disk fills, without
 * which a write fails and the browser may evict the database wholesale. */
const BUDGET_QUOTA_FRACTION = 0.5;

/** Hard ceiling however big the disk is. Past a few GB the download cost
 * outweighs the benefit, and Firefox caps an origin at 10 GiB regardless. */
const BUDGET_CAP_BYTES = 4 * 1024 * 1024 * 1024; // 4 GiB

/** Floor, and the value used when the browser reports no quota at all (older
 * Safari, private mode). Some embedded and incognito contexts report a quota of
 * a couple of GB whatever the disk holds, and half of that must not come out
 * BELOW what a fixed budget would have allowed. Sized so that, after the
 * per-character conversion, the floor is the 200 MB of ciphertext this cache
 * allowed when the ceiling was a constant. Yields to `quota` itself when the
 * quota is genuinely smaller — see `contentBudget`. */
const BUDGET_FLOOR_BYTES = 400 * 1024 * 1024; // 400 MB on disk = 200 MB of ciphertext

/** `OfflineContent.bytes` counts ciphertext CHARACTERS, not bytes on disk: a JS
 * string can cost two bytes per character once IndexedDB has stored it. Budget
 * in characters, so even the worst case fits the space we claimed. */
const BYTES_PER_CHAR = 2;

let budgetPromise: Promise<number> | null = null;

/**
 * Budget for cached bodies, in ciphertext characters — the unit
 * `OfflineContent.bytes` is measured in. Resolved once per session: the quota
 * moves with free disk space, but re-reading it mid-sync would make the budget
 * shift underneath the loop that is spending it.
 */
export function contentBudget(): Promise<number> {
  if (!budgetPromise) {
    budgetPromise = (async () => {
      let bytes = BUDGET_FLOOR_BYTES;
      try {
        const quota = (await navigator.storage?.estimate?.())?.quota;
        if (quota) {
          const share = Math.max(BUDGET_FLOOR_BYTES, Math.floor(quota * BUDGET_QUOTA_FRACTION));
          // The floor must never push the budget past the quota it is meant to
          // fit inside: on a tiny quota, 80% of it is the real ceiling.
          bytes = Math.min(BUDGET_CAP_BYTES, share, Math.floor(quota * 0.8));
        }
      } catch {
        /* no estimate available: the floor stands */
      }
      return Math.floor(bytes / BYTES_PER_CHAR);
    })();
  }
  return budgetPromise;
}

export interface OfflineSnapshot {
  savedAt: number;
  /** Whose vault this is. A different login on the same device must not open
   * the previous user's snapshot, and offline there is no /api/auth/me to ask —
   * so the identity has to travel with the data. */
  me: User;
  /** The password-wrapped private key, byte for byte as the server stores it. */
  encryptedPrivateKey: string;
  /** The account's PUBLIC key (SPKI base64), so an unlocked session restored
   * from sessionStorage can be checked against the identity it claims to be —
   * offline too, where /api/vault/keys/me is not there to ask. Optional: a
   * snapshot written before this field existed simply has nothing to check
   * against. */
  publicKey?: string;
  items: VaultItem[];
  groups: Group[];
  users: User[];
}

export interface OfflineContent {
  itemId: number;
  /** Item version the ciphertext belongs to, so a stale body is detectable. */
  version: number;
  ciphertext: string;
  bytes: number;
  savedAt: number;
}

export function isOfflineEnabled(): boolean {
  try {
    return localStorage.getItem(ENABLED_KEY) === "1";
  } catch {
    return false;
  }
}

export function setOfflineEnabled(on: boolean): void {
  try {
    if (on) localStorage.setItem(ENABLED_KEY, "1");
    else localStorage.removeItem(ENABLED_KEY);
  } catch {
    /* storage disabled (private mode): the feature simply stays off */
  }
}

export function isKeepOnLogout(): boolean {
  try {
    return localStorage.getItem(KEEP_ON_LOGOUT_KEY) === "1";
  } catch {
    return false;
  }
}

export function setKeepOnLogout(on: boolean): void {
  try {
    if (on) localStorage.setItem(KEEP_ON_LOGOUT_KEY, "1");
    else localStorage.removeItem(KEEP_ON_LOGOUT_KEY);
  } catch {
    /* storage disabled: logging out simply wipes the copy, as by default */
  }
}

/** Folder ids whose bodies this device keeps. Device-level like the switch
 * above: the same account on another machine has its own space to fit into. */
export function getOfflineFolders(): OfflineSelection {
  try {
    const raw = localStorage.getItem(FOLDERS_KEY);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return null;
    const ids = parsed.filter((n): n is number => typeof n === "number" && Number.isInteger(n));
    // An empty selection would mean "cache nothing", which no user asks for by
    // saving an empty picker; treat it as no selection at all.
    return ids.length > 0 ? ids : null;
  } catch {
    return null;
  }
}

export function setOfflineFolders(ids: OfflineSelection): void {
  try {
    if (ids && ids.length > 0) localStorage.setItem(FOLDERS_KEY, JSON.stringify(ids));
    else localStorage.removeItem(FOLDERS_KEY);
  } catch {
    /* storage disabled: the vault simply falls back to newest-first */
  }
}

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB non disponibile"));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_SNAPSHOT)) db.createObjectStore(STORE_SNAPSHOT);
      if (!db.objectStoreNames.contains(STORE_CONTENT)) {
        db.createObjectStore(STORE_CONTENT, { keyPath: "itemId" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("apertura IndexedDB fallita"));
  });
  // A failed open must not poison every later call.
  dbPromise.catch(() => {
    dbPromise = null;
  });
  return dbPromise;
}

function tx<T>(
  store: string,
  mode: IDBTransactionMode,
  run: (s: IDBObjectStore) => IDBRequest<T>
): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const t = db.transaction(store, mode);
        const req = run(t.objectStore(store));
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error ?? new Error("operazione IndexedDB fallita"));
      })
  );
}

/**
 * Ask the browser not to evict this database under storage pressure. Without
 * it the snapshot is "best effort" and can vanish precisely when the user is
 * offline and needs it.
 */
export async function requestPersistence(): Promise<boolean> {
  try {
    if (!navigator.storage?.persist) return false;
    if (await navigator.storage.persisted()) return true;
    return await navigator.storage.persist();
  } catch {
    return false;
  }
}

export async function putSnapshot(snapshot: OfflineSnapshot): Promise<void> {
  await tx(STORE_SNAPSHOT, "readwrite", (s) => s.put(snapshot, SNAPSHOT_KEY));
}

export async function getSnapshot(): Promise<OfflineSnapshot | null> {
  try {
    return (await tx<OfflineSnapshot | undefined>(STORE_SNAPSHOT, "readonly", (s) =>
      s.get(SNAPSHOT_KEY)
    )) ?? null;
  } catch {
    return null;
  }
}

export function isExpired(snapshot: OfflineSnapshot): boolean {
  return Date.now() - snapshot.savedAt > SNAPSHOT_TTL_MS;
}

export async function putContent(entry: OfflineContent): Promise<void> {
  await tx(STORE_CONTENT, "readwrite", (s) => s.put(entry));
}

export async function getContent(itemId: number): Promise<OfflineContent | null> {
  try {
    return (
      (await tx<OfflineContent | undefined>(STORE_CONTENT, "readonly", (s) => s.get(itemId))) ?? null
    );
  } catch {
    return null;
  }
}

export async function allContent(): Promise<OfflineContent[]> {
  try {
    return await tx<OfflineContent[]>(STORE_CONTENT, "readonly", (s) => s.getAll());
  } catch {
    return [];
  }
}

export async function deleteContent(itemId: number): Promise<void> {
  try {
    await tx(STORE_CONTENT, "readwrite", (s) => s.delete(itemId));
  } catch {
    /* nothing cached for this item */
  }
}

/** Drop cached bodies for items that no longer exist or are no longer readable. */
export async function pruneContent(keepIds: Set<number>): Promise<void> {
  for (const entry of await allContent()) {
    if (!keepIds.has(entry.itemId)) await deleteContent(entry.itemId);
  }
}

/**
 * Cache a body only if it still fits the budget. Opening an item online is the
 * cheapest moment to cache it, but that shortcut must not become a way around
 * the ceiling `syncContent` respects: blow the origin's quota and the browser
 * evicts the whole database, offline snapshot included. Replacing a body that
 * is already cached only has to pay the difference.
 */
export async function putContentWithinBudget(entry: OfflineContent): Promise<boolean> {
  const [contents, budget] = await Promise.all([allContent(), contentBudget()]);
  const used = contents.reduce((n, c) => n + c.bytes, 0);
  const previous = contents.find((c) => c.itemId === entry.itemId)?.bytes ?? 0;
  if (used - previous + entry.bytes > budget) return false;
  await putContent(entry);
  return true;
}

export interface OfflineUsage {
  itemCount: number;
  contentCount: number;
  contentBytes: number;
  savedAt: number | null;
  userId: number | null;
}

export async function usage(): Promise<OfflineUsage> {
  const [snapshot, contents] = await Promise.all([getSnapshot(), allContent()]);
  return {
    itemCount: snapshot?.items.length ?? 0,
    contentCount: contents.length,
    contentBytes: contents.reduce((n, c) => n + c.bytes, 0),
    savedAt: snapshot?.savedAt ?? null,
    userId: snapshot?.me.id ?? null,
  };
}

/**
 * The snapshot, if it is safe to use: present, within its TTL, and belonging to
 * `expectedUserId` when the caller knows who is logged in. Anything else is
 * wiped rather than shown — a stale or foreign snapshot is worse than none.
 */
export async function usableSnapshot(expectedUserId?: number): Promise<OfflineSnapshot | null> {
  const snapshot = await getSnapshot();
  if (!snapshot) return null;
  const foreign = expectedUserId != null && snapshot.me.id !== expectedUserId;
  if (isExpired(snapshot) || foreign) {
    // Expiry is only staleness, so the choice still stands. Another account is
    // different: those folder ids belong to a vault this user cannot see.
    if (foreign) setOfflineFolders(null);
    await wipe();
    return null;
  }
  return snapshot;
}

/** Remove the stored DATA. Called on toggle-off, on logout (unless the user
 * chose in Settings to keep the copy), and when a snapshot is found expired or belonging
 * to a different user — which a login of another account checks at once.
 *
 * Preferences are deliberately left alone — both the on/off switch and the
 * folder choice describe how this device wants to behave, not what it happens
 * to be holding. Logging out and back in must not silently turn a narrowed
 * selection back into "download the whole vault". */
export async function wipe(): Promise<void> {
  try {
    await tx(STORE_SNAPSHOT, "readwrite", (s) => s.clear());
    await tx(STORE_CONTENT, "readwrite", (s) => s.clear());
  } catch {
    /* nothing to wipe */
  }
}
