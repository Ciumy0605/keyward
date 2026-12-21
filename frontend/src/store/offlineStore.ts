import { create } from "zustand";
import { api } from "../api/client";
import type { Group, User, VaultItem } from "../api/types";
import * as db from "../offline/db";
import { eligibleItems, type OfflineSelection } from "../offline/selection";

/**
 * Offline read-only access: opt-in, per DEVICE (the cache is local, so tying it
 * to the account would promise something this store cannot deliver on another
 * machine).
 *
 * While enabled, every successful vault load rewrites the local snapshot, so
 * the offline copy tracks the live vault until the switch is turned off. Turning
 * it off wipes immediately.
 *
 * This module deliberately does NOT import the vault store: the vault store
 * imports this one. Everything it needs (the item list, the encrypted private
 * key) is passed in, which keeps the dependency one-directional.
 */

/** Content sync is a burst of downloads; it must not restart on every poll. */
const CONTENT_SYNC_MIN_MS = 5 * 60 * 1000;

/** Bodies fetched at once. The cost of this sync is one round trip per item,
 * so it is latency-bound rather than bandwidth-bound; a few in flight cuts it
 * proportionally, while staying gentle enough for a single-core App Service. */
const CONTENT_SYNC_CONCURRENCY = 5;
let lastContentSyncAt = 0;

export interface OfflineState {
  enabled: boolean;
  /** Browser connectivity. Not proof the API is reachable — a failed request
   * is what actually flips `usingSnapshot`. */
  online: boolean;
  /** True when the UI is showing the local snapshot instead of live data. */
  usingSnapshot: boolean;
  savedAt: number | null;
  itemCount: number;
  contentCount: number;
  contentBytes: number;
  /** Ceiling for cached bodies, in the same unit as `contentBytes`. Read from
   * the browser's storage quota, so it is only known after `refreshStats`. */
  budgetBytes: number;
  /** Folders whose bodies this device keeps, or `null` for no restriction.
   * Set by the user when the whole vault does not fit the budget. */
  folders: OfflineSelection;
  /** Items the last sync had to leave out for lack of space, and what they
   * would have taken. Dropping bodies is unavoidable once the budget is full;
   * doing it without saying so is not, since the item stays in the list and
   * only reveals itself as empty offline, with no network to fall back on. */
  excludedCount: number;
  excludedBytes: number;
  syncing: boolean;
  /** Progress of the content download, for the settings card. */
  progress: { done: number; total: number } | null;

  setOnline: (online: boolean) => void;
  /** Replace the folder selection. `null` drops the restriction. Bodies that
   * fall outside the new selection go on the next content sync. */
  setFolders: (folders: OfflineSelection) => void;
  setUsingSnapshot: (using: boolean) => void;
  refreshStats: () => Promise<void>;
  enable: () => Promise<void>;
  disable: () => Promise<void>;
  /** Rewrite the metadata snapshot. Cheap; called after every vault load. */
  saveSnapshot: (payload: {
    me: User;
    encryptedPrivateKey: string;
    publicKey?: string;
    items: VaultItem[];
    groups: Group[];
    users: User[];
  }) => Promise<void>;
  /** Download item bodies (note text, file bytes) up to the budget. */
  syncContent: (items: VaultItem[], force?: boolean) => Promise<void>;
}

export const useOfflineStore = create<OfflineState>((set, get) => ({
  enabled: db.isOfflineEnabled(),
  online: typeof navigator === "undefined" ? true : navigator.onLine,
  usingSnapshot: false,
  savedAt: null,
  itemCount: 0,
  contentCount: 0,
  contentBytes: 0,
  budgetBytes: 0,
  folders: db.getOfflineFolders(),
  excludedCount: 0,
  excludedBytes: 0,
  syncing: false,
  progress: null,

  setOnline: (online) => set({ online }),
  setFolders: (folders) => {
    db.setOfflineFolders(folders);
    // A narrower selection has to take effect now, not in five minutes.
    lastContentSyncAt = 0;
    set({ folders });
  },
  setUsingSnapshot: (usingSnapshot) => set({ usingSnapshot }),

  refreshStats: async () => {
    const [u, budgetBytes] = await Promise.all([db.usage(), db.contentBudget()]);
    set({
      savedAt: u.savedAt,
      itemCount: u.itemCount,
      contentCount: u.contentCount,
      contentBytes: u.contentBytes,
      budgetBytes,
    });
  },

  enable: async () => {
    db.setOfflineEnabled(true);
    set({ enabled: true });
    // Ask for durable storage, otherwise the browser may evict the snapshot
    // exactly when it is needed.
    await db.requestPersistence();
  },

  disable: async () => {
    db.setOfflineEnabled(false);
    // Turning the feature off is the one place the choice is genuinely spent:
    // a later re-enable should start from the whole vault again. `wipe` no
    // longer does this, so that logging out keeps the selection.
    db.setOfflineFolders(null);
    // Same for "keep after logout": switching offline on again asks afresh.
    db.setKeepOnLogout(false);
    lastContentSyncAt = 0;
    await db.wipe();
    set({
      enabled: false,
      usingSnapshot: false,
      savedAt: null,
      itemCount: 0,
      contentCount: 0,
      contentBytes: 0,
      folders: null,
      excludedCount: 0,
      excludedBytes: 0,
      progress: null,
    });
  },

  saveSnapshot: async ({ me, encryptedPrivateKey, publicKey, items, groups, users }) => {
    if (!get().enabled) return;
    try {
      await db.putSnapshot({
        savedAt: Date.now(), me, encryptedPrivateKey, publicKey, items, groups, users,
      });
      await get().refreshStats();
    } catch {
      /* quota or private mode: offline stays best-effort, the app keeps working */
    }
  },

  syncContent: async (items, force = false) => {
    const s = get();
    if (!s.enabled || !s.online || s.syncing) return;
    if (!force && Date.now() - lastContentSyncAt < CONTENT_SYNC_MIN_MS) return;
    lastContentSyncAt = Date.now();

    // The selection decides WHAT may be cached; the budget decides how much of
    // it fits. Newest first, so when the budget runs out the space goes to what
    // people are most likely to reach for.
    const candidates = eligibleItems(items, s.folders)
      .filter((i) => i.has_content)
      .sort((a, b) => (a.updated_at < b.updated_at ? 1 : -1));
    const cached = new Map((await db.allContent()).map((c) => [c.itemId, c]));
    // Read once: re-reading mid-loop would move the ceiling while it is spent.
    const budget = await db.contentBudget();

    let used = 0;
    let excludedCount = 0;
    let excludedBytes = 0;
    const keep = new Set<number>();
    const excluded = (bytes: number) => {
      excludedCount++;
      excludedBytes += bytes;
    };

    // Pass one: decide what fits. Pure arithmetic, so it stays sequential —
    // it is what makes "newest first" exact. Workers racing on a shared total
    // would let several bodies each pass the same check and overshoot.
    // `content_size` is the server's own length for the ciphertext about to be
    // fetched, so it can be reserved before spending any bandwidth.
    const toFetch: VaultItem[] = [];
    for (const item of candidates) {
      const hit = cached.get(item.id);
      if (hit && hit.version === item.version) {
        // Already cached at this version: keep it if it still fits.
        if (used + hit.bytes <= budget) {
          used += hit.bytes;
          keep.add(item.id);
        } else {
          excluded(hit.bytes);
        }
        continue;
      }
      if (used + item.content_size > budget) {
        excluded(item.content_size);
        continue;
      }
      used += item.content_size; // reserved until the body arrives
      toFetch.push(item);
    }

    // Pass two: fetch. One body per request, so a vault of a few hundred used
    // to cost that many round trips end to end; a handful at a time turns the
    // latency into a divisor without hammering the server.
    set({ syncing: true, progress: { done: 0, total: toFetch.length } });
    let next = 0;
    let done = 0;
    const worker = async () => {
      for (;;) {
        const item = toFetch[next++];
        if (!item) return;
        try {
          const resp = await api.get<{ content_ciphertext: string | null }>(
            `/api/vault/items/${item.id}/content`
          );
          const ciphertext = resp.content_ciphertext;
          if (!ciphertext) {
            used -= item.content_size;
          } else {
            const bytes = ciphertext.length;
            // The reservation used the size reported when the item was listed.
            // Store it only if the body, at its real size, still fits.
            if (used - item.content_size + bytes <= budget) {
              used += bytes - item.content_size;
              await db.putContent({
                itemId: item.id,
                version: item.version,
                ciphertext,
                bytes,
                savedAt: Date.now(),
              });
              keep.add(item.id);
            } else {
              used -= item.content_size;
              excluded(bytes);
            }
          }
        } catch {
          // One body failing must not sink the whole sync, and a failure is a
          // failure — not something the budget turned away.
          used -= item.content_size;
        }
        set({ progress: { done: ++done, total: toFetch.length } });
      }
    };

    try {
      await Promise.all(
        Array.from({ length: Math.min(CONTENT_SYNC_CONCURRENCY, toFetch.length) }, worker)
      );
      // Drop bodies for items that vanished, lost their key, or fell out of budget.
      await db.pruneContent(keep);
      set({ excludedCount, excludedBytes });
    } finally {
      set({ syncing: false, progress: null });
      await get().refreshStats();
    }
  },
}));

/** Wire browser connectivity events once, from the app root. */
export function initOfflineWatchers(): void {
  if (typeof window === "undefined") return;
  const set = (online: boolean) => useOfflineStore.getState().setOnline(online);
  window.addEventListener("online", () => set(true));
  window.addEventListener("offline", () => set(false));
  useOfflineStore.getState().refreshStats().catch(() => undefined);
}
