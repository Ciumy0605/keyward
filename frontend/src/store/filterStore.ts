import { create } from "zustand";
import type { ItemType, VaultItem } from "../api/types";

export type Section = "personal" | "shared" | "others";

export const SECTION_LABEL: Record<Section, string> = {
  personal: "Personali",
  shared: "Condivise",
  others: "Di altri utenti",
};

export const TYPE_LABEL: Record<ItemType, string> = {
  folder: "Cartelle",
  credential: "Credenziali",
  note: "Note",
  file: "File",
};

/**
 * Which of the three mutually exclusive buckets an item belongs to. "Condivise"
 * means team material: shared with a group (any group — a team share reads as
 * shared even if I'm not a member) or shared directly with me. A 1:1 share
 * between two other people is not team material and not mine: I only see it as
 * an admin, so it goes with the others.
 *  - personal: mine, not shared with anyone
 *  - shared:   mine and shared out, or group-shared, or shared with me
 *  - others:   everything else (not mine)
 * `shared` alone misses a group I'm not a member of, so check both.
 */
export function sectionOf(i: VaultItem): Section {
  const sharedWithAnyone = i.shared || i.shared_with_group;
  const reachesMe = i.shared_with_group || i.shared_with_me;
  if (i.is_owner) return sharedWithAnyone ? "shared" : "personal";
  return reachesMe ? "shared" : "others";
}
export type HiddenMode = "all" | "visible" | "hidden";

export interface VaultFilter {
  /** Folder ids to restrict the view to. Empty = no folder restriction. */
  folderIds: number[];
  /** Item types to keep. Empty = all types. */
  types: ItemType[];
  /** Sections to keep. Empty = all sections. */
  sections: Section[];
  /** Owner labels to keep (a user's display name or a group's name). Matching by
   * label, not by id, is what lets one entry cover "owned by user X" and "owned
   * by group X" without the client resolving ownership itself. */
  owners: string[];
  hidden: HiddenMode;
}

const EMPTY: VaultFilter = { folderIds: [], types: [], sections: [], owners: [], hidden: "all" };

/**
 * The filter is per user and outlives the browser: it stays until it is removed
 * explicitly. Keyed by user id because two people sharing a machine must never
 * inherit each other's view — and folder ids mean nothing across accounts.
 * Nothing here is secret: ids and labels the user picked, no vault content.
 */
const keyFor = (userId: number) => `vault_filter_u${userId}`;

function load(userId: number): VaultFilter {
  try {
    const raw = localStorage.getItem(keyFor(userId));
    if (!raw) return EMPTY;
    const p = JSON.parse(raw);
    return {
      folderIds: Array.isArray(p.folderIds) ? p.folderIds.filter((x: unknown) => typeof x === "number") : [],
      types: Array.isArray(p.types) ? p.types : [],
      sections: Array.isArray(p.sections) ? p.sections : [],
      owners: Array.isArray(p.owners) ? p.owners.filter((x: unknown) => typeof x === "string") : [],
      hidden: p.hidden === "visible" || p.hidden === "hidden" ? p.hidden : "all",
    };
  } catch {
    return EMPTY;
  }
}

function save(userId: number | null, f: VaultFilter) {
  if (userId == null) return;
  try {
    if (countActive(f) === 0) localStorage.removeItem(keyFor(userId));
    else localStorage.setItem(keyFor(userId), JSON.stringify(f));
  } catch {
    /* private mode / quota: the filter just won't survive the reload */
  }
}

export function countActive(f: VaultFilter): number {
  return (
    (f.folderIds.length > 0 ? 1 : 0) +
    (f.types.length > 0 ? 1 : 0) +
    (f.sections.length > 0 ? 1 : 0) +
    (f.owners.length > 0 ? 1 : 0) +
    (f.hidden !== "all" ? 1 : 0)
  );
}

/**
 * Excluding folders from the type filter would make the matching items
 * unreachable — you can't open a folder that is no longer listed. So that case
 * flattens the vault into a single list, exactly like a search does.
 */
export function isFlat(f: VaultFilter): boolean {
  return f.types.length > 0 && !f.types.includes("folder");
}

/**
 * Does an item survive the filter? `folderScope` is the set of ids allowed by
 * the folder filter (the chosen folders plus their whole subtree), or null when
 * no folder filter is active.
 */
export function matchesFilter(
  i: VaultItem,
  f: VaultFilter,
  folderScope: Set<number> | null
): boolean {
  if (folderScope && !folderScope.has(i.id)) return false;
  if (f.types.length > 0 && !f.types.includes(i.item_type)) return false;
  if (f.sections.length > 0 && !f.sections.includes(sectionOf(i))) return false;
  if (f.owners.length > 0 && !(i.owner_label && f.owners.includes(i.owner_label))) return false;
  if (f.hidden === "visible" && i.hidden) return false;
  if (f.hidden === "hidden" && !i.hidden) return false;
  return true;
}

interface FilterState {
  filter: VaultFilter;
  /** Whose filter is currently in memory. */
  userId: number | null;
  /** Load this user's saved filter. Idempotent: no-op if already theirs. */
  hydrate: (userId: number | null) => void;
  /** Drop the in-memory filter on logout — the saved one stays for next time. */
  forget: () => void;
  toggleFolder: (id: number) => void;
  toggleType: (t: ItemType) => void;
  toggleSection: (s: Section) => void;
  toggleOwner: (label: string) => void;
  setHidden: (h: HiddenMode) => void;
  /** Drop a whole category at once — what the summary chips remove. */
  clearFolders: () => void;
  clearTypes: () => void;
  clearSections: () => void;
  clearOwners: () => void;
  /** Drop folder ids that no longer exist (deleted or no longer accessible). */
  prune: (existing: Set<number>) => void;
  reset: () => void;
}

function toggle<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

export const useFilterStore = create<FilterState>((set, get) => {
  const update = (patch: Partial<VaultFilter>) => {
    const next = { ...get().filter, ...patch };
    save(get().userId, next);
    set({ filter: next });
  };
  return {
    filter: EMPTY,
    userId: null,
    hydrate: (userId) => {
      if (userId === get().userId) return;
      set({ userId, filter: userId == null ? EMPTY : load(userId) });
    },
    forget: () => set({ userId: null, filter: EMPTY }),
    toggleFolder: (id) => update({ folderIds: toggle(get().filter.folderIds, id) }),
    toggleType: (t) => update({ types: toggle(get().filter.types, t) }),
    toggleSection: (s) => update({ sections: toggle(get().filter.sections, s) }),
    toggleOwner: (label) => update({ owners: toggle(get().filter.owners, label) }),
    setHidden: (hidden) => update({ hidden }),
    clearFolders: () => update({ folderIds: [] }),
    clearTypes: () => update({ types: [] }),
    clearSections: () => update({ sections: [] }),
    clearOwners: () => update({ owners: [] }),
    prune: (existing) => {
      const kept = get().filter.folderIds.filter((id) => existing.has(id));
      if (kept.length !== get().filter.folderIds.length) update({ folderIds: kept });
    },
    reset: () => {
      save(get().userId, EMPTY);
      set({ filter: EMPTY });
    },
  };
});
