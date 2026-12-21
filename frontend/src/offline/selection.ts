/**
 * Which folders the offline copy is allowed to hold bodies for.
 *
 * The cache budget is finite (see `contentBudget` in ./db), so a vault whose
 * attachments outgrow it has to leave something behind. Doing that silently —
 * newest wins, the rest quietly evicted — is the wrong answer for a password
 * manager: the file you took offline on purpose is exactly the one you notice
 * missing. When the vault does not fit, the user picks the folders that do.
 *
 * Metadata is never affected. The whole vault stays listable offline; only the
 * bodies (note text, file bytes) follow the selection.
 */
import type { VaultItem } from "../api/types";

/** Stands for the vault root in a selection: items sitting outside every
 * folder. Real item ids are positive, so 0 cannot collide with one. */
export const ROOT_FOLDER_ID = 0;

/** Folder ids whose subtrees stay offline. `null` means no restriction — cache
 * whatever fits, which is what a vault smaller than the budget wants. */
export type OfflineSelection = number[] | null;

/** A corrupt parent chain must not spin forever. Mirrors the bound the folder
 * tree walks with. */
const MAX_DEPTH = 64;

function parentMap(items: VaultItem[]): Map<number, number | null> {
  return new Map(items.map((i) => [i.id, i.parent_id ?? null]));
}

/** Ciphertext characters every body in the vault would take — the same unit
 * `contentBudget` returns, so the two compare directly. */
export function totalContentBytes(items: VaultItem[]): number {
  return items.reduce((n, i) => (i.has_content ? n + i.content_size : n), 0);
}

/**
 * Bytes each folder holds across its whole subtree, keyed by folder id, with
 * `ROOT_FOLDER_ID` covering the loose items at the vault root. A body inside
 * nested folders counts towards every ancestor, which is what the picker shows:
 * tick a parent and you take everything under it.
 */
export function contentByFolder(items: VaultItem[]): Map<number, number> {
  const parentOf = parentMap(items);
  const totals = new Map<number, number>();
  const add = (id: number, n: number) => totals.set(id, (totals.get(id) ?? 0) + n);

  for (const item of items) {
    if (!item.has_content || item.content_size <= 0) continue;
    let pid = item.parent_id ?? null;
    if (pid == null) {
      add(ROOT_FOLDER_ID, item.content_size);
      continue;
    }
    for (let hops = 0; pid != null && hops < MAX_DEPTH; hops++) {
      add(pid, item.content_size);
      pid = parentOf.get(pid) ?? null;
    }
  }
  return totals;
}

/** Whether `item`'s body may be cached: it sits under a selected folder, or at
 * the root with the root selected. */
export function isEligible(
  item: VaultItem,
  selected: Set<number>,
  parentOf: Map<number, number | null>
): boolean {
  let pid = item.parent_id ?? null;
  if (pid == null) return selected.has(ROOT_FOLDER_ID);
  for (let hops = 0; pid != null && hops < MAX_DEPTH; hops++) {
    if (selected.has(pid)) return true;
    pid = parentOf.get(pid) ?? null;
  }
  return false;
}

/** The items whose bodies the selection allows. A `null` selection allows all. */
export function eligibleItems(items: VaultItem[], selection: OfflineSelection): VaultItem[] {
  if (selection == null) return items;
  const selected = new Set(selection);
  const parentOf = parentMap(items);
  return items.filter((i) => isEligible(i, selected, parentOf));
}

/**
 * Bytes a selection would actually spend. Summing the per-folder totals would
 * double-count a selected folder nested inside another, so this counts each
 * eligible body once instead.
 */
export function selectedContentBytes(items: VaultItem[], selection: OfflineSelection): number {
  return totalContentBytes(eligibleItems(items, selection));
}

/**
 * Folder ids that need no tick of their own because an ancestor already carries
 * one. The picker shows these as included but locked: unticking them would
 * promise something the parent's tick overrides.
 */
export function coveredByAncestor(items: VaultItem[], selection: OfflineSelection): Set<number> {
  const covered = new Set<number>();
  if (selection == null) return covered;
  const selected = new Set(selection);
  const parentOf = parentMap(items);
  for (const item of items) {
    if (item.item_type !== "folder") continue;
    let pid = item.parent_id ?? null;
    for (let hops = 0; pid != null && hops < MAX_DEPTH; hops++) {
      if (selected.has(pid)) {
        covered.add(item.id);
        break;
      }
      pid = parentOf.get(pid) ?? null;
    }
  }
  return covered;
}
