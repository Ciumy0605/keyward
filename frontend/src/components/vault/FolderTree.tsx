import { useMemo, useState } from "react";
import { ChevronRight, Folder, Home } from "lucide-react";
import type { VaultItem } from "../../api/types";

/** A folder as the picker sees it: real parent/child links, so branches can be
 * folded. `depth` and `path` are derived once the tree is assembled. */
export interface FolderNode {
  id: number;
  name: string;
  path: string;
  depth: number;
  children: FolderNode[];
}

export interface FolderTreeOptions {
  /** Include folders the user can only read. Off by default, since the move and
   * import pickers are choosing somewhere to WRITE; the offline picker is only
   * choosing what to keep a copy of, so read access is enough. */
  includeReadOnly?: boolean;
}

/** Build the pickable folder forest out of the flat vault list.
 *
 * Only folders the user can write to are pickable unless `includeReadOnly` says
 * otherwise, and `exclude` drops any that are off-limits for the caller (a move
 * target can't be inside what is moving). A folder whose parent got filtered out
 * still has to appear somewhere, so it attaches to its nearest surviving
 * ancestor — or to the top level. */
export function buildFolderTree(
  items: VaultItem[],
  metas: Record<number, { title?: string }>,
  exclude?: Set<number>,
  options?: FolderTreeOptions
): { roots: FolderNode[]; flat: FolderNode[] } {
  const usable = items.filter(
    (i) =>
      i.item_type === "folder" &&
      (options?.includeReadOnly || i.permission === "write") &&
      !exclude?.has(i.id)
  );
  const nodes = new Map<number, FolderNode>();
  for (const f of usable) {
    const name = metas[f.id]?.title ?? "?";
    nodes.set(f.id, { id: f.id, name, path: name, depth: 0, children: [] });
  }

  const parentOf = new Map(items.map((i) => [i.id, i.parent_id ?? null]));
  const visibleParent = (f: VaultItem): FolderNode | null => {
    let pid = f.parent_id ?? null;
    // Bounded walk: a corrupt parent chain must not spin forever.
    for (let hops = 0; pid != null && hops < 64; hops++) {
      const hit = nodes.get(pid);
      if (hit) return hit;
      pid = parentOf.get(pid) ?? null;
    }
    return null;
  };

  const roots: FolderNode[] = [];
  for (const f of usable) {
    const parent = visibleParent(f);
    if (parent) parent.children.push(nodes.get(f.id)!);
    else roots.push(nodes.get(f.id)!);
  }

  // Paths and depths can only be filled in once every child is attached.
  const flat: FolderNode[] = [];
  const walk = (list: FolderNode[], depth: number, prefix: string) => {
    list.sort((a, b) => a.name.localeCompare(b.name, "it"));
    for (const n of list) {
      n.depth = depth;
      n.path = prefix ? `${prefix} / ${n.name}` : n.name;
      flat.push(n);
      walk(n.children, depth + 1, n.path);
    }
  };
  walk(roots, 0, "");
  return { roots, flat };
}

/** Same hook, memoised — both callers want it recomputed on the same inputs. */
export function useFolderTree(
  items: VaultItem[],
  metas: Record<number, { title?: string }>,
  exclude?: Set<number>,
  options?: FolderTreeOptions
) {
  const includeReadOnly = options?.includeReadOnly ?? false;
  return useMemo(
    () => buildFolderTree(items, metas, exclude, { includeReadOnly }),
    [items, metas, exclude, includeReadOnly]
  );
}

/** Foldable folder picker shared by import and move.
 *
 * Branches start closed: a vault with a few nested levels used to render as
 * hundreds of rows with nothing to fold, which is unusable on a phone. Search
 * bypasses the tree entirely and lists full paths — while looking for a name,
 * the hierarchy is noise. */
export default function FolderTree({
  roots,
  flat,
  query = "",
  selectedId,
  onPick,
  isDisabled,
  showRoot = true,
  rootDisabled = false,
  size = "sm",
  emptyLabel = "Nessuna cartella disponibile.",
}: {
  roots: FolderNode[];
  flat: FolderNode[];
  /** When set, the tree is replaced by a flat list of matching full paths. */
  query?: string;
  /** `null` = vault root. `undefined` = nothing picked (no highlight). */
  selectedId?: number | null;
  onPick: (id: number | null, path: string) => void;
  isDisabled?: (id: number | null) => boolean;
  showRoot?: boolean;
  rootDisabled?: boolean;
  size?: "sm" | "md";
  emptyLabel?: string;
}) {
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const toggle = (id: number) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  const q = query.trim().toLowerCase();
  const matches = q ? flat.filter((n) => n.path.toLowerCase().includes(q)) : [];
  const pad = size === "md" ? "py-3" : "py-2";
  const icon = size === "md" ? 18 : 15;
  const text = size === "md" ? "text-sm" : "text-sm";

  const rowClass = (id: number | null) =>
    `flex items-stretch ${text} hover:bg-slate-50 dark:hover:bg-slate-800 ${
      selectedId === id ? "bg-accent-600/10 font-medium text-accent-600" : ""
    }`;

  if (q) {
    return (
      <ul>
        {matches.map((n) => (
          <li key={n.id}>
            <button
              type="button"
              className={`w-full ${rowClass(n.id)} disabled:opacity-40`}
              disabled={isDisabled?.(n.id)}
              onClick={() => onPick(n.id, n.path)}
              title={n.path}
            >
              <span className={`flex min-w-0 items-center gap-2 px-3 ${pad}`}>
                <Folder size={icon} className="shrink-0 text-amber-500" />
                <span className="truncate">{n.path}</span>
              </span>
            </button>
          </li>
        ))}
        {matches.length === 0 && (
          <li className={`px-3 ${pad} text-sm text-slate-400`}>Nessuna cartella trovata.</li>
        )}
      </ul>
    );
  }

  const renderRow = (n: FolderNode) => {
    const open = expanded.has(n.id);
    const hasKids = n.children.length > 0;
    return (
      <li key={n.id}>
        <div className={rowClass(n.id)}>
          {/* One rail per ancestor level: they line up at the same x on every
              row, so a child reads as inside its parent. */}
          {Array.from({ length: n.depth }).map((_, d) => (
            <span
              key={d}
              aria-hidden
              className="w-4 shrink-0 border-l border-slate-200 dark:border-slate-700"
            />
          ))}
          {hasKids ? (
            <button
              type="button"
              // Folding is its own control, so a destination that can't be
              // picked (already there, or off-limits) can still be opened.
              onClick={() => toggle(n.id)}
              aria-expanded={open}
              aria-label={open ? `Comprimi ${n.name}` : `Espandi ${n.name}`}
              className="flex w-8 shrink-0 items-center justify-center text-slate-400 hover:text-accent-600"
            >
              <ChevronRight
                size={15}
                className={`transition-transform duration-150 ${open ? "rotate-90" : ""}`}
              />
            </button>
          ) : (
            <span aria-hidden className="w-8 shrink-0" />
          )}
          <button
            type="button"
            className={`flex min-w-0 flex-1 items-center gap-2 pr-3 text-left ${pad} disabled:opacity-40`}
            disabled={isDisabled?.(n.id)}
            onClick={() => onPick(n.id, n.path)}
            title={n.path}
          >
            <Folder size={icon} className="shrink-0 text-amber-500" />
            <span className={`truncate ${n.depth === 0 ? "font-semibold" : ""}`}>{n.name}</span>
            {hasKids && !open && (
              <span className="shrink-0 text-xs font-normal text-slate-400">{n.children.length}</span>
            )}
          </button>
        </div>
        {hasKids && open && <ul>{n.children.map(renderRow)}</ul>}
      </li>
    );
  };

  return (
    <ul>
      {showRoot && (
        <li>
          <button
            type="button"
            className={`w-full ${rowClass(null)} disabled:opacity-40`}
            disabled={rootDisabled}
            onClick={() => onPick(null, "Radice del vault")}
          >
            <span className={`flex items-center gap-2 px-3 ${pad}`}>
              <Home size={icon} className="shrink-0 text-slate-400" />
              Radice del vault
            </span>
          </button>
        </li>
      )}
      {roots.map(renderRow)}
      {roots.length === 0 && (
        <li className={`px-3 ${pad} text-sm text-slate-400`}>{emptyLabel}</li>
      )}
    </ul>
  );
}
