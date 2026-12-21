import { useMemo, useRef, useState } from "react";
import { ChevronRight, Folder, Search, SlidersHorizontal, X } from "lucide-react";
import type { ItemType, VaultItem } from "../../api/types";
import type { HiddenMode, Section } from "../../store/filterStore";
import {
  countActive,
  SECTION_LABEL,
  TYPE_LABEL,
  useFilterStore,
} from "../../store/filterStore";
import { useVaultStore } from "../../store/vaultStore";
import { useShallow } from "zustand/react/shallow";
// Below `sm` the filter opens as the app's full-screen sheet instead of an
// anchored popover: a 300px panel on a phone gets clipped by the viewport, and
// its inner folder list would put a scroll area inside a scroll area.
import { DropMenu, Modal, useIsMobile } from "../ui";

const TYPES: ItemType[] = ["folder", "credential", "note", "file"];
const SECTIONS: Section[] = ["personal", "shared", "others"];
const HIDDEN_MODES: { value: HiddenMode; label: string }[] = [
  { value: "all", label: "Tutti" },
  { value: "visible", label: "Solo visibili" },
  { value: "hidden", label: "Solo nascosti" },
];

function Chip({
  label,
  active,
  onClick,
  title,
}: {
  label: string;
  active: boolean;
  onClick: () => void;
  /** Tooltip — the owner chips put the email here, since there is no room for
      a second line inside a chip and namesakes are indistinguishable without it. */
  title?: string;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      title={title}
      // Touch-sized by default, compact from `sm` up: on a phone a 26px chip is
      // a dart throw.
      className={`rounded-full border px-3 py-2 text-sm font-medium transition sm:px-2.5 sm:py-1 sm:text-xs ${
        active
          ? "border-accent-600 bg-accent-600/10 text-accent-600"
          : "border-slate-200 text-slate-500 hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-700/50"
      }`}
    >
      {label}
    </button>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="border-b border-slate-100 px-3 py-2.5 last:border-0 dark:border-slate-700">
      <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wide text-slate-400">
        {title}
      </p>
      {children}
    </div>
  );
}

/** Every owner present in the vault: a user's name, or a group's name for the
 * items a group owns. Built from what is actually there, so the list never
 * offers an owner with nothing behind it. */
function useOwnerOptions(): string[] {
  const items = useVaultStore((s) => s.items);
  return useMemo(() => {
    const set = new Set<string>();
    for (const i of items) if (i.owner_label) set.add(i.owner_label);
    return [...set].sort((a, b) => a.localeCompare(b));
  }, [items]);
}

/** Owner label → email(s), for the chip tooltips. The filter itself works on
 * labels, so a chip can't show a second line — but hovering it should still say
 * which account "Mario Rossi" is. Two namesakes share one chip (and one label):
 * the tooltip then lists both emails, which is also the only hint the chip
 * covers two people. Group names resolve to nothing and get no tooltip. */
function useOwnerEmails(): (label: string) => string | undefined {
  const users = useVaultStore((s) => s.users);
  return useMemo(() => {
    const byLabel = new Map<string, string[]>();
    for (const u of users) {
      const label = u.display_name || u.email;
      const list = byLabel.get(label) ?? [];
      list.push(u.email);
      byLabel.set(label, list);
    }
    return (label) => {
      const emails = byLabel.get(label);
      // A label that IS the email needs no tooltip repeating it.
      if (!emails || (emails.length === 1 && emails[0] === label)) return undefined;
      return emails.join(", ");
    };
  }, [users]);
}

interface FolderNode {
  id: number;
  title: string;
  /** Full path, used for searching and as the chip label. */
  label: string;
  children: FolderNode[];
}

/** The folder hierarchy, as a tree. A flat list of "Clienti / ACME / Milano"
 * strings is unreadable as soon as the vault has any depth — which is exactly
 * when a filter is worth having. */
function useFolderTree(): FolderNode[] {
  const { items, metas } = useVaultStore(useShallow((s) => ({ items: s.items, metas: s.metas })));
  return useMemo(() => {
    const folders = items.filter((i) => i.item_type === "folder" && metas[i.id]);
    const byId = new Map<number, FolderNode>();
    for (const f of folders) {
      byId.set(f.id, { id: f.id, title: metas[f.id]?.title ?? "…", label: "", children: [] });
    }
    const roots: FolderNode[] = [];
    for (const f of folders) {
      const node = byId.get(f.id)!;
      const parent = f.parent_id != null ? byId.get(f.parent_id) : undefined;
      if (parent) parent.children.push(node);
      else roots.push(node);
    }
    const walk = (nodes: FolderNode[], prefix: string) => {
      nodes.sort((a, b) => a.title.localeCompare(b.title));
      for (const n of nodes) {
        n.label = prefix ? `${prefix} / ${n.title}` : n.title;
        walk(n.children, n.label);
      }
    };
    walk(roots, "");
    return roots;
  }, [items, metas]);
}

/** Flat id → path map, for the chips outside the panel. */
function useFolderOptions(): { id: number; label: string }[] {
  const { items, metas } = useVaultStore(useShallow((s) => ({ items: s.items, metas: s.metas })));
  return useMemo(() => {
    const byId = new Map(items.map((i) => [i.id, i]));
    const title = (i: VaultItem) => metas[i.id]?.title ?? "...";
    const path = (i: VaultItem) => {
      const parts = [title(i)];
      let cur = i.parent_id != null ? byId.get(i.parent_id) : undefined;
      while (cur && parts.length < 20) {
        parts.unshift(title(cur));
        cur = cur.parent_id != null ? byId.get(cur.parent_id) : undefined;
      }
      return parts.join(" / ");
    };
    return items
      .filter((i) => i.item_type === "folder" && metas[i.id])
      .map((i) => ({ id: i.id, label: path(i) }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [items, metas]);
}

/** One folder row in the filter tree, plus its open branch. */
function FolderTreeNode({
  node,
  depth,
  picked,
  impliedByParent,
  expanded,
  onToggleExpand,
  onPick,
  visible,
  mobile,
}: {
  node: FolderNode;
  depth: number;
  picked: Set<number>;
  impliedByParent: boolean;
  expanded: Set<number>;
  onToggleExpand: (id: number) => void;
  onPick: (id: number) => void;
  visible: Set<number> | null;
  mobile: boolean;
}) {
  if (visible && !visible.has(node.id)) return null;
  const isPicked = picked.has(node.id);
  const open = expanded.has(node.id) || (visible != null && node.children.length > 0);
  const size = mobile ? 18 : 14;

  return (
    <div>
      <div
        className={`flex items-center gap-2 rounded ${mobile ? "py-2" : "py-1"} hover:bg-slate-50 dark:hover:bg-slate-700/50 ${
          impliedByParent ? "opacity-55" : ""
        }`}
        style={{ paddingLeft: depth * (mobile ? 16 : 12) }}
      >
        <button
          type="button"
          className={`shrink-0 rounded p-0.5 text-slate-400 ${node.children.length ? "" : "invisible"}`}
          onClick={() => onToggleExpand(node.id)}
          aria-label={open ? `Chiudi ${node.title}` : `Apri ${node.title}`}
          aria-expanded={node.children.length ? open : undefined}
        >
          <ChevronRight size={size} className={open ? "rotate-90" : ""} />
        </button>
        <label className={`flex min-w-0 flex-1 items-center gap-2 ${impliedByParent ? "" : "cursor-pointer"}`}>
          <input
            type="checkbox"
            className={`shrink-0 accent-accent-600 ${mobile ? "h-5 w-5" : "h-4 w-4"}`}
            // A child of a picked folder is already in scope: showing it ticked
            // and locked says "included because you took the parent" — ticking
            // it by hand would look like it did something, and it wouldn't.
            checked={isPicked || impliedByParent}
            disabled={impliedByParent}
            onChange={() => onPick(node.id)}
            title={impliedByParent ? "Inclusa: hai selezionato la cartella che la contiene" : undefined}
          />
          <Folder size={mobile ? 15 : 13} className="shrink-0 text-amber-500" />
          <span
            className={`truncate ${mobile ? "text-sm" : "text-xs"} ${isPicked ? "font-medium text-accent-600" : ""}`}
            title={node.label}
          >
            {node.title}
          </span>
        </label>
      </div>
      {open && node.children.length > 0 && (
        <div className="ml-[7px] border-l border-slate-200 dark:border-slate-700">
          {node.children.map((c) => (
            <FolderTreeNode
              key={c.id}
              node={c}
              depth={depth + 1}
              picked={picked}
              impliedByParent={impliedByParent || isPicked}
              expanded={expanded}
              onToggleExpand={onToggleExpand}
              onPick={onPick}
              visible={visible}
              mobile={mobile}
            />
          ))}
        </div>
      )}
    </div>
  );
}

/** The filter controls themselves — same in the popover and in the sheet. */
function PanelBody({ mobile }: { mobile: boolean }) {
  const [folderQuery, setFolderQuery] = useState("");
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const { filter, toggleFolder, toggleType, toggleSection, toggleOwner, setHidden, reset } =
    useFilterStore();
  const tree = useFolderTree();
  const owners = useOwnerOptions();
  const ownerEmails = useOwnerEmails();
  const active = countActive(filter);
  const picked = useMemo(() => new Set(filter.folderIds), [filter.folderIds]);

  // While searching, show only matches and the ancestors that lead to them —
  // a match five levels down is useless if the path to it is collapsed.
  const visible = useMemo(() => {
    const q = folderQuery.trim().toLowerCase();
    if (!q) return null;
    const keep = new Set<number>();
    const walk = (node: FolderNode, ancestors: number[]): boolean => {
      const hit = node.label.toLowerCase().includes(q) || picked.has(node.id);
      const childHit = node.children.map((c) => walk(c, [...ancestors, node.id])).some(Boolean);
      if (hit || childHit) {
        keep.add(node.id);
        for (const a of ancestors) keep.add(a);
      }
      return hit || childHit;
    };
    for (const r of tree) walk(r, []);
    return keep;
  }, [tree, folderQuery, picked]);

  const toggleExpand = (id: number) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <>
      <div className="flex items-center justify-between px-3 py-2">
        {!mobile && <span className="text-sm font-semibold">Filtri</span>}
        <button
          className="-my-1 ml-auto min-h-[40px] px-1 text-sm font-medium text-accent-600 hover:underline disabled:text-slate-400 disabled:no-underline sm:min-h-0 sm:text-xs"
          onClick={reset}
          disabled={active === 0}
        >
          Azzera tutto
        </button>
      </div>

      <Group title="Cartelle">
            <div className="relative mb-2">
              <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                className="input !pl-8 sm:!min-h-[36px] sm:!py-1 sm:!text-xs"
                placeholder="Cerca cartella..."
                value={folderQuery}
                onChange={(e) => setFolderQuery(e.target.value)}
                aria-label="Cerca cartella"
              />
            </div>
            {/* On the sheet the page itself scrolls: a nested scroll area here
                would fight the drag. */}
            <div className={mobile ? "" : "max-h-48 overflow-y-auto"}>
              {tree.length === 0 || (visible && visible.size === 0) ? (
                <p className="py-2 text-xs text-slate-400">Nessuna cartella.</p>
              ) : (
                tree.map((n) => (
                  <FolderTreeNode
                    key={n.id}
                    node={n}
                    depth={0}
                    picked={picked}
                    impliedByParent={false}
                    expanded={expanded}
                    onToggleExpand={toggleExpand}
                    onPick={toggleFolder}
                    visible={visible}
                    mobile={mobile}
                  />
                ))
              )}
            </div>
          </Group>

          <Group title="Tipo">
            <div className="flex flex-wrap gap-1.5">
              {TYPES.map((t) => (
                <Chip
                  key={t}
                  label={TYPE_LABEL[t]}
                  active={filter.types.includes(t)}
                  onClick={() => toggleType(t)}
                />
              ))}
            </div>
          </Group>

          <Group title="Sezione">
            <div className="flex flex-wrap gap-1.5">
              {SECTIONS.map((s) => (
                <Chip
                  key={s}
                  label={SECTION_LABEL[s]}
                  active={filter.sections.includes(s)}
                  onClick={() => toggleSection(s)}
                />
              ))}
            </div>
          </Group>

          {owners.length > 1 && (
            <Group title="Proprietario">
              <div className="flex flex-wrap gap-1.5">
                {owners.map((o) => (
                  <Chip
                    key={o}
                    label={o}
                    title={ownerEmails(o)}
                    active={filter.owners.includes(o)}
                    onClick={() => toggleOwner(o)}
                  />
                ))}
              </div>
            </Group>
          )}

      <Group title="Nascosti">
        <div className="flex flex-wrap gap-1.5">
          {HIDDEN_MODES.map((m) => (
            <Chip
              key={m.value}
              label={m.label}
              active={filter.hidden === m.value}
              onClick={() => setHidden(m.value)}
            />
          ))}
        </div>
      </Group>
    </>
  );
}

export function FilterButton() {
  const [open, setOpen] = useState(false);
  const btnRef = useRef<HTMLButtonElement>(null);
  const active = countActive(useFilterStore((s) => s.filter));
  const mobile = useIsMobile();

  return (
    <div className="relative">
      <button
        ref={btnRef}
        className={`btn-secondary !px-3 ${active > 0 ? "!bg-accent-600/10 !text-accent-600" : ""}`}
        onClick={() => setOpen(!open)}
        aria-label="Filtri"
        title="Filtra la vista"
      >
        <SlidersHorizontal size={18} />
        {active > 0 && (
          <span className="ml-1.5 rounded-full bg-accent-600 px-1.5 text-[10px] font-semibold text-white">
            {active}
          </span>
        )}
      </button>
      {open &&
        (mobile ? (
          <Modal title="Filtri" onClose={() => setOpen(false)}>
            <PanelBody mobile />
          </Modal>
        ) : (
          <DropMenu anchorRef={btnRef} onClose={() => setOpen(false)} width={300} estHeight={460}>
            <PanelBody mobile={false} />
          </DropMenu>
        ))}
    </div>
  );
}

function ActiveChip({
  label,
  title,
  onRemove,
}: {
  label: string;
  title: string;
  onRemove: () => void;
}) {
  return (
    <span
      className="flex items-center gap-1 rounded-full bg-accent-600/10 py-1 pl-2.5 pr-1 text-xs font-medium text-accent-600"
      title={title}
    >
      <span className="max-w-[12rem] truncate">{label}</span>
      {/* The ✕ is how a filter gets undone: it has to be thumb-sized on a phone
          (32px here), and can shrink back to a hairline target on a desktop. */}
      <button
        onClick={onRemove}
        className="rounded-full p-2.5 hover:bg-accent-600/20 sm:p-0.5"
        aria-label={`Rimuovi filtro ${label}`}
      >
        <X size={12} />
      </button>
    </span>
  );
}

/**
 * A persistent filter that isn't visible is a trap: the user comes back, an item
 * is missing and reads it as data loss. So the active filter has to show — but
 * one chip per VALUE turned that into six rows of chips on a phone, which buries
 * the vault it was meant to annotate.
 *
 * One chip per CATEGORY instead, so the row is capped at five however much is
 * filtered. A category holding a single value shows that value, because "IT" is
 * what you want to read; more than one collapses to a count, with the detail in
 * the tooltip and the real editing one tap away in the panel.
 */
export function FilterChips() {
  const {
    filter,
    setHidden,
    reset,
    clearFolders,
    clearTypes,
    clearSections,
    clearOwners,
  } = useFilterStore();
  const folders = useFolderOptions();
  if (countActive(filter) === 0) return null;
  const folderLabel = (id: number) => folders.find((f) => f.id === id)?.label ?? "Cartella";

  /** One value → name it. Several → count them, and list them in the tooltip. */
  const summary = (values: string[], one: string, many: string) =>
    values.length === 1
      ? { label: values[0], title: values[0] }
      : { label: `${values.length} ${many}`, title: values.join("\n") };

  const chips: { key: string; label: string; title: string; onRemove: () => void }[] = [];
  if (filter.folderIds.length > 0) {
    chips.push({
      key: "folders",
      ...summary(filter.folderIds.map(folderLabel), "cartella", "cartelle"),
      onRemove: clearFolders,
    });
  }
  if (filter.types.length > 0) {
    chips.push({
      key: "types",
      ...summary(filter.types.map((t) => TYPE_LABEL[t]), "tipo", "tipi"),
      onRemove: clearTypes,
    });
  }
  if (filter.sections.length > 0) {
    chips.push({
      key: "sections",
      ...summary(filter.sections.map((s) => SECTION_LABEL[s]), "sezione", "sezioni"),
      onRemove: clearSections,
    });
  }
  if (filter.owners.length > 0) {
    const s = summary(filter.owners, "proprietario", "proprietari");
    chips.push({
      key: "owners",
      label: filter.owners.length === 1 ? `Di ${s.label}` : s.label,
      title: s.title,
      onRemove: clearOwners,
    });
  }
  if (filter.hidden !== "all") {
    const label = filter.hidden === "hidden" ? "Solo nascosti" : "Solo visibili";
    chips.push({ key: "hidden", label, title: label, onRemove: () => setHidden("all") });
  }

  return (
    <div className="anim-fade mb-3 flex flex-wrap items-center gap-1.5">
      {chips.map((c) => (
        <ActiveChip key={c.key} label={c.label} title={c.title} onRemove={c.onRemove} />
      ))}
      <button className="px-1.5 text-xs font-medium text-slate-500 hover:underline" onClick={reset}>
        Azzera tutto
      </button>
    </div>
  );
}
