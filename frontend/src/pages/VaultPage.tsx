import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronRight,
  CornerDownRight,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Folder,
  FolderPlus,
  KeyRound,
  Lock,
  MonitorUp,
  MoreVertical,
  Paperclip,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Share2,
  StickyNote,
  TextCursorInput,
  Trash2,
  TriangleAlert,
  UserCog,
  FolderInput,
  CheckSquare,
  Eye,
  EyeOff,
  User,
  X,
} from "lucide-react";
import type { VaultItem } from "../api/types";
import { useAuthStore } from "../store/authStore";
import { useVaultStore } from "../store/vaultStore";
import { useShallow } from "zustand/react/shallow";
import { useReauthStore } from "../store/reauthStore";
import { toast } from "../store/toastStore";
import { countActive, isFlat, matchesFilter, sectionOf, useFilterStore } from "../store/filterStore";
import { useDropStore } from "../store/dropStore";
import {
  ConfirmDialog,
  DropMenu,
  HiddenToggle,
  Modal,
  SkeletonList,
  Spinner,
  useIsMobile,
  VirtualList,
} from "../components/ui";
import { FilterButton, FilterChips } from "../components/vault/FilterPanel";
import { runExportCredential, runExportFolder, runExportZip } from "../utils/exportRun";
import { downloadBytes, noteDownloadName } from "../utils/files";
import { credentialLink, downloadRdpFile, openRdpSession, openWebLink } from "../utils/credentialLinks";
import { useEmailLookup } from "../utils/people";
import CredentialDialog from "../components/vault/CredentialDialog";
import NoteDialog from "../components/vault/NoteDialog";
import { FilePreviewDialog, FileUploadDialog } from "../components/vault/FileDialogs";
import ShareDialog from "../components/vault/ShareDialog";
import OwnerDialog from "../components/vault/OwnerDialog";
import MoveDialog from "../components/vault/MoveDialog";
import RenameDialog from "../components/vault/RenameDialog";

type DialogState =
  | { kind: "none" }
  | { kind: "new-credential" }
  | { kind: "new-note" }
  | { kind: "new-file"; files?: File[] }
  | { kind: "new-folder" }
  | { kind: "edit"; item: VaultItem }
  | { kind: "share"; item: VaultItem }
  | { kind: "owner"; item: VaultItem }
  | { kind: "move"; items: VaultItem[] }
  | { kind: "rename"; item: VaultItem }
  | { kind: "unhide"; item: VaultItem }
  | { kind: "hide"; item: VaultItem }
  | { kind: "delete"; items: VaultItem[] };

const nElementi = (n: number) => (n === 1 ? "1 elemento" : `${n} elementi`);

/** One line of the flattened tree: the item plus how deep it sits. */
type TreeRow = { item: VaultItem; depth: number };

// Past this depth the indent stops growing, otherwise deep names get crushed
// against the right edge — the path line takes over from there.
const MAX_INDENT_DEPTH = 6;
const MAX_INDENT_DEPTH_MOBILE = 4;

const typeIcon = {
  folder: { icon: Folder, class: "text-amber-500" },
  credential: { icon: KeyRound, class: "text-accent-600" },
  note: { icon: StickyNote, class: "text-sky-500" },
  file: { icon: Paperclip, class: "text-violet-500" },
} as const;

export default function VaultPage() {
  // The vault gate lives in App's Protected wrapper now: it guards every page.
  return <VaultContent />;
}

function VaultContent() {
  // Only what this page draws: subscribed to the whole store it re-rendered —
  // sections, rows, the 2000-row tree — on every write, like each item key
  // cached when an item is opened or copied.
  const { items, metas, loading, preparing, awaitingCount, stuckIds, lostIds, setItemHidden, loadAll, getContent, descendantsOf, deleteItems } =
    useVaultStore(
      useShallow((s) => ({
        items: s.items, metas: s.metas, loading: s.loading, preparing: s.preparing,
        awaitingCount: s.awaitingCount, stuckIds: s.stuckIds, lostIds: s.lostIds,
        setItemHidden: s.setItemHidden, loadAll: s.loadAll, getContent: s.getContent,
        descendantsOf: s.descendantsOf, deleteItems: s.deleteItems,
      }))
    );
  const offline = useVaultStore((s) => s.offline);
  const myId = useAuthStore((s) => s.user?.id ?? null);
  // An admin's undelivered keys get the super-admin emailed after a while
  // (app/admin_waiting.py) — unless they ARE the super-admin.
  const notifiesSuperadmin = useAuthStore((s) => s.user?.role === "admin" && !s.user?.is_superadmin);
  // Load this user's saved filter before the first paint: hydrating in an effect
  // would flash one frame of unfiltered vault.
  useState(() => useFilterStore.getState().hydrate(myId));
  useEffect(() => useFilterStore.getState().hydrate(myId), [myId]);
  const filter = useFilterStore((s) => s.filter);
  const pruneFilter = useFilterStore((s) => s.prune);
  const mobile = useIsMobile();
  const [refreshing, setRefreshing] = useState(false);
  // Full-screen busy overlay for the row/bulk actions that have no dialog of
  // their own to host a spinner: decrypting a large file for download, or
  // building an export ZIP over a big subtree. Empty string = idle. Kept below
  // the modal layer (z-40) so a reauth prompt still shows on top.
  const [busyMsg, setBusyMsg] = useState("");
  const withBusy = async (msg: string, fn: () => Promise<unknown>) => {
    setBusyMsg(msg);
    try {
      await fn();
    } finally {
      setBusyMsg("");
    }
  };
  const [lostOpen, setLostOpen] = useState(false);
  const [folderId, setFolderId] = useState<number | null>(null);
  const [query, setQuery] = useState("");
  const [dialog, setDialog] = useState<DialogState>({ kind: "none" });
  const [menuFor, setMenuFor] = useState<number | null>(null);
  const [selectMode, setSelectMode] = useState(false);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [newMenuOpen, setNewMenuOpen] = useState(false);
  // Which folders are open in the tree. Kept in memory on purpose: it is a
  // reading position, not a setting — losing it on reload costs one click.
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const newBtnRef = useRef<HTMLButtonElement>(null);

  const currentFolder = folderId != null ? items.find((i) => i.id === folderId) : null;

  const idSet = useMemo(() => new Set(items.map((i) => i.id)), [items]);
  const byId = useMemo(() => new Map(items.map((i) => [i.id, i])), [items]);
  // Search text of every item, lowercased once per metadata change instead of
  // five fields × every item on every keystroke. NUL keeps a match from
  // spanning two fields, as when they were tested one by one.
  const haystack = useMemo(() => {
    const map = new Map<number, string>();
    for (const [id, m] of Object.entries(metas)) {
      map.set(
        Number(id),
        [m.title, m.username, m.url, m.notes, m.filename].filter(Boolean).join("\u0000").toLowerCase()
      );
    }
    return map;
  }, [metas]);

  // A folder that was filtered on and then deleted (or that stopped being
  // shared with us) would keep the view empty forever with no way to see why.
  useEffect(() => {
    if (!loading && items.length > 0) pruneFilter(idSet);
  }, [idSet, loading, items.length, pruneFilter]);

  // Ids allowed by the folder filter: the chosen folders plus their subtree.
  const folderScope = useMemo(() => {
    if (filter.folderIds.length === 0) return null;
    const scope = new Set<number>();
    for (const id of filter.folderIds) {
      scope.add(id);
      for (const d of descendantsOf(id)) scope.add(d.id);
    }
    return scope;
  }, [filter.folderIds, descendantsOf, items]);

  // The folders picked in the filter become the roots of the view. Without this
  // a folder chosen deep in the tree (say Clienti / ACME) shows nothing:
  // it lives under a parent the filter excluded, so the root listing — which
  // only shows children of the root — never reaches it, and you had to select
  // the parent chain by hand to see it at all.
  // A selection nested inside another selection is NOT a root: it stays where
  // it belongs, under the parent you also picked.
  const filterRoots = useMemo(() => {
    if (filter.folderIds.length === 0) return null;
    const picked = new Set(filter.folderIds);
    const underAnotherPick = (start: VaultItem) => {
      let cur = start.parent_id != null ? byId.get(start.parent_id) : undefined;
      const seen = new Set<number>();
      while (cur && !seen.has(cur.id)) {
        if (picked.has(cur.id)) return true;
        seen.add(cur.id);
        cur = cur.parent_id != null ? byId.get(cur.parent_id) : undefined;
      }
      return false;
    };
    const roots = new Set<number>();
    for (const id of filter.folderIds) {
      const it = byId.get(id);
      if (it && !underAnotherPick(it)) roots.add(id);
    }
    return roots;
  }, [filter.folderIds, byId]);

  const breadcrumb = useMemo(() => {
    const path: VaultItem[] = [];
    let cur = currentFolder;
    while (cur) {
      path.unshift(cur);
      // Stop at a folder the filter re-rooted: a crumb above it would lead to a
      // listing the filter has emptied.
      if (filterRoots?.has(cur.id)) break;
      cur = cur.parent_id != null ? byId.get(cur.parent_id) : undefined;
      if (path.length > 20) break;
    }
    return path;
  }, [currentFolder, byId, filterRoots]);

  // Revoked, hidden or deleted by someone else while open: an empty "folder"
  // or a dialog still showing data we no longer have access to. Leave for the
  // nearest folder still in the listing (or the root), close the dialog.
  const ancestry = useRef<number[]>([]);
  useEffect(() => {
    if (currentFolder) ancestry.current = breadcrumb.map((f) => f.id);
  }, [currentFolder, breadcrumb]);
  useEffect(() => {
    if (loading || folderId == null || byId.has(folderId)) return;
    setFolderId([...ancestry.current].reverse().find((id) => byId.has(id)) ?? null);
  }, [folderId, byId, loading]);
  // Only dialogs on an item that outlives them: a delete or an ownership
  // transfer removes the item on purpose, before its dialog closes.
  const openItemId =
    dialog.kind === "edit" || dialog.kind === "share" || dialog.kind === "rename" ? dialog.item.id : null;
  useEffect(() => {
    if (loading || openItemId == null || byId.has(openItemId)) return;
    setDialog({ kind: "none" });
    toast.error("Non hai più accesso a questo elemento.");
  }, [openItemId, byId, loading]);

  const filterCount = countActive(filter);
  // Filtering folders out of the list makes navigation impossible, so that case
  // flattens the vault like a search does.
  const flat = isFlat(filter);
  // An item whose parent folder is not accessible (e.g. shared with me but its
  // parent is the owner's personal folder) is surfaced at the vault root so it
  // is never lost behind an invisible parent. A folder picked in the filter is
  // surfaced for the same reason: its parent is out of the view.
  const effectiveParent = (i: VaultItem) => {
    if (filterRoots?.has(i.id)) return null;
    return i.parent_id != null && idSet.has(i.parent_id) ? i.parent_id : null;
  };

  /** Where an item lives, as "Clienti / ACME". Null when it sits at the
   * vault root and there is nothing to say. */
  const pathOf = (i: VaultItem): string | null => {
    const parts: string[] = [];
    let cur = i.parent_id != null ? byId.get(i.parent_id) : undefined;
    const seen = new Set<number>();
    while (cur && !seen.has(cur.id) && parts.length < 20) {
      parts.unshift(metas[cur.id]?.title ?? "…");
      seen.add(cur.id);
      cur = cur.parent_id != null ? byId.get(cur.parent_id) : undefined;
    }
    return parts.length ? parts.join(" / ") : null;
  };

  // Full-text search runs client-side over decrypted metadata.
  const visibleItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    let list: VaultItem[];
    if (q) {
      list = items.filter((i) => haystack.get(i.id)?.includes(q));
    } else if (flat) {
      list = items;
    } else {
      list = items.filter((i) => effectiveParent(i) === (folderId ?? null));
    }
    list = list.filter((i) => matchesFilter(i, filter, folderScope));
    // Only show items we can actually decrypt. Items still awaiting their key
    // (e.g. a new admin before reconcile shares land) are surfaced by the
    // "preparing" banner instead of a "non decifrabile" row.
    list = list.filter((i) => metas[i.id]);
    const order = { folder: 0, credential: 1, note: 2, file: 3 };
    return list.sort(
      (a, b) =>
        order[a.item_type] - order[b.item_type] ||
        (metas[a.id]?.title ?? "").localeCompare(metas[b.id]?.title ?? "")
    );
  }, [items, metas, haystack, folderId, query, filter, folderScope, flat]);

  // Tree mode is the default view: only a search or a flattening filter drops
  // back to a single flat list, where results come from unrelated branches and
  // an indented tree would be a lie.
  const treeMode = !query && !flat;

  // Children of every folder, filtered and sorted exactly like the level lists.
  // Built once per render instead of per expanded node.
  const childMap = useMemo(() => {
    const map = new Map<number, VaultItem[]>();
    if (!treeMode) return map;
    const order = { folder: 0, credential: 1, note: 2, file: 3 };
    for (const i of items) {
      if (!metas[i.id] || !matchesFilter(i, filter, folderScope)) continue;
      const p = effectiveParent(i);
      if (p == null) continue;
      const list = map.get(p);
      if (list) list.push(i);
      else map.set(p, [i]);
    }
    for (const list of map.values()) {
      list.sort(
        (a, b) =>
          order[a.item_type] - order[b.item_type] ||
          (metas[a.id]?.title ?? "").localeCompare(metas[b.id]?.title ?? "")
      );
    }
    return map;
  }, [items, metas, filter, folderScope, treeMode, filterRoots, idSet]);

  /** Flatten a level into rows, following whatever the user has expanded. */
  const rowsFor = (list: VaultItem[], depth = 0): TreeRow[] =>
    list.flatMap((item) => {
      const row: TreeRow = { item, depth };
      const kids = item.item_type === "folder" ? childMap.get(item.id) : undefined;
      return kids && kids.length > 0 && expanded.has(item.id)
        ? [row, ...rowsFor(kids, depth + 1)]
        : [row];
    });

  const toggleExpand = (id: number) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  // Offline nothing can be created: the store refuses every mutation, so the
  // button is disabled rather than leading into a form that cannot be saved.
  const canWriteHere =
    !offline && (currentFolder ? currentFolder.permission === "write" : true);

  // Files dropped anywhere on the window (handled by the global drop zone) open
  // the upload dialog primed with them, uploading into the folder in view.
  const dropped = useDropStore((s) => s.files);
  const clearDropped = useDropStore((s) => s.clear);
  useEffect(() => {
    if (!dropped.length) return;
    if (canWriteHere) setDialog({ kind: "new-file", files: dropped });
    else toast.error("Non puoi caricare file in questa cartella.");
    clearDropped();
  }, [dropped, canWriteHere, clearDropped]);

  const toggleSelect = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const openItem = (item: VaultItem) => {
    if (selectMode) {
      // Read-only items can't be moved or deleted, so they can't be selected.
      if (item.permission !== "write") return;
      return toggleSelect(item.id);
    }
    if (item.item_type === "folder") {
      setQuery("");
      setFolderId(item.id);
    } else {
      setDialog({ kind: "edit", item });
    }
  };

  const copyPassword = async (item: VaultItem) => {
    const pw = metas[item.id]?.password;
    if (!pw) return toast.info("Nessuna password salvata.");
    try {
      // Sensitive: gated by the 5-minute authorization window.
      await useReauthStore.getState().require("copy");
    } catch {
      return; // user cancelled the verification
    }
    await navigator.clipboard.writeText(pw);
    toast.success("Password copiata.");
  };

  /**
   * Download a single note/file. Not behind the master-password gate on purpose:
   * their content is already readable by just opening the item, so gating only
   * the download would be theatre. Credentials are different — their password is
   * gated on reveal/copy, so downloading one is gated too (see runExportCredential).
   */
  const downloadItem = async (item: VaultItem) => {
    const m = metas[item.id];
    const raw = m?.filename || m?.title || "item";
    const isNote = item.item_type === "note";
    // A note is text whatever its title claims — name and MIME both say so.
    const name = isNote ? noteDownloadName(raw) : raw;
    const mime = isNote ? "text/plain" : m?.mime || "application/octet-stream";
    if (!item.has_content) {
      downloadBytes(new Uint8Array(), name, mime);
      return;
    }
    // Decrypting a large file can take a while: show the overlay so the click
    // clearly registered instead of looking frozen.
    await withBusy("Decifro il contenuto…", async () => {
      try {
        downloadBytes(await getContent(item), name, mime);
      } catch {
        toast.error("Impossibile decifrare il contenuto.");
      }
    });
  };

  const copyUsername = async (item: VaultItem) => {
    const u = metas[item.id]?.username;
    if (!u) return toast.info("Nessun username salvato.");
    await navigator.clipboard.writeText(u);
    toast.success("Username copiato.");
  };

  // Three mutually exclusive buckets — see sectionOf, shared with the filter.
  // They classify the ROOTS of this level only: everything under a root belongs
  // to that root's branch whatever its own sharing says, otherwise one folder
  // would be torn across three sections and the tree would stop being a tree.
  const { personalItems, sharedItems, othersItems } = useMemo(
    () => ({
      personalItems: visibleItems.filter((i) => sectionOf(i) === "personal"),
      sharedItems: visibleItems.filter((i) => sectionOf(i) === "shared"),
      othersItems: visibleItems.filter((i) => sectionOf(i) === "others"),
    }),
    [visibleItems]
  );
  // The rows each list renders, flattened once: the lists below and the
  // select-all control used to flatten the same 2000-row folder twice a render.
  const rows = useMemo(
    () =>
      query
        ? { search: rowsFor(visibleItems), personal: [], shared: [], others: [] }
        : {
            search: [],
            personal: rowsFor(personalItems),
            shared: rowsFor(sharedItems),
            others: rowsFor(othersItems),
          },
    // rowsFor reads childMap and expanded.
    [query, visibleItems, personalItems, sharedItems, othersItems, childMap, expanded]
  );

  // Every writable row currently on screen (including expanded children), used
  // by the select-all control. Read-only rows can't be acted on, so skip them.
  const shownRows = query ? rows.search : [...rows.personal, ...rows.shared, ...rows.others];
  const selectableVisibleIds = shownRows
    .filter((r) => r.item.permission === "write")
    .map((r) => r.item.id);
  const allVisibleSelected =
    selectableVisibleIds.length > 0 && selectableVisibleIds.every((id) => selected.has(id));
  const toggleSelectAll = () =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) selectableVisibleIds.forEach((id) => next.delete(id));
      else selectableVisibleIds.forEach((id) => next.add(id));
      return next;
    });

  const renderRow = ({ item, depth }: TreeRow) => (
    <ItemRow
      key={item.id}
      item={item}
      depth={depth}
      step={mobile ? 12 : 16}
      cap={mobile ? MAX_INDENT_DEPTH_MOBILE : MAX_INDENT_DEPTH}
      hasChildren={item.item_type === "folder" && (childMap.get(item.id)?.length ?? 0) > 0}
      expanded={expanded.has(item.id)}
      onToggleExpand={() => toggleExpand(item.id)}
      // The path only earns its line when the item is out of context: surfaced
      // by a filter, by a search, or by the flattened view. Inside a folder you
      // already know where you are — the breadcrumb says so.
      path={!treeMode || (depth === 0 && folderId == null) ? pathOf(item) : null}
      selectMode={selectMode}
      selectable={item.permission === "write"}
      selected={selected.has(item.id)}
      menuOpen={menuFor === item.id}
      onMenu={(open) => setMenuFor(open ? item.id : null)}
      onOpen={() => openItem(item)}
      onToggle={() => toggleSelect(item.id)}
      onAction={async (action) => {
        setMenuFor(null);
        if (action === "edit") setDialog(item.item_type === "folder" ? { kind: "rename", item } : { kind: "edit", item });
        if (action === "rename") setDialog({ kind: "rename", item });
        if (action === "share") setDialog({ kind: "share", item });
        if (action === "owner") setDialog({ kind: "owner", item });
        if (action === "move") setDialog({ kind: "move", items: [item] });
        if (action === "delete") setDialog({ kind: "delete", items: [item] });
        if (action === "copy") copyPassword(item);
        if (action === "copy-user") copyUsername(item);
        if (action === "open-link" || action === "rdp-file") {
          const meta = metas[item.id];
          const link = credentialLink(meta?.url);
          if (meta && link?.kind === "web") openWebLink(link.url);
          if (meta && link?.kind === "rdp") {
            if (action === "rdp-file") downloadRdpFile(meta, link.target);
            else openRdpSession(meta, link.target);
          }
        }
        if (action === "export") {
          // Export decrypts to plaintext: gating + audit live in exportRun.
          // The overlay covers the ZIP build (decrypts the whole subtree); the
          // reauth prompt renders above it.
          withBusy("Preparo l'export…", () => runExportFolder(item)).catch((e: any) =>
            toast.error(e?.message ?? "Errore export.")
          );
        }
        if (action === "download-cred") {
          runExportCredential(item).catch((e: any) => toast.error(e?.message ?? "Errore export."));
        }
        if (action === "download-item") downloadItem(item);
        // Revealing exposes the whole subtree to the admins: always confirm.
        if (action === "unhide") setDialog({ kind: "unhide", item });
        // Hiding now revokes every share, and un-hiding does not bring them
        // back — so confirm whenever there is something to lose.
        if (action === "hide") {
          if (item.shared || item.shared_with_group) return setDialog({ kind: "hide", item });
          try {
            await setItemHidden(item, true);
            const n = item.item_type === "folder" ? descendantsOf(item.id).length : 0;
            toast.success(
              n > 0 ? `Cartella e ${nElementi(n)} nascosti.` : "Elemento nascosto."
            );
          } catch (e: any) {
            toast.error(e?.message ?? "Errore.");
          }
        }
      }}
    />
  );

  return (
    <div>
      {busyMsg && (
        <div
          className="anim-fade fixed inset-0 z-40 flex flex-col items-center justify-center gap-3 bg-black/40"
          role="status"
          aria-live="polite"
        >
          <Spinner className="h-8 w-8 text-white" />
          <p className="text-sm font-medium text-white">{busyMsg}</p>
        </div>
      )}
      {/* Search + actions */}
      <div className="mb-3 flex items-center gap-2">
        <div className="relative flex-1">
          <Search size={17} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            className="input !pl-9"
            placeholder="Cerca in tutto il vault..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Cerca"
          />
        </div>
        <FilterButton />
        <button
          className="btn-secondary !px-3"
          onClick={async () => {
            setRefreshing(true);
            try {
              await loadAll();
            } finally {
              setRefreshing(false);
            }
          }}
          disabled={refreshing}
          aria-label="Aggiorna"
          title="Aggiorna il vault"
        >
          <RefreshCw size={18} className={refreshing ? "animate-spin" : ""} />
        </button>
        <button
          className={`btn-secondary !px-3 ${selectMode ? "!bg-accent-600/10 !text-accent-600" : ""}`}
          onClick={() => {
            setSelectMode(!selectMode);
            setSelected(new Set());
          }}
          aria-label="Selezione multipla"
        >
          <CheckSquare size={18} />
        </button>
        <div className="relative">
          <button
            ref={newBtnRef}
            className="btn-primary !px-3 sm:!px-4"
            onClick={() => setNewMenuOpen(!newMenuOpen)}
            disabled={!canWriteHere}
            aria-label="Nuovo elemento"
          >
            <Plus size={18} />
            <span className="hidden sm:inline">Nuovo</span>
          </button>
          {newMenuOpen && (
            <DropMenu anchorRef={newBtnRef} onClose={() => setNewMenuOpen(false)}>
              {/* Close the menu as we open a dialog, or on mobile it lingers on
                  top of the dialog it just launched. */}
              {(
                [
                  { icon: FolderPlus, label: "Cartella", kind: "new-folder" },
                  { icon: KeyRound, label: "Credenziale", kind: "new-credential" },
                  { icon: StickyNote, label: "Nota", kind: "new-note" },
                  { icon: Paperclip, label: "File", kind: "new-file" },
                ] as const
              ).map((o) => (
                <MenuBtn
                  key={o.kind}
                  icon={o.icon}
                  label={o.label}
                  onClick={() => {
                    setNewMenuOpen(false);
                    setDialog({ kind: o.kind });
                  }}
                />
              ))}
            </DropMenu>
          )}
        </div>
      </div>

      {/* Active filter, always visible so a short list is never a mystery */}
      <FilterChips />

      {/* Breadcrumb */}
      {!query && !flat && (
        <nav className="mb-3 flex items-center gap-1 overflow-x-auto whitespace-nowrap text-sm" aria-label="Percorso">
          <button
            className={`rounded px-1.5 py-1 font-medium ${folderId == null ? "text-slate-900 dark:text-white" : "text-accent-600 hover:underline"}`}
            onClick={() => setFolderId(null)}
          >
            Vault
          </button>
          {breadcrumb.map((f) => (
            <span key={f.id} className="flex items-center gap-1">
              <ChevronRight size={14} className="shrink-0 text-slate-400" />
              <button
                className={`rounded px-1.5 py-1 font-medium ${f.id === folderId ? "text-slate-900 dark:text-white" : "text-accent-600 hover:underline"}`}
                onClick={() => setFolderId(f.id)}
              >
                {metas[f.id]?.title ?? "..."}
              </button>
            </span>
          ))}
        </nav>
      )}
      {(query || flat) && !loading && (
        <p className="mb-3 text-sm text-slate-500">
          {visibleItems.length === 1 ? "1 risultato" : `${visibleItems.length} risultati`} in tutto il vault
        </p>
      )}

      {/* Items whose key hasn't reached us yet. Only another client holding the
          key can deliver it, so say that instead of promising a quick wait. */}
      {preparing && (
        <div className="anim-fade mb-3 flex items-center gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-700 dark:border-amber-900/50 dark:bg-amber-900/20 dark:text-amber-400">
          <span className="h-3.5 w-3.5 shrink-0 animate-spin rounded-full border-2 border-amber-400 border-t-transparent" />
          <span>
            {awaitingCount === 1 ? "Un elemento è" : `${awaitingCount} elementi sono`} in attesa
            della chiave di accesso: {awaitingCount === 1 ? "comparirà" : "compariranno"} al
            collegamento di un altro utente autorizzato.
            {notifiesSuperadmin &&
              " Se l'attesa si prolunga, il super-admin riceve un avviso via email per completare il tuo accesso."}
          </span>
        </div>
      )}
      {/* We hold no key and nothing is queued to send us one, but other people
          can still read these. Almost always items we own inside a folder we
          lost access to: ownership outlives the keys. Nothing will change on
          its own, so say what actually unblocks it — and never offer to delete
          them, they are perfectly readable for everybody else. */}
      {stuckIds.length > 0 && (
        <div className="anim-fade mb-3 flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-700 dark:border-amber-900/50 dark:bg-amber-900/20 dark:text-amber-400">
          <Lock size={16} className="mt-0.5 shrink-0" />
          <span>
            {stuckIds.length === 1
              ? "1 elemento risulta tuo ma non è leggibile"
              : `${stuckIds.length} elementi risultano tuoi ma non sono leggibili`}{" "}
            con la tua chiave attuale, e nessuna consegna è in corso. Chiedi a un amministratore di
            ricondividerli o di trasferirne la proprietà.
          </span>
        </div>
      )}
      {/* No key for us and none for anybody else: unreadable forever. They are
          filtered out of the list, so deleting them has to be offered here. */}
      {lostIds.length > 0 && (
        <div className="anim-fade mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700 dark:border-red-900/50 dark:bg-red-900/20 dark:text-red-400">
          <TriangleAlert size={16} className="shrink-0" />
          <span className="min-w-0 flex-1">
            {lostIds.length === 1
              ? "1 elemento non è più decifrabile"
              : `${lostIds.length} elementi non sono più decifrabili`}
            : la chiave è andata persa con il reset della password e nessun altro utente la
            possiede.
          </span>
          <button className="btn-danger !min-h-[34px] !py-1" onClick={() => setLostOpen(true)}>
            <Trash2 size={15} /> Elimina
          </button>
        </div>
      )}

      {/* Select-all bar: appears in selection mode, acts on every writable row
          currently shown (respecting search and filters). */}
      {selectMode && !loading && selectableVisibleIds.length > 0 && (
        <label className="mb-2 flex w-fit cursor-pointer items-center gap-2.5 rounded-lg px-1 py-1 text-sm">
          <input
            type="checkbox"
            className="h-4 w-4 accent-accent-600"
            checked={allVisibleSelected}
            onChange={toggleSelectAll}
          />
          <span className="font-medium">
            {allVisibleSelected ? "Deseleziona tutto" : "Seleziona tutto"}
          </span>
          <span className="text-slate-400">({selectableVisibleIds.length})</span>
        </label>
      )}

      {/* Item list — grouped into Personali / Condivise for a clearer hierarchy */}
      {loading ? (
        <div className="card overflow-hidden">
          <SkeletonList />
        </div>
      ) : visibleItems.length === 0 ? (
        preparing ? null : (
          <div className="card p-10 text-center">
            <p className="text-sm text-slate-400">
              {query
                ? "Nessun risultato."
                : filterCount > 0
                  ? "Nessun elemento corrisponde ai filtri attivi."
                  : "Cartella vuota."}
            </p>
            {!query && filterCount > 0 && (
              <button
                className="btn-secondary mt-3"
                onClick={() => useFilterStore.getState().reset()}
              >
                Azzera i filtri
              </button>
            )}
          </div>
        )
      ) : query ? (
        <div className="card overflow-hidden">
          <VirtualList items={rows.search} rowHeight={64} render={renderRow} />
        </div>
      ) : (
        <div className="space-y-4">
          {personalItems.length > 0 && (
            <ItemSection title="Personali" count={personalItems.length}>
              <VirtualList items={rows.personal} rowHeight={64} render={renderRow} />
            </ItemSection>
          )}
          {sharedItems.length > 0 && (
            <ItemSection title="Condivise" count={sharedItems.length}>
              <VirtualList items={rows.shared} rowHeight={64} render={renderRow} />
            </ItemSection>
          )}
          {othersItems.length > 0 && (
            <ItemSection title="Di altri utenti" count={othersItems.length}>
              <VirtualList items={rows.others} rowHeight={64} render={renderRow} />
            </ItemSection>
          )}
        </div>
      )}

      {/* Multi-select action bar: full-width and wrapping on a phone, centred
          pill from md up. It used to be a pill of whatever width its contents
          needed, centred with a translate — on a narrow screen that overflowed
          BOTH edges at once, cutting off the count on the left and the close
          button on the right, with no way to scroll to either. */}
      {selectMode && selected.size > 0 && (
        <div className="fixed bottom-16 left-2 right-2 z-40 mx-auto flex max-w-lg flex-wrap items-center justify-center gap-2 rounded-2xl bg-slate-900 px-3 py-2.5 text-white shadow-xl dark:bg-slate-700 md:bottom-6 md:left-1/2 md:right-auto md:max-w-none md:-translate-x-1/2 md:flex-nowrap md:gap-3 md:rounded-full md:px-5">
          {/* Own row on a phone, so the actions below it always fit side by side. */}
          <span className="w-full text-center text-sm font-medium md:w-auto md:text-left">
            {selected.size} selezionati
          </span>
          <button
            className="flex items-center gap-1.5 rounded-full bg-white/10 px-3 py-1.5 text-sm hover:bg-white/20 disabled:opacity-40"
            disabled={offline}
            title={offline ? "Non disponibile offline" : undefined}
            onClick={() => setDialog({ kind: "move", items: items.filter((i) => selected.has(i.id)) })}
          >
            <FolderInput size={15} /> Sposta
          </button>
          <button
            className="flex items-center gap-1.5 rounded-full bg-white/10 px-3 py-1.5 text-sm hover:bg-white/20"
            onClick={() =>
              withBusy("Preparo l'export…", () =>
                runExportZip([...selected]).then((ok) => {
                  if (ok) {
                    setSelected(new Set());
                    setSelectMode(false);
                  }
                })
              ).catch((e: any) => toast.error(e?.message ?? "Errore export."))
            }
          >
            <Download size={15} /> Esporta
          </button>
          <button
            className="flex items-center gap-1.5 rounded-full bg-red-600 px-3 py-1.5 text-sm hover:bg-red-700 disabled:opacity-40"
            disabled={offline}
            title={offline ? "Non disponibile offline" : undefined}
            onClick={() =>
              setDialog({ kind: "delete", items: items.filter((i) => selected.has(i.id)) })
            }
          >
            <Trash2 size={15} /> Elimina
          </button>
          <button aria-label="Annulla selezione" onClick={() => { setSelectMode(false); setSelected(new Set()); }}>
            <X size={17} />
          </button>
        </div>
      )}

      {/* Dialogs */}
      {dialog.kind === "new-credential" && (
        <CredentialDialog parentId={folderId} forceHidden={!!currentFolder?.hidden} onClose={() => setDialog({ kind: "none" })} />
      )}
      {dialog.kind === "new-note" && (
        <NoteDialog parentId={folderId} forceHidden={!!currentFolder?.hidden} onClose={() => setDialog({ kind: "none" })} />
      )}
      {dialog.kind === "new-file" && (
        <FileUploadDialog
          parentId={folderId}
          forceHidden={!!currentFolder?.hidden}
          initialFiles={dialog.files}
          onClose={() => setDialog({ kind: "none" })}
        />
      )}
      {dialog.kind === "new-folder" && (
        <FolderDialog parentId={folderId} forceHidden={!!currentFolder?.hidden} onClose={() => setDialog({ kind: "none" })} />
      )}
      {dialog.kind === "rename" && (
        <RenameDialog item={dialog.item} onClose={() => setDialog({ kind: "none" })} />
      )}
      {dialog.kind === "edit" && dialog.item.item_type === "credential" && (
        <CredentialDialog
          item={dialog.item}
          parentId={folderId}
          onClose={() => setDialog({ kind: "none" })}
          onOpenItem={(it) => setDialog({ kind: "edit", item: it })}
        />
      )}
      {dialog.kind === "edit" && dialog.item.item_type === "note" && (
        <NoteDialog item={dialog.item} parentId={folderId} onClose={() => setDialog({ kind: "none" })} />
      )}
      {dialog.kind === "edit" && dialog.item.item_type === "file" && (
        <FilePreviewDialog
          item={dialog.item}
          onClose={() => setDialog({ kind: "none" })}
          onOpenItem={(it) => setDialog({ kind: "edit", item: it })}
        />
      )}
      {lostOpen && (
        <ConfirmDialog
          title={
            lostIds.length === 1
              ? "Eliminare l'elemento non decifrabile?"
              : `Eliminare i ${lostIds.length} elementi non decifrabili?`
          }
          message="Il loro contenuto non è più recuperabile da nessuno: la chiave è andata persa con il reset della password. L'eliminazione è definitiva."
          confirmLabel="Elimina definitivamente"
          danger
          onConfirm={async () => {
            try {
              await deleteItems(lostIds);
              toast.success("Elementi non decifrabili eliminati.");
            } catch (e: any) {
              toast.error(e?.message ?? "Errore.");
            }
          }}
          onClose={() => setLostOpen(false)}
        />
      )}
      {dialog.kind === "hide" && (
        <HideDialog
          item={dialog.item}
          childCount={dialog.item.item_type === "folder" ? descendantsOf(dialog.item.id).length : 0}
          title={metas[dialog.item.id]?.title ?? ""}
          onClose={() => setDialog({ kind: "none" })}
        />
      )}
      {dialog.kind === "unhide" && (
        <UnhideDialog
          item={dialog.item}
          childCount={dialog.item.item_type === "folder" ? descendantsOf(dialog.item.id).length : 0}
          title={metas[dialog.item.id]?.title ?? ""}
          onClose={() => setDialog({ kind: "none" })}
        />
      )}
      {dialog.kind === "share" && <ShareDialog item={dialog.item} onClose={() => setDialog({ kind: "none" })} />}
      {dialog.kind === "owner" && <OwnerDialog item={dialog.item} onClose={() => setDialog({ kind: "none" })} />}
      {dialog.kind === "move" && (
        <MoveDialog
          targets={dialog.items}
          onDone={() => {
            setSelected(new Set());
            setSelectMode(false);
          }}
          onClose={() => setDialog({ kind: "none" })}
        />
      )}
      {dialog.kind === "delete" && (
        <DeleteDialog
          items={dialog.items}
          onDone={() => {
            setSelected(new Set());
            setSelectMode(false);
          }}
          onClose={() => setDialog({ kind: "none" })}
        />
      )}
    </div>
  );
}

function ItemRow({
  item,
  depth = 0,
  step = 16,
  cap = MAX_INDENT_DEPTH,
  hasChildren = false,
  expanded = false,
  onToggleExpand,
  path,
  selectMode,
  selectable,
  selected,
  menuOpen,
  onMenu,
  onOpen,
  onToggle,
  onAction,
}: {
  item: VaultItem;
  depth?: number;
  /** Indent geometry, measured once by the page: a phone runs out of width
   * around the fourth level, a desktop around the sixth. */
  step?: number;
  cap?: number;
  hasChildren?: boolean;
  expanded?: boolean;
  onToggleExpand?: () => void;
  path?: string | null;
  selectMode: boolean;
  selectable: boolean;
  selected: boolean;
  menuOpen: boolean;
  onMenu: (open: boolean) => void;
  onOpen: () => void;
  onToggle: () => void;
  onAction: (
    a:
      | "edit"
      | "share"
      | "owner"
      | "move"
      | "delete"
      | "copy"
      | "copy-user"
      | "hide"
      | "unhide"
      | "export"
      | "download-cred"
      | "download-item"
      | "rename"
      | "open-link"
      | "rdp-file"
  ) => void;
}) {
  const metas = useVaultStore((s) => s.metas);
  const me = useAuthStore((s) => s.user);
  const offline = useVaultStore((s) => s.offline);
  const ownerEmailOf = useEmailLookup();
  const meta = metas[item.id];
  const menuBtnRef = useRef<HTMLButtonElement>(null);
  const { icon: Icon, class: iconClass } = typeIcon[item.item_type];
  const subtitle =
    item.item_type === "credential"
      ? [meta?.username, meta?.url?.replace(/^https?:\/\//, "")].filter(Boolean).join(" · ")
      : item.item_type === "file"
        ? meta?.mime
        : "";
  const indent = Math.min(depth, cap) * step;
  const link = item.item_type === "credential" ? credentialLink(meta?.url) : null;

  return (
    <div
      className="relative flex h-16 items-center gap-3 border-b border-slate-100 px-3 last:border-0 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50"
      style={indent ? { paddingLeft: 12 + indent } : undefined}
    >
      {/* Guide lines: at a glance they say which parent a row hangs from. */}
      {Array.from({ length: Math.min(depth, cap) }, (_, level) => (
        <span
          key={level}
          aria-hidden
          className="absolute top-0 bottom-0 w-px bg-slate-200 dark:bg-slate-700"
          style={{ left: 20 + level * step }}
        />
      ))}
      {/* The chevron opens the branch in place; the row itself still enters the
          folder — that is where the breadcrumb and "Nuovo" get their context. */}
      {!selectMode && (
        <button
          className={`z-10 -ml-1 shrink-0 rounded p-1 text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-700 ${
            hasChildren ? "" : "invisible"
          }`}
          onClick={(e) => {
            e.stopPropagation();
            onToggleExpand?.();
          }}
          aria-label={expanded ? "Chiudi" : "Apri"}
          aria-expanded={hasChildren ? expanded : undefined}
        >
          <ChevronRight size={15} className={expanded ? "rotate-90 transition-transform" : "transition-transform"} />
        </button>
      )}
      {selectMode && (
        <input
          type="checkbox"
          className="h-5 w-5 accent-accent-600 disabled:opacity-30"
          checked={selected}
          disabled={!selectable}
          onChange={onToggle}
          aria-label={selectable ? "Seleziona" : "Sola lettura: non selezionabile"}
          title={selectable ? undefined : "Sola lettura: non spostabile/eliminabile"}
        />
      )}
      <button className="flex min-w-0 flex-1 items-center gap-3 py-2 text-left" onClick={onOpen}>
        <span className={`flex h-9 w-9 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-slate-100 dark:bg-slate-800 ${iconClass}`}>
          {meta?.icon ? (
            <img src={meta.icon} alt="" className="h-6 w-6 object-contain" />
          ) : (
            <Icon size={19} />
          )}
        </span>
        <span className="min-w-0">
          <span className="flex items-center gap-1.5">
            <span className="truncate text-sm font-medium">
              {meta?.title ?? <span className="text-slate-400">(non decifrabile)</span>}
            </span>
            {item.hidden && (
              <span title="Nascosta (invisibile agli admin)" className="text-slate-400">
                <EyeOff size={13} />
              </span>
            )}
            {/* Group-owned: say whose, since no single user is the owner. */}
            {item.owner_group_id != null ? (
              <span
                title={`Di proprietà del gruppo ${item.owner_label ?? ""}`}
                className="max-w-[10rem] truncate rounded bg-teal-500/10 px-1.5 py-0.5 text-[10px] font-medium text-teal-600 dark:text-teal-400"
              >
                {item.owner_label ?? "gruppo"}
              </span>
            ) : /* Someone else's, and not shared with me — I only see it through
                   admin access. Say whose it is. Checked BEFORE "Condivisa":
                   that badge only means "shared with somebody", so on one of
                   these it read as a contradiction of the section holding it
                   ("Condivisa" sitting under "Di altri utenti"). Deciding it
                   from sectionOf is what keeps badge and section from ever
                   disagreeing again. */
            sectionOf(item) === "others" ? (
              <span
                // The row is too tight for a second line, so the email rides in
                // the tooltip — enough to tell two namesakes apart on hover.
                title={
                  item.owner_label
                    ? `Di ${item.owner_label}${
                        item.owner_group_id == null && ownerEmailOf(item.owner_id)
                          ? ` (${ownerEmailOf(item.owner_id)})`
                          : ""
                      } — non condivisa con te, la vedi come amministratore`
                    : "Di un altro utente"
                }
                className="max-w-[10rem] truncate rounded bg-violet-500/10 px-1.5 py-0.5 text-[10px] font-medium text-violet-600 dark:text-violet-400"
              >
                di {item.owner_label ?? item.created_by ?? "altro utente"}
              </span>
            ) : /* `shared` misses a group I'm not a member of: check both. */
            item.shared || item.shared_with_group ? (
              <span
                title="Condivisa con te o con un gruppo"
                className="rounded bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-600 dark:text-sky-400"
              >
                Condivisa
              </span>
            ) : item.is_owner && !item.hidden ? (
              <span className="rounded bg-slate-500/10 px-1.5 py-0.5 text-[10px] font-medium text-slate-500">
                Personale
              </span>
            ) : null}
          </span>
          {subtitle && <span className="block truncate text-xs text-slate-400">{subtitle}</span>}
          {path && (
            <span className="flex items-center gap-1 text-[11px] text-slate-400" title={path}>
              <CornerDownRight size={11} className="shrink-0" />
              <span className="truncate">{path}</span>
            </span>
          )}
          {item.permission === "read" && (
            <span className="text-[10px] font-medium uppercase text-slate-400">sola lettura</span>
          )}
        </span>
      </button>
      {item.item_type === "credential" && !selectMode && meta?.username && (
        <button
          className="btn-ghost hidden !min-h-[40px] !px-2 sm:inline-flex"
          onClick={() => onAction("copy-user")}
          aria-label="Copia username"
          title="Copia username"
        >
          <User size={17} />
        </button>
      )}
      {item.item_type === "credential" && meta?.password && !selectMode && (
        <button
          className="btn-ghost hidden !min-h-[40px] !px-2 sm:inline-flex"
          onClick={() => onAction("copy")}
          aria-label="Copia password"
          title="Copia password"
        >
          <Copy size={17} />
        </button>
      )}
      {/* Third quick action: open what the URL points at — the site, or the
          remote desktop session. Absent when there is nothing to open. */}
      {item.item_type === "credential" && link && !selectMode && (
        <button
          className="btn-ghost hidden !min-h-[40px] !px-2 sm:inline-flex"
          onClick={() => onAction("open-link")}
          aria-label={link.kind === "web" ? "Apri link" : "Apri sessione remota"}
          title={
            link.kind === "web"
              ? `Apri ${link.url}`
              : `Apri sessione remota — ${link.target.host}:${link.target.port}`
          }
        >
          {link.kind === "web" ? <ExternalLink size={17} /> : <MonitorUp size={17} />}
        </button>
      )}
      {!selectMode && (
        <div className="relative">
          <button
            ref={menuBtnRef}
            className="btn-ghost !min-h-[44px] !px-2.5"
            onClick={() => onMenu(!menuOpen)}
            aria-label="Azioni"
          >
            <MoreVertical size={18} />
          </button>
          {menuOpen && (
            <DropMenu anchorRef={menuBtnRef} onClose={() => onMenu(false)}>
              <MenuBtn
                icon={Pencil}
                label={item.item_type === "folder" ? "Rinomina" : "Apri / Modifica"}
                offline={offline && item.item_type === "folder"}
                onClick={() => onAction("edit")}
              />
              {/* Renaming is its own action for everything that is not a folder:
                  opening a credential to change its title is a detour, and a
                  file had no way to be renamed at all. */}
              {item.item_type !== "folder" && item.permission === "write" && (
                <MenuBtn icon={TextCursorInput} label="Rinomina" offline={offline} onClick={() => onAction("rename")} />
              )}
              {item.item_type === "credential" && <MenuBtn icon={User} label="Copia username" onClick={() => onAction("copy-user")} />}
              {item.item_type === "credential" && <MenuBtn icon={Copy} label="Copia password" onClick={() => onAction("copy")} />}
              {item.item_type === "credential" && link?.kind === "web" && (
                <MenuBtn icon={ExternalLink} label="Apri link" onClick={() => onAction("open-link")} />
              )}
              {item.item_type === "credential" && link?.kind === "rdp" && (
                <>
                  <MenuBtn icon={MonitorUp} label="Apri sessione remota" onClick={() => onAction("open-link")} />
                  <MenuBtn icon={Download} label="Scarica file .rdp" onClick={() => onAction("rdp-file")} />
                </>
              )}
              {item.item_type === "credential" && (
                <MenuBtn icon={Download} label="Scarica credenziale" onClick={() => onAction("download-cred")} />
              )}
              {item.item_type === "folder" && (
                <MenuBtn icon={Download} label="Esporta" onClick={() => onAction("export")} />
              )}
              {(item.item_type === "note" || item.item_type === "file") && (
                <MenuBtn
                  icon={Download}
                  label={item.item_type === "note" ? "Scarica nota" : "Scarica file"}
                  onClick={() => onAction("download-item")}
                />
              )}
              {!item.hidden && <MenuBtn icon={Share2} label="Condividi" offline={offline} onClick={() => onAction("share")} />}
              {/* A hidden item can reach nobody, so it can't be handed over. */}
              {!item.hidden && (item.is_owner || me?.role === "admin") && (
                <MenuBtn icon={UserCog} label="Cambia proprietario" offline={offline} onClick={() => onAction("owner")} />
              )}
              {item.is_owner &&
                (item.hidden ? (
                  <MenuBtn icon={Eye} label="Rendi visibile" offline={offline} onClick={() => onAction("unhide")} />
                ) : (
                  <MenuBtn icon={EyeOff} label="Nascondi" offline={offline} onClick={() => onAction("hide")} />
                ))}
              {item.permission === "write" && <MenuBtn icon={FolderInput} label="Sposta" offline={offline} onClick={() => onAction("move")} />}
              {item.permission === "write" && <MenuBtn icon={Trash2} label="Elimina" danger offline={offline} onClick={() => onAction("delete")} />}
            </DropMenu>
          )}
        </div>
      )}
    </div>
  );
}

function DeleteDialog({
  items,
  onDone,
  onClose,
}: {
  items: VaultItem[];
  onDone: () => void;
  onClose: () => void;
}) {
  const { metas, deleteItems, deleteFolderKeepChildren, descendantsOf } = useVaultStore();
  const [busy, setBusy] = useState(false);
  // Offer "folder only" when deleting a single non-hidden folder that has content.
  const single = items.length === 1 ? items[0] : null;
  const folderOnly =
    single && single.item_type === "folder" && !single.hidden && descendantsOf(single.id).length > 0;

  const run = async (fn: () => Promise<void>, msg: string) => {
    setBusy(true);
    try {
      await fn();
      toast.success(msg);
      onDone();
      onClose();
    } catch (e: any) {
      toast.error(e?.message ?? "Errore.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={single ? `Eliminare "${metas[single.id]?.title ?? ""}"?` : "Eliminare gli elementi?"} onClose={onClose} busy={busy}>
      <p className="text-sm text-slate-600 dark:text-slate-300">
        {folderOnly
          ? "Puoi eliminare solo la cartella (il contenuto viene spostato al livello superiore) oppure eliminare tutto."
          : `${items.length === 1 ? "Verrà eliminato 1 elemento" : `Verranno eliminati ${items.length} elementi`} (incluso il contenuto delle cartelle). L'operazione non è reversibile.`}
      </p>
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <button className="btn-secondary" onClick={onClose} disabled={busy}>
          Annulla
        </button>
        {folderOnly && (
          <button
            className="btn-secondary"
            disabled={busy}
            onClick={() => run(() => deleteFolderKeepChildren(single!.id), "Cartella eliminata, contenuto spostato.")}
          >
            Solo la cartella
          </button>
        )}
        <button
          className="btn-danger"
          disabled={busy}
          onClick={() => run(() => deleteItems(items.map((i) => i.id)), items.length === 1 ? "Elemento eliminato." : "Elementi eliminati.")}
        >
          {busy ? (
            <>
              <Spinner /> Elimino…
            </>
          ) : folderOnly ? (
            "Elimina tutto"
          ) : (
            "Elimina"
          )}
        </button>
      </div>
    </Modal>
  );
}

/**
 * Hiding revokes every share on the item, and revealing it later does not bring
 * them back — the recipients would have to be re-added by hand. That is a loss,
 * so it is spelled out before it happens.
 */
function HideDialog({
  item,
  childCount,
  title,
  onClose,
}: {
  item: VaultItem;
  childCount: number;
  title: string;
  onClose: () => void;
}) {
  const setItemHidden = useVaultStore((s) => s.setItemHidden);
  const isFolder = item.item_type === "folder";
  return (
    <ConfirmDialog
      title={`Nascondere "${title}"?`}
      message={
        `${
          isFolder && childCount > 0
            ? `La cartella e ${childCount === 1 ? "l'elemento" : `i ${childCount} elementi`} che contiene diventeranno visibili solo a te. `
            : "L'elemento diventerà visibile solo a te. "
        }Ogni condivisione attuale — utenti e gruppi — verrà revocata, e renderlo di nuovo visibile non la ripristina: dovrai ricondividerlo a mano.`
      }
      confirmLabel="Nascondi e revoca"
      onConfirm={async () => {
        try {
          await setItemHidden(item, true);
          toast.success(
            isFolder && childCount > 0
              ? `Cartella e ${nElementi(childCount)} nascosti, condivisioni revocate.`
              : "Elemento nascosto, condivisioni revocate."
          );
        } catch (e: any) {
          toast.error(e?.message ?? "Errore.");
        }
      }}
      onClose={onClose}
    />
  );
}

/**
 * Revealing a hidden item cascades to everything inside it and hands admins
 * access to the whole subtree, so it is always confirmed — spelling out how many
 * items are involved.
 */
function UnhideDialog({
  item,
  childCount,
  title,
  onClose,
}: {
  item: VaultItem;
  childCount: number;
  title: string;
  onClose: () => void;
}) {
  const setItemHidden = useVaultStore((s) => s.setItemHidden);
  const isFolder = item.item_type === "folder";
  return (
    <ConfirmDialog
      title={`Rendere visibile "${title}"?`}
      message={
        isFolder && childCount > 0
          ? `${childCount === 1 ? "Anche l'elemento contenuto diventerà visibile" : `Anche i ${childCount} elementi contenuti diventeranno visibili`}. Gli amministratori potranno accedere alla cartella e a tutto il suo contenuto.`
          : isFolder
            ? "La cartella non sarà più nascosta: gli amministratori potranno accedervi."
            : "L'elemento non sarà più nascosto: gli amministratori potranno accedervi."
      }
      confirmLabel="Rendi visibile"
      onConfirm={async () => {
        try {
          await setItemHidden(item, false);
          toast.success(
            isFolder && childCount > 0
              ? `Cartella e ${nElementi(childCount)} resi visibili.`
              : "Elemento reso visibile."
          );
        } catch (e: any) {
          toast.error(e?.message ?? "Errore.");
        }
      }}
      onClose={onClose}
    />
  );
}

function ItemSection({ title, count, children }: { title: string; count: number; children: React.ReactNode }) {
  return (
    <section>
      <h2 className="mb-1.5 flex items-center gap-2 px-1 text-xs font-semibold uppercase tracking-wide text-slate-400">
        {title}
        <span className="rounded-full bg-slate-200 px-1.5 text-[10px] font-medium text-slate-500 dark:bg-slate-700 dark:text-slate-300">
          {count}
        </span>
      </h2>
      <div className="card overflow-hidden">{children}</div>
    </section>
  );
}

function MenuBtn({
  icon: Icon,
  label,
  onClick,
  danger,
  offline,
}: {
  icon: typeof Pencil;
  label: string;
  onClick: () => void;
  danger?: boolean;
  /** A write the read-only offline vault would refuse: shown, not offered. */
  offline?: boolean;
}) {
  return (
    <button
      className={`flex min-h-[44px] w-full items-center gap-2.5 px-3.5 text-sm hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-transparent dark:hover:bg-slate-700 ${danger ? "text-red-600" : ""}`}
      onClick={onClick}
      disabled={offline}
    >
      <Icon size={17} />
      {label}
      {offline && <span className="ml-auto pl-2 text-xs text-slate-400">Non disponibile offline</span>}
    </button>
  );
}

function FolderDialog({
  parentId,
  forceHidden = false,
  onClose,
}: {
  parentId: number | null;
  forceHidden?: boolean;
  onClose: () => void;
}) {
  const { items, createItem } = useVaultStore();
  const [name, setName] = useState("");
  const [hidden, setHidden] = useState(forceHidden);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    // Block a duplicate folder name in the same location.
    const wanted = name.trim().toLowerCase();
    const metas = useVaultStore.getState().metas;
    const dup = items.some(
      (i) =>
        i.item_type === "folder" &&
        (i.parent_id ?? null) === (parentId ?? null) &&
        (metas[i.id]?.title ?? "").trim().toLowerCase() === wanted
    );
    if (dup) {
      toast.error("Esiste già una cartella con questo nome in questa posizione.");
      return;
    }
    setBusy(true);
    try {
      await createItem("folder", { title: name }, parentId, undefined, hidden);
      toast.success(hidden ? "Cartella nascosta creata." : "Cartella creata.");
      onClose();
    } catch (err: any) {
      toast.error(err?.message ?? "Errore.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="Nuova cartella" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <input
          ref={inputRef}
          className="input"
          placeholder="Nome cartella"
          required
          autoFocus
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <HiddenToggle checked={hidden} onChange={setHidden} disabled={forceHidden} label="Cartella nascosta" />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>Annulla</button>
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "..." : "Crea"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
