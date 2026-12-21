import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { ConfirmDialog, Modal } from "../ui";
import FolderTree, { useFolderTree } from "./FolderTree";
import type { VaultItem } from "../../api/types";
import { useVaultStore } from "../../store/vaultStore";
import { useAuthStore } from "../../store/authStore";
import { toast } from "../../store/toastStore";

/** Destination owner a moved item would inherit: the OWNER of the destination
 * tree's root — a group, or a user. `null` for the vault root (personal space)
 * or when it can't be resolved. */
type DestOwner =
  | { kind: "group"; id: number; label: string }
  | { kind: "user"; id: number; label: string; isMe: boolean }
  | null;

/** Move one or many items into a destination folder. Supports block moves from
 * multi-select and a search box to filter destinations in large vaults.
 *
 * A move is only applied after an explicit confirm — the destination click used
 * to move immediately, with no undo. When the destination belongs to another
 * user or a group, ownership of the moved items (and their whole content) is
 * transferred to that owner, mirroring how a freshly created item inherits the
 * folder's owner. Moving INTO your own space never changes ownership.
 *
 * Moving into a folder also hands the moved items to everyone who can see that
 * folder, with the same permission (inheritFolderAccess): what sits in a shared
 * folder is shared. It only adds: no existing access is taken away. */
export default function MoveDialog({
  targets,
  onClose,
  onDone,
}: {
  targets: VaultItem[];
  onClose: () => void;
  /** Called after a successful move so the caller can exit multi-select mode. */
  onDone?: () => void;
}) {
  const { items, metas, moveItem, transferOwnership, descendantsOf, inheritFolderAccess } = useVaultStore();
  const me = useAuthStore((s) => s.user);
  const myId = me?.id ?? -1;
  const isAdmin = me?.role === "admin";
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  // A destination the user picked but hasn't confirmed yet.
  const [pending, setPending] = useState<{ parentId: number | null; label: string } | null>(null);

  // Forbidden destinations: any moved item and all of their descendants
  // (anti-cycle, also enforced server-side).
  const forbidden = useMemo(() => {
    const set = new Set<number>();
    for (const t of targets) {
      set.add(t.id);
      descendantsOf(t.id).forEach((d) => set.add(d.id));
    }
    return set;
  }, [targets, descendantsOf]);

  const { roots, flat } = useFolderTree(items, metas, forbidden);

  // Skip a target that is already in the destination.
  const allAlreadyIn = (dest: number | null) => targets.every((t) => (t.parent_id ?? null) === dest);

  /** Owner of the destination tree's root (walks parent links up). */
  const destOwnerOf = (parentId: number | null): DestOwner => {
    if (parentId == null) return null; // vault root = personal, no inherited owner
    let cur = items.find((i) => i.id === parentId);
    if (!cur) return null;
    while (cur.parent_id != null) {
      const parent = items.find((i) => i.id === cur!.parent_id);
      if (!parent) break;
      cur = parent;
    }
    const label = cur.owner_label ?? "il proprietario";
    if (cur.owner_group_id != null) return { kind: "group", id: cur.owner_group_id, label };
    return { kind: "user", id: cur.owner_id, label, isMe: cur.owner_id === myId };
  };

  /** The ownership transfer a single target needs when landing on `dest`, or
   * null when nothing should change. Acquire-only: entering another user's or a
   * group's folder hands the item over; moving into your own space never does. */
  const transferFor = (
    t: VaultItem,
    dest: DestOwner
  ): { user_id?: number; group_id?: number } | null => {
    if (!dest) return null;
    if (t.hidden) return null; // hidden items can't change owner
    if (!(t.is_owner || isAdmin)) return null; // only what you own is yours to hand over
    if (dest.kind === "group") {
      if (t.owner_group_id === dest.id) return null; // already the group's
      return { group_id: dest.id };
    }
    if (dest.isMe) return null; // moving into your own space: keep the owner
    if (t.owner_id === dest.id && t.owner_group_id == null) return null; // already theirs
    return { user_id: dest.id };
  };

  const pendingDest = pending ? destOwnerOf(pending.parentId) : null;
  const willTransfer = !!pending && targets.some((t) => transferFor(t, pendingDest));
  const destFolder = pending?.parentId != null ? items.find((i) => i.id === pending.parentId) : undefined;
  const willShare =
    !!destFolder &&
    targets.some((t) => !t.hidden) &&
    (destFolder.shared || destFolder.shared_with_group || destFolder.shared_with_me || !pendingDest || pendingDest.kind === "group" || !pendingDest.isMe);

  const run = async (newParentId: number | null) => {
    setBusy(true);
    let ok = 0;
    let transferFailed = false;
    let shareFailed = false;
    try {
      const dest = destOwnerOf(newParentId);
      for (const t of targets) {
        if ((t.parent_id ?? null) === newParentId) continue;
        await moveItem(t, newParentId);
        ok++;
        // Before any transfer: only the current owner may share the tree.
        if (newParentId != null && !t.hidden) {
          const moved = useVaultStore.getState().items.find((i) => i.id === t.id) ?? t;
          try {
            await inheritFolderAccess(moved, newParentId);
          } catch {
            shareFailed = true;
          }
        }
        const target = transferFor(t, dest);
        if (target) {
          // The item now lives in the destination; hand it to that tree's owner.
          // Keep the mover's own access so they don't lose sight of what they
          // just filed away. A failure here leaves the move intact.
          const moved = useVaultStore.getState().items.find((i) => i.id === t.id) ?? t;
          try {
            await transferOwnership(moved, target, true);
          } catch {
            transferFailed = true;
          }
        }
      }
      if (transferFailed) {
        toast.error("Spostato, ma la proprietà di alcuni elementi non è stata trasferita.");
      } else if (shareFailed) {
        toast.error(
          "Spostato, ma chi ha accesso alla cartella non vede ancora tutti gli elementi spostati: solo il proprietario o un admin può condividerli."
        );
      } else {
        toast.success(ok > 1 ? `${ok} elementi spostati.` : "Elemento spostato.");
      }
      onDone?.();
      onClose();
    } catch (e: any) {
      toast.error(e?.message ?? "Spostamento non consentito.");
    } finally {
      setBusy(false);
    }
  };

  const title =
    targets.length === 1
      ? `Sposta: ${metas[targets[0].id]?.title ?? ""}`
      : `Sposta ${targets.length} elementi`;

  const what =
    targets.length === 1 ? `"${metas[targets[0].id]?.title ?? ""}"` : `${targets.length} elementi`;

  return (
    <Modal title={title} onClose={onClose} busy={busy}>
      <div className="relative mb-3">
        <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
        <input
          className="input !pl-9"
          placeholder="Cerca cartella di destinazione..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          autoFocus
        />
      </div>
      <FolderTree
        roots={roots}
        flat={flat}
        query={query}
        size="md"
        rootDisabled={busy || allAlreadyIn(null)}
        isDisabled={(id) => busy || allAlreadyIn(id)}
        onPick={(id, path) => setPending({ parentId: id, label: path })}
      />

      {pending && (
        <ConfirmDialog
          title="Spostare qui?"
          message={
            `Spostare ${what} in ${pending.label}?` +
            (willTransfer && pendingDest
              ? ` La cartella appartiene a ${pendingDest.label}: la proprietà degli elementi spostati e del loro contenuto passerà a ${pendingDest.label}.`
              : "") +
            (willShare
              ? " Chi ha accesso alla cartella di destinazione vedrà anche gli elementi spostati, con gli stessi permessi; chi li vedeva già continua a vederli. Gli elementi nascosti restano privati."
              : "")
          }
          confirmLabel="Sposta"
          busyLabel="Spostamento…"
          // Await the move here so the confirm button shows its in-flight state
          // ("…") for the whole operation — the ownership transfer rewraps the
          // subtree and, with many items, is far from instant.
          onConfirm={() => run(pending.parentId)}
          onClose={() => setPending(null)}
        />
      )}
    </Modal>
  );
}
