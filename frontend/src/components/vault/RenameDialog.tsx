import { FormEvent, useState } from "react";
import { Modal } from "../ui";
import type { VaultItem } from "../../api/types";
import { useVaultStore } from "../../store/vaultStore";
import { toast } from "../../store/toastStore";
import { extOf } from "../../utils/files";

const LABEL: Record<VaultItem["item_type"], { what: string; placeholder: string }> = {
  folder: { what: "cartella", placeholder: "Nome cartella" },
  credential: { what: "credenziale", placeholder: "Nome credenziale" },
  note: { what: "nota", placeholder: "Titolo nota" },
  file: { what: "file", placeholder: "Nome file" },
};

/** Rename anything in the vault.
 *
 * One dialog for every type on purpose: a name is a name, and having folders
 * renamed from one place while a file could not be renamed at all is the gap
 * this closes. Only the encrypted metadata changes — the item keeps its id, its
 * keys, its shares and its content, so nothing has to be re-wrapped.
 *
 * Write permission is what the server checks (PATCH /items/{id} refuses without
 * it); the caller shows this dialog only where that is already true.
 */
export default function RenameDialog({
  item,
  onClose,
  onRenamed,
}: {
  item: VaultItem;
  onClose: () => void;
  /** Called after a successful rename, e.g. to refresh a title on screen. */
  onRenamed?: (name: string) => void;
}) {
  const items = useVaultStore((s) => s.items);
  const metas = useVaultStore((s) => s.metas);
  const updateItemMeta = useVaultStore((s) => s.updateItemMeta);
  const meta = metas[item.id] ?? {};
  const current = (item.item_type === "file" ? meta.filename ?? meta.title : meta.title) ?? "";
  const [name, setName] = useState(current);
  const [busy, setBusy] = useState(false);
  const { what, placeholder } = LABEL[item.item_type];

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const next = name.trim();
    if (!next || next === current) {
      onClose();
      return;
    }
    // Creating a folder or uploading a file refuses a name already taken in the
    // same place; renaming has to refuse it too, or the rule holds only until
    // someone renames around it. Credentials and notes are free to repeat: two
    // servers legitimately have a "root" login.
    if (item.item_type === "folder" || item.item_type === "file") {
      const wanted = next.toLowerCase();
      const clash = items.some(
        (i) =>
          i.id !== item.id &&
          i.item_type === item.item_type &&
          (i.parent_id ?? null) === (item.parent_id ?? null) &&
          ((metas[i.id]?.title ?? "").trim().toLowerCase() === wanted ||
            (metas[i.id]?.filename ?? "").trim().toLowerCase() === wanted)
      );
      if (clash) {
        toast.error(
          item.item_type === "folder"
            ? "Esiste già una cartella con questo nome in questa posizione."
            : "Esiste già un file con questo nome in questa cartella."
        );
        return;
      }
    }
    setBusy(true);
    try {
      if (item.item_type === "file") {
        // The extension decides how the file opens once downloaded, so a name
        // typed without one keeps the one it already had: renaming
        // "scan_001.pdf" to "Contratto" must not produce a file the system no
        // longer knows how to open. `filename` is what a download is named,
        // `title` is what the vault shows — both follow the new name.
        const keptExt = extOf(next) ? "" : extOf(current) ? `.${extOf(current)}` : "";
        const filename = next + keptExt;
        await updateItemMeta(item, { ...meta, title: filename, filename });
        onRenamed?.(filename);
      } else {
        await updateItemMeta(item, { ...meta, title: next });
        onRenamed?.(next);
      }
      toast.success("Nome aggiornato.");
      onClose();
    } catch (err: any) {
      toast.error(err?.message ?? "Rinomina non riuscita.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Rinomina ${what}`} onClose={onClose} busy={busy}>
      <form onSubmit={submit} className="space-y-4">
        <input
          className="input"
          placeholder={placeholder}
          required
          autoFocus
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <p className="text-xs text-slate-400">
          Cambia solo il nome: contenuto, condivisioni e permessi restano invariati.
        </p>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Annulla
          </button>
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "..." : "Rinomina"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
