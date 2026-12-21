import { FormEvent, useEffect, useState } from "react";
import { AuditInfo, ConflictNotice, HiddenToggle, Modal, isVersionConflict } from "../ui";
import type { ItemMeta, VaultItem } from "../../api/types";
import { useVaultStore } from "../../store/vaultStore";
import { toast } from "../../store/toastStore";
import { renderMarkdown } from "../../utils/markdown";
import { trustedHtml } from "../../trustedTypes";

export default function NoteDialog({
  item,
  parentId,
  forceHidden = false,
  onClose,
}: {
  item?: VaultItem;
  parentId: number | null;
  forceHidden?: boolean;
  onClose: () => void;
}) {
  const { metas, createItem, updateItemMeta, updateItemContent, getContent, loadAll } = useVaultStore();
  const existing = item ? metas[item.id] : undefined;
  // The version being edited (see CredentialDialog): moves only on an explicit
  // reload after a conflict.
  const [base, setBase] = useState(item);
  const [conflict, setConflict] = useState(false);
  const [unsaved, setUnsaved] = useState<{ title: string; body: string } | null>(null);
  const [title, setTitle] = useState(existing?.title ?? "");
  const [body, setBody] = useState("");
  const [loading, setLoading] = useState(!!item);
  const [preview, setPreview] = useState(!!item);
  const [hidden, setHidden] = useState(forceHidden);
  const [busy, setBusy] = useState(false);
  // Offline the vault is read-only: no Save that the store would refuse anyway.
  const offline = useVaultStore((s) => s.offline);
  const readOnly = offline || (item ? item.permission !== "write" : false);

  useEffect(() => {
    if (!item) return;
    getContent(item)
      .then((bytes) => setBody(new TextDecoder().decode(bytes)))
      .catch(() => toast.error("Impossibile caricare la nota."))
      .finally(() => setLoading(false));
  }, [item, getContent]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    setBusy(true);
    const bytes = new TextEncoder().encode(body);
    try {
      if (base) {
        await updateItemMeta(base, { ...(useVaultStore.getState().metas[base.id] ?? existing!), title });
        const fresh = useVaultStore.getState().items.find((i) => i.id === base.id) ?? base;
        await updateItemContent(fresh, bytes);
        toast.success("Nota aggiornata.");
      } else {
        await createItem("note", { title }, parentId, bytes, hidden);
        toast.success(hidden ? "Nota nascosta creata." : "Nota creata.");
      }
      onClose();
    } catch (err: any) {
      if (isVersionConflict(err)) setConflict(true);
      else toast.error(err?.message ?? "Errore di salvataggio.");
    } finally {
      setBusy(false);
    }
  };

  // The saved version goes into the editor; the user's text stays below to copy from.
  const loadLatest = async () => {
    await loadAll();
    const s = useVaultStore.getState();
    const fresh = s.items.find((i) => i.id === item!.id);
    if (!fresh) return; // gone: the vault page closes the dialog
    const latest = new TextDecoder().decode(await getContent(fresh));
    setUnsaved({ title, body });
    setTitle(s.metas[fresh.id]?.title ?? title);
    setBody(latest);
    setBase(fresh);
    setConflict(false);
  };
  return (
    <Modal title={item ? title || "Nota" : "Nuova nota"} onClose={onClose} wide>
      <form onSubmit={submit} className="flex h-full flex-col gap-3">
        {conflict && <ConflictNotice onReload={loadLatest} />}
        <input
          className="input"
          placeholder="Titolo *"
          required
          disabled={readOnly}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <div className="flex gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-800 w-fit">
          <button
            type="button"
            onClick={() => setPreview(false)}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${!preview ? "bg-white shadow dark:bg-slate-700" : "text-slate-500"}`}
          >
            Scrivi
          </button>
          <button
            type="button"
            onClick={() => setPreview(true)}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${preview ? "bg-white shadow dark:bg-slate-700" : "text-slate-500"}`}
          >
            Anteprima
          </button>
        </div>
        {loading ? (
          <div className="skeleton h-48 w-full" />
        ) : preview ? (
          <div
            className="markdown-body min-h-[200px] rounded-lg border border-slate-200 p-3 dark:border-slate-700"
            // Safe: renderMarkdown escapes ALL html before applying markdown.
            dangerouslySetInnerHTML={{ __html: trustedHtml(renderMarkdown(body)) }}
          />
        ) : (
          <textarea
            className="input min-h-[240px] flex-1 font-mono text-sm"
            placeholder="Markdown supportato: # titoli, **grassetto**, `codice`, liste, [link](https://...)"
            disabled={readOnly}
            value={body}
            onChange={(e) => setBody(e.target.value)}
          />
        )}
        {unsaved && (unsaved.body !== body || unsaved.title !== title) && (
          <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm dark:border-amber-700 dark:bg-amber-900/30">
            <p className="mb-2 font-medium">
              Caricata la versione aggiornata. Il tuo testo non salvato{unsaved.title !== title ? ` (titolo: "${unsaved.title}")` : ""}:
            </p>
            <textarea className="input min-h-[120px] font-mono text-sm" readOnly value={unsaved.body} aria-label="Testo non salvato" />
          </div>
        )}
        {!item && <HiddenToggle checked={hidden} onChange={setHidden} disabled={forceHidden} label="Nota nascosta" />}
        {item && <AuditInfo item={item} />}
        {!readOnly && (
          <div className="dialog-actions">
            <button type="button" className="btn-secondary" onClick={onClose}>Annulla</button>
            <button type="submit" className="btn-primary" disabled={busy || loading}>
              {busy ? "Salvataggio..." : "Salva"}
            </button>
          </div>
        )}
      </form>
    </Modal>
  );
}
