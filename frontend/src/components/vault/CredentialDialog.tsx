import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { Copy, Download, Eye, EyeOff, ExternalLink, MonitorUp, RefreshCw } from "lucide-react";
import { AuditInfo, ConflictNotice, HiddenToggle, Modal, isVersionConflict } from "../ui";
import AssociationsPanel from "./AssociationsPanel";
import type { ItemMeta, VaultItem } from "../../api/types";
import { useVaultStore } from "../../store/vaultStore";
import { useReauthStore } from "../../store/reauthStore";
import { toast } from "../../store/toastStore";
import { credentialLink, downloadRdpFile, openRdpSession, openWebLink } from "../../utils/credentialLinks";

function generatePassword(len = 20): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-=?@";
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  return Array.from(buf, (n) => chars[n % chars.length]).join("");
}

async function copyText(text: string, done: string) {
  await navigator.clipboard.writeText(text);
  toast.success(done);
}

/** Reveal gate: saved passwords stay hidden until explicitly confirmed —
 * prevents accidental shoulder-surfing. New items skip the gate. */
export default function CredentialDialog({
  item,
  parentId,
  forceHidden = false,
  onClose,
  onOpenItem,
}: {
  item?: VaultItem;
  parentId: number | null;
  forceHidden?: boolean;
  onClose: () => void;
  onOpenItem?: (item: VaultItem) => void;
}) {
  const { metas, createItem, updateItemMeta, loadAll } = useVaultStore();
  const existing = item ? metas[item.id] : undefined;
  // The version being edited. It moves only when the user loads the newer one
  // after a conflict: saving over whatever the poll brought in meanwhile would
  // silently drop a colleague's edit.
  const [base, setBase] = useState(item);
  const [conflict, setConflict] = useState(false);
  const [unsaved, setUnsaved] = useState<ItemMeta | null>(null);
  const [meta, setMeta] = useState<ItemMeta>(
    existing ?? { title: "", username: "", password: "", url: "", notes: "" }
  );
  const [revealed, setRevealed] = useState(!item); // gate only for saved items
  // A shown password hides again when the authorization window ends (or the
  // vault locks): seeing it must not outlast the right to copy it.
  const authorizedUntil = useReauthStore((s) => s.authorizedUntil);
  useEffect(() => {
    if (!item || !revealed) return;
    const left = authorizedUntil - Date.now();
    if (left <= 0) {
      setRevealed(false);
      return;
    }
    const t = setTimeout(() => setRevealed(false), left);
    return () => clearTimeout(t);
  }, [item, revealed, authorizedUntil]);
  const [hidden, setHidden] = useState(forceHidden);
  const [busy, setBusy] = useState(false);
  // Offline the whole vault is read-only (the store refuses every mutation), so
  // the form must not offer a Save that is guaranteed to fail.
  const offline = useVaultStore((s) => s.offline);
  const readOnly = offline || (item ? item.permission !== "write" : false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    setBusy(true);
    try {
      if (base) {
        await updateItemMeta(base, meta);
        toast.success("Credenziale aggiornata.");
      } else {
        await createItem("credential", meta, parentId, undefined, hidden);
        toast.success(hidden ? "Credenziale nascosta creata." : "Credenziale creata.");
      }
      onClose();
    } catch (err: any) {
      if (isVersionConflict(err)) setConflict(true);
      else toast.error(err?.message ?? "Errore di salvataggio.");
    } finally {
      setBusy(false);
    }
  };

  // After a conflict: the saved version goes into the form, what the user had
  // typed stays listed (field by field, copyable) to re-apply by hand.
  const loadLatest = async () => {
    await loadAll();
    const s = useVaultStore.getState();
    const fresh = s.items.find((i) => i.id === item!.id);
    if (!fresh) return; // gone: the vault page closes the dialog
    setUnsaved(meta);
    setMeta(s.metas[fresh.id] ?? meta);
    setBase(fresh);
    setConflict(false);
  };
  const unsavedFields = unsaved
    ? (["title", "username", "password", "url", "notes"] as const).filter((k) => (unsaved[k] ?? "") !== (meta[k] ?? ""))
    : [];
  const fieldLabel = { title: "Titolo", username: "Username", password: "Password", url: "URL", notes: "Note" };

  // Sensitive actions gated by the 5-minute authorization window.
  const revealPassword = async () => {
    try {
      await useReauthStore.getState().require("reveal");
    } catch {
      return;
    }
    setRevealed(true);
  };

  const copyPassword = async () => {
    if (!meta.password) return;
    try {
      await useReauthStore.getState().require("copy");
    } catch {
      return;
    }
    await copyText(meta.password, "Password copiata.");
  };

  // Grow the notes box to fit what is in it, up to half the viewport. Runs on
  // open (a saved note is there from the first paint) and on every edit. A
  // manual drag sets an inline height, which this would fight — so once the
  // user has resized by hand, auto-sizing stands down.
  const notesRef = useRef<HTMLTextAreaElement | null>(null);
  const notesResizedByHand = useRef(false);
  useEffect(() => {
    const el = notesRef.current;
    if (!el || notesResizedByHand.current) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, Math.round(window.innerHeight * 0.5))}px`;
  }, [meta.notes]);
  useEffect(() => {
    const el = notesRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    let last = el.offsetHeight;
    const obs = new ResizeObserver(() => {
      // Only a drag changes the height while the text is unchanged.
      if (el.offsetHeight !== last) notesResizedByHand.current = true;
      last = el.offsetHeight;
    });
    // Skip the programmatic sizing above: observe from the next frame.
    const id = requestAnimationFrame(() => {
      last = el.offsetHeight;
      obs.observe(el);
    });
    return () => {
      cancelAnimationFrame(id);
      obs.disconnect();
    };
  }, []);

  // Exactly one of web / rdp, or none (see credentialLink): the buttons below
  // follow it, and the vault row offers the same action from the list.
  const link = useMemo(() => credentialLink(meta.url), [meta.url]);
  const isWebUrl = link?.kind === "web";
  const rdpTarget = link?.kind === "rdp" ? link.target : null;

  const openUrl = () => {
    if (link?.kind === "web") openWebLink(link.url);
    else toast.error("Solo URL http/https.");
  };
  const openRdp = () => rdpTarget && openRdpSession(meta, rdpTarget);
  const downloadRdp = () => rdpTarget && downloadRdpFile(meta, rdpTarget);

  return (
    <Modal title={item ? (readOnly ? meta.title || "Credenziale" : "Modifica credenziale") : "Nuova credenziale"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        {conflict && <ConflictNotice onReload={loadLatest} />}
        {unsavedFields.length > 0 && (
          <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm dark:border-amber-700 dark:bg-amber-900/30">
            <p className="mb-2 font-medium">Caricata la versione aggiornata. Le tue modifiche non salvate:</p>
            <ul className="space-y-1">
              {unsavedFields.map((k) => (
                <li key={k} className="flex items-center gap-2">
                  <span className="min-w-0 flex-1 truncate">
                    <strong>{fieldLabel[k]}:</strong> {k === "password" ? "••••••••" : unsaved![k] || "(vuoto)"}
                  </span>
                  {unsaved![k] && (
                    <button
                      type="button"
                      className="btn-ghost !min-h-[32px] !px-2"
                      onClick={() => copyText(unsaved![k]!, `${fieldLabel[k]} ${k === "password" ? "copiata" : "copiato"}.`)}
                      aria-label={`Copia ${fieldLabel[k]}`}
                    >
                      <Copy size={15} />
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
        <div>
          <label className="label">Titolo *</label>
          <input
            className="input"
            required
            disabled={readOnly}
            value={meta.title}
            onChange={(e) => setMeta({ ...meta, title: e.target.value })}
          />
        </div>
        <div>
          <label className="label">Username</label>
          <div className="flex gap-2">
            <input
              className="input"
              disabled={readOnly}
              autoComplete="off"
              value={meta.username ?? ""}
              onChange={(e) => setMeta({ ...meta, username: e.target.value })}
            />
            {meta.username && (
              <button type="button" className="btn-secondary !px-3" onClick={() => copyText(meta.username!, "Username copiato.")} aria-label="Copia username">
                <Copy size={17} />
              </button>
            )}
          </div>
        </div>
        <div>
          <label className="label">Password</label>
          <div className="flex gap-2">
            <input
              className="input font-mono"
              type={revealed ? "text" : "password"}
              disabled={readOnly || !revealed}
              autoComplete="new-password"
              value={revealed ? meta.password ?? "" : meta.password ? "••••••••••••" : ""}
              onChange={(e) => setMeta({ ...meta, password: e.target.value })}
              aria-label={revealed ? "Password" : "Password nascosta"}
            />
            <button
              type="button"
              className="btn-secondary !px-3 shrink-0"
              onClick={() => (revealed ? setRevealed(false) : revealPassword())}
              aria-label={revealed ? "Nascondi password" : "Mostra password"}
              title={revealed ? "Nascondi" : "Mostra"}
            >
              {revealed ? <EyeOff size={17} /> : <Eye size={17} />}
            </button>
            {meta.password && (
              <button type="button" className="btn-secondary !px-3 shrink-0" onClick={copyPassword} aria-label="Copia password" title="Copia password">
                <Copy size={17} />
              </button>
            )}
            {!readOnly && revealed && (
              <button type="button" className="btn-secondary !px-3 shrink-0" onClick={() => setMeta({ ...meta, password: generatePassword() })} aria-label="Genera password" title="Genera password">
                <RefreshCw size={17} />
              </button>
            )}
          </div>
        </div>
        <div>
          <label className="label">URL</label>
          <div className="flex gap-2">
            <input
              className="input"
              disabled={readOnly}
              placeholder="https:// oppure rdp://"
              value={meta.url ?? ""}
              onChange={(e) => setMeta({ ...meta, url: e.target.value })}
            />
            {meta.url && (
              <>
                <button type="button" className="btn-secondary !px-3 shrink-0" onClick={() => copyText(meta.url!, "URL copiato.")} aria-label="Copia URL" title="Copia URL">
                  <Copy size={17} />
                </button>
                {/* Exactly one of the two, and neither when the URL is some
                    other scheme: an "open" button that can't open anything is
                    worse than no button. */}
                {isWebUrl && (
                  <button type="button" className="btn-secondary !px-3 shrink-0" onClick={openUrl} aria-label="Apri URL" title="Apri URL">
                    <ExternalLink size={17} />
                  </button>
                )}
                {rdpTarget && (
                  <>
                    <button
                      type="button"
                      className="btn-secondary !px-3 shrink-0"
                      onClick={openRdp}
                      aria-label="Apri sessione remota"
                      title={`Apri sessione — ${rdpTarget.host}:${rdpTarget.port}`}
                    >
                      <MonitorUp size={17} />
                    </button>
                    <button
                      type="button"
                      className="btn-secondary !px-3 shrink-0"
                      onClick={downloadRdp}
                      aria-label="Scarica file .rdp"
                      title="Scarica il file .rdp"
                    >
                      <Download size={17} />
                    </button>
                  </>
                )}
              </>
            )}
          </div>
          {rdpTarget && (
            <p className="mt-1.5 text-xs text-slate-400">
              Connessione remota a{" "}
              <strong>
                {rdpTarget.host}:{rdpTarget.port}
              </strong>
              . La password viene copiata negli appunti. Se la sessione non si avvia, installa
              l'handler RDP indicato in Impostazioni oppure usa il file .rdp.
            </p>
          )}
        </div>
        <div>
          <label className="label">Note</label>
          <textarea
            ref={notesRef}
            // Starts tall and grows with its content (see the effect above), so
            // a saved note is readable without scrolling a 80px slot. resize-y
            // keeps the drag handle: auto-sizing sets the floor, not the rule.
            className="input min-h-[200px] resize-y"
            disabled={readOnly}
            value={meta.notes ?? ""}
            onChange={(e) => setMeta({ ...meta, notes: e.target.value })}
          />
        </div>

        {item && (
          <AssociationsPanel
            item={item}
            side="credential"
            onOpenItem={onOpenItem}
            readOnly={readOnly}
          />
        )}

        {item && <AuditInfo item={item} />}

        {!item && <HiddenToggle checked={hidden} onChange={setHidden} disabled={forceHidden} label="Credenziale nascosta" />}

        {!readOnly && (
          <div className="dialog-actions">
            <button type="button" className="btn-secondary" onClick={onClose}>Annulla</button>
            <button type="submit" className="btn-primary" disabled={busy}>
              {busy ? "Salvataggio..." : "Salva"}
            </button>
          </div>
        )}
      </form>
    </Modal>
  );
}
