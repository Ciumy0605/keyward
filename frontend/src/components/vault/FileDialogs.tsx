import { useEffect, useRef, useState } from "react";
import { Download, FileUp, Pencil } from "lucide-react";
import { AuditInfo, HiddenToggle, Modal } from "../ui";
import AssociationsPanel from "./AssociationsPanel";
import RenameDialog from "./RenameDialog";
import type { VaultItem } from "../../api/types";
import { useVaultStore } from "../../store/vaultStore";
import { toast } from "../../store/toastStore";
import {
  isExecutable,
  MAX_FILE_BYTES,
  bytesToObjectUrl, previewMime, looksLikePdf,
  downloadBytes,
  formatBytes,
  isImage,
  isPdf,
  isText,
} from "../../utils/files";

export function FileUploadDialog({
  parentId,
  forceHidden = false,
  initialFiles,
  onClose,
}: {
  parentId: number | null;
  forceHidden?: boolean;
  /** Files handed in from a drag-and-drop onto the page: uploaded automatically
   * as soon as the dialog opens, so a drop is a single gesture. */
  initialFiles?: File[];
  onClose: () => void;
}) {
  const createItem = useVaultStore((s) => s.createItem);
  const items = useVaultStore((s) => s.items);
  const metas = useVaultStore((s) => s.metas);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState("");
  const [hidden, setHidden] = useState(forceHidden);
  const inputRef = useRef<HTMLInputElement>(null);
  const autoStarted = useRef(false);

  const upload = async (files: FileList | File[] | null) => {
    if (!files?.length) return;
    setBusy(true);
    let ok = 0;
    for (const file of Array.from(files)) {
      if (file.size > MAX_FILE_BYTES) {
        toast.error(`${file.name}: supera il limite di ${formatBytes(MAX_FILE_BYTES)}.`);
        continue;
      }
      // A vault holds credentials and the documents that go with them, not
      // programs. An executable stored here is one nobody can inspect — it is
      // encrypted — sitting in a folder a whole team can reach, which makes the
      // vault a distribution channel rather than a safe.
      if (isExecutable(file.name)) {
        toast.error(`${file.name}: i file eseguibili non possono essere caricati nel vault.`);
        continue;
      }
      // Skip a file whose name already exists in this folder.
      const wanted = file.name.trim().toLowerCase();
      const dup = items.some(
        (i) =>
          i.item_type === "file" &&
          (i.parent_id ?? null) === (parentId ?? null) &&
          (metas[i.id]?.title ?? "").trim().toLowerCase() === wanted
      );
      if (dup) {
        toast.error(`${file.name}: esiste già un file con questo nome in questa cartella.`);
        continue;
      }
      setProgress(`Cifratura di ${file.name}...`);
      let bytes: Uint8Array;
      try {
        bytes = new Uint8Array(await file.arrayBuffer());
      } catch {
        // The browser's own text here is English and technical (NotReadableError).
        toast.error(`${file.name}: il browser non riesce a leggere il file. Verifica che sia salvato sul PC e non bloccato da un altro programma.`);
        continue;
      }
      try {
        await createItem(
          "file",
          { title: file.name, filename: file.name, mime: file.type || "application/octet-stream", size: file.size },
          parentId,
          bytes,
          hidden
        );
        ok++;
      } catch (err: any) {
        toast.error(`${file.name}: ${err?.message ?? "errore"}`);
      }
    }
    setBusy(false);
    if (ok) {
      toast.success(`${ok} file caricati (cifrati nel browser).`);
      onClose();
    }
  };

  // A drag-and-drop already chose the files, so upload them straight away
  // (once) rather than making the user pick them again inside the dialog.
  useEffect(() => {
    if (autoStarted.current || !initialFiles?.length) return;
    autoStarted.current = true;
    void upload(initialFiles);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Modal title="Carica file" onClose={onClose} busy={busy}>
      <div
        className="flex min-h-[180px] cursor-pointer flex-col items-center justify-center gap-3 rounded-xl border-2 border-dashed border-slate-300 p-6 text-center hover:border-accent-500 dark:border-slate-700"
        onClick={() => inputRef.current?.click()}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          // Handled here; keep it from also reaching the global drop zone.
          e.stopPropagation();
          upload(e.dataTransfer.files);
        }}
      >
        <FileUp size={32} className="text-slate-400" />
        <p className="text-sm text-slate-500">
          Trascina qui i file o tocca per selezionare.
          <br />
          Max {formatBytes(MAX_FILE_BYTES)} per file — cifrati end-to-end nel browser.
        </p>
        {busy && <p className="text-sm font-medium text-accent-600">{progress}</p>}
        <input
          ref={inputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => upload(e.target.files)}
        />
      </div>
      <div className="mt-4">
        <HiddenToggle
          checked={hidden}
          onChange={setHidden}
          disabled={forceHidden || busy}
          label="File nascosto"
        />
      </div>
    </Modal>
  );
}

const MOBILE = () => window.innerWidth < 640;

export function FilePreviewDialog({
  item,
  onClose,
  onOpenItem,
}: {
  item: VaultItem;
  onClose: () => void;
  onOpenItem?: (item: VaultItem) => void;
}) {
  const { metas, getContent, items } = useVaultStore();
  const meta = metas[item.id];
  const [bytes, setBytes] = useState<Uint8Array | null>(null);
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [renaming, setRenaming] = useState(false);
  const name = meta?.filename ?? meta?.title ?? "file";
  const mime = meta?.mime ?? "application/octet-stream";
  const image = isImage(name, mime);
  const pdf = isPdf(name, mime);
  const text = isText(name, mime);
  // Mobile: inline preview only for images; the rest goes straight to download.
  const canPreview = image || (!MOBILE() && (pdf || text));

  useEffect(() => {
    let objectUrl: string | null = null;
    getContent(item)
      .then((b) => {
        setBytes(b);
        // Il PDF va anche nell'iframe, quindi è l'unico che vale la pena
        // verificare nei byte: `isPdf()` si accontenta dell'estensione del nome,
        // e un file che dichiara di essere un PDF senza esserlo non ha motivo di
        // finire in un frame. Chi lo vuole comunque usa il download.
        if (pdf && !looksLikePdf(b)) {
          setError("Il file non sembra un PDF: usa il download per aprirlo.");
          return;
        }
        if (image || pdf) {
          // Il tipo viene dal ramo, non dai metadati: vedi previewMime().
          objectUrl = bytesToObjectUrl(b, previewMime(pdf ? "pdf" : "image", mime));
          setUrl(objectUrl);
        }
      })
      .catch(() => setError("Impossibile decifrare il file."));
    return () => {
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [item.id]);

  const credentials = items.filter((i) => i.item_type === "credential");

  return (
    <Modal title={name} onClose={onClose} wide>
      {error && <p className="text-sm text-red-600">{error}</p>}
      {!bytes && !error && <div className="skeleton h-64 w-full" />}
      {bytes && (
        <div className="space-y-4">
          {canPreview ? (
            image && url ? (
              <img src={url} alt={name} className="mx-auto max-h-[60vh] max-w-full rounded-lg" />
            ) : pdf && url ? (
              // NIENTE sandbox, e non per dimenticanza: `sandbox="allow-scripts"`
              // (l'unica combinazione che negherebbe l'accesso al nostro origin)
              // spegne il visore PDF di Chrome — provato, l'iframe resta vuoto.
              // Quello che rende sicuro questo frame è che il blob non può più
              // essere HTML: previewMime() forza application/pdf, e i byte sono
              // verificati sopra. Un PDF non eredita l'origin come farebbe un
              // documento HTML.
              <iframe src={url} title={name} className="h-[60vh] w-full rounded-lg border border-slate-200 dark:border-slate-700" />
            ) : text ? (
              <pre className="max-h-[60vh] overflow-auto rounded-lg bg-slate-100 p-3 text-sm dark:bg-slate-800">
                {new TextDecoder().decode(bytes)}
              </pre>
            ) : null
          ) : (
            <p className="rounded-lg bg-slate-100 p-4 text-center text-sm text-slate-500 dark:bg-slate-800">
              Anteprima non disponibile{MOBILE() ? " su mobile" : ""} per questo tipo di file.
            </p>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-400">{formatBytes(bytes.length)}</span>
            <div className="flex gap-2">
              {/* Right where the name is on screen: a file was the one thing in
                  the vault with no way to be renamed at all. */}
              {item.permission === "write" && (
                <button className="btn-secondary" onClick={() => setRenaming(true)}>
                  <Pencil size={17} /> Rinomina
                </button>
              )}
              <button className="btn-primary" onClick={() => downloadBytes(bytes, name, mime)}>
                <Download size={17} /> Scarica
              </button>
            </div>
          </div>
          <AssociationsPanel item={item} side="file" onOpenItem={onOpenItem} />
          <AuditInfo item={item} />
        </div>
      )}
      {renaming && <RenameDialog item={item} onClose={() => setRenaming(false)} />}
    </Modal>
  );
}
