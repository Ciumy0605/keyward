import { useEffect, useRef, useState } from "react";
import { Ban, FileArchive, FileKey2, FileSpreadsheet, FolderTree as TreeIcon, Search, Upload, X } from "lucide-react";
import { useVaultStore } from "../store/vaultStore";
import { useImportStore } from "../store/importStore";
import { useDropStore } from "../store/dropStore";
import { ConfirmDialog } from "../components/ui";
import FolderTree, { useFolderTree } from "../components/vault/FolderTree";
import { extOf, isImportable } from "../utils/files";

export default function ImportPage() {
  // The vault gate lives in App's Protected wrapper now: it guards every page.
  return <ImportContent />;
}

/** All import work happens client-side and lives in `importStore`, so it keeps
 * running (and logging) if the user leaves this page. The import NEVER starts on
 * file selection — the user configures destination and (for .kdbx) the file
 * password, then confirms explicitly. */
/** A queued file plus its own KeePass password. Keyed by a counter rather than
 * by array index: removing one file must not shift everyone else's password
 * onto the wrong row. */
interface Picked {
  key: number;
  file: File;
  password: string;
}

/** A file the import will not take, kept on screen with the reason. */
interface Rejected {
  key: number;
  name: string;
}

let pickCounter = 0;

function ImportContent() {
  const { items, metas } = useVaultStore();
  const running = useImportStore((s) => s.running);
  const log = useImportStore((s) => s.log);
  const start = useImportStore((s) => s.start);
  const [selected, setSelected] = useState<Picked[]>([]);
  const [rejected, setRejected] = useState<Rejected[]>([]);
  const [destination, setDestination] = useState<number | null>(null);
  const [destQuery, setDestQuery] = useState("");
  const [confirming, setConfirming] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const { roots, flat } = useFolderTree(items, metas);

  const destLabel =
    destination == null ? "Radice del vault" : flat.find((f) => f.id === destination)?.path ?? "?";

  /** Take what the import can actually handle and say what it turned away.
   * Rejected files are listed rather than dropped in silence: a file that
   * vanishes on selection reads as a broken page. */
  const addFiles = (files: File[]) => {
    if (!files.length) return;
    const ok: Picked[] = [];
    const bad: Rejected[] = [];
    for (const file of files) {
      if (isImportable(file.name)) ok.push({ key: ++pickCounter, file, password: "" });
      else bad.push({ key: ++pickCounter, name: file.name });
    }
    if (ok.length) setSelected((prev) => [...prev, ...ok]);
    if (bad.length) setRejected((prev) => [...prev, ...bad]);
  };

  const pick = (files: FileList | null) => {
    if (files?.length) addFiles(Array.from(files));
  };

  // Files dropped anywhere on the window (handled by the global drop zone) get
  // appended to the selection here, exactly as if dropped on the box above.
  const dropped = useDropStore((s) => s.files);
  const clearDropped = useDropStore((s) => s.clear);
  useEffect(() => {
    if (!dropped.length) return;
    addFiles(dropped);
    clearDropped();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dropped, clearDropped]);

  /** Hand the files to the store and return immediately: the confirm dialog
   * closes right away and the import continues in the background. */
  const launch = () => {
    void start(
      selected.map(({ file, password }) => ({ file, password })),
      destination
    );
    setSelected([]);
    setRejected([]);
  };

  return (
    <div>
      <h1 className="mb-1 text-xl font-bold">Import</h1>
      <p className="mb-5 text-sm text-slate-500">
        I file vengono letti e cifrati nel browser: al server arriva solo il testo cifrato.
      </p>

      <button
        className="card flex w-full cursor-pointer flex-col items-center gap-3 border-2 border-dashed border-slate-300 p-8 text-center hover:border-accent-500 dark:border-slate-700"
        onClick={() => inputRef.current?.click()}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          // Handled here; keep it from also reaching the global drop zone.
          e.stopPropagation();
          pick(e.dataTransfer.files);
        }}
      >
        <Upload size={30} className="text-slate-400" />
        <p className="text-sm text-slate-500">
          Trascina o seleziona: <strong>KeePass .kdbx</strong>, CSV (Passbolt, KeePass, Bitwarden)
          o ZIP che li contenga.
        </p>
        <p className="text-xs text-slate-400">
          Questa pagina importa credenziali e cartelle. Per un singolo documento usa
          “Nuovo file” dal vault.
        </p>
      </button>
      <input
        ref={inputRef}
        type="file"
        multiple
        accept=".kdbx,.csv,.zip"
        className="hidden"
        onChange={(e) => pick(e.target.files)}
      />

      {rejected.length > 0 && (
        <div className="card mt-4 border-amber-500/40 p-4">
          <p className="mb-2 flex items-center gap-2 text-sm font-semibold text-amber-600 dark:text-amber-400">
            <Ban size={15} /> Non importabili
          </p>
          <ul className="space-y-1">
            {rejected.map((r) => (
              <li key={r.key} className="flex items-center gap-2 text-sm text-slate-500">
                <span className="truncate line-through">{r.name}</span>
                <button
                  className="ml-auto shrink-0 text-slate-400 hover:text-slate-600"
                  onClick={() => setRejected((s) => s.filter((x) => x.key !== r.key))}
                  aria-label="Togli dall'elenco"
                >
                  <X size={15} />
                </button>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-slate-400">
            L’import accetta solo .kdbx, .csv e .zip. I documenti singoli si aggiungono dal vault
            con “Nuovo file”, dove scegli cartella, nome e destinatari.
          </p>
        </div>
      )}

      {selected.length > 0 && (
        <div className="card mt-5 space-y-4 p-4">
          <div>
            <p className="mb-2 text-sm font-semibold">File selezionati</p>
            <ul className="space-y-1.5">
              {selected.map((p) => {
                const ext = extOf(p.file.name);
                return (
                  <li key={p.key} className="rounded-lg bg-slate-100 px-2.5 py-1.5 text-sm dark:bg-slate-800">
                    <div className="flex items-center gap-2">
                      {ext === "kdbx" ? (
                        <FileKey2 size={15} className="shrink-0 text-accent-600" />
                      ) : ext === "csv" ? (
                        <FileSpreadsheet size={15} className="shrink-0 text-accent-600" />
                      ) : (
                        <FileArchive size={15} className="shrink-0 text-violet-500" />
                      )}
                      <span className="truncate">{p.file.name}</span>
                      <button
                        className="ml-auto shrink-0 text-slate-400 hover:text-red-500"
                        onClick={() => setSelected((s) => s.filter((x) => x.key !== p.key))}
                        aria-label="Rimuovi"
                      >
                        <X size={15} />
                      </button>
                    </div>
                    {/* One password per .kdbx: a batch of KeePass databases
                        rarely shares a master password, and a database without
                        one must be importable with the field left empty. */}
                    {ext === "kdbx" && (
                      <div className="mt-1.5">
                        <input
                          type="password"
                          className="input !py-1.5 !text-sm"
                          autoComplete="off"
                          placeholder="Password del database (vuoto se non ne ha)"
                          aria-label={`Password di ${p.file.name}`}
                          value={p.password}
                          onChange={(e) =>
                            setSelected((s) =>
                              s.map((x) => (x.key === p.key ? { ...x, password: e.target.value } : x))
                            )
                          }
                        />
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>

          <div>
            <label className="label">Cartella di destinazione</label>
            <p className="mb-2 text-sm">
              Destinazione: <span className="font-medium text-accent-600">{destLabel}</span>
            </p>
            <div className="relative mb-2">
              <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                className="input !pl-9"
                placeholder="Cerca cartella..."
                value={destQuery}
                onChange={(e) => setDestQuery(e.target.value)}
                aria-label="Cerca cartella di destinazione"
              />
            </div>
            <div className="thin-scroll max-h-56 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-700">
              <FolderTree
                roots={roots}
                flat={flat}
                query={destQuery}
                selectedId={destination}
                onPick={(id) => setDestination(id)}
                emptyLabel="Nessuna cartella disponibile."
              />
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Le cartelle interne ai file importati vengono ricreate qui sotto.
            </p>
          </div>

          <div className="flex justify-end gap-2">
            <button
              className="btn-secondary"
              onClick={() => {
                setSelected([]);
                setRejected([]);
              }}
              disabled={running}
            >
              Annulla
            </button>
            {/* No password gate: a .kdbx with no master password is legitimate,
                and blocking the button made it impossible to import. A wrong or
                missing one fails that single file and the run continues. */}
            <button className="btn-primary" disabled={running} onClick={() => setConfirming(true)}>
              {running ? "Import in corso..." : "Avvia import"}
            </button>
          </div>
        </div>
      )}

      {(running || log.length > 0) && (
        <div className="card mt-5 p-4">
          <p className="mb-2 flex items-center gap-2 text-sm font-semibold">
            <TreeIcon size={16} /> Log import {running && <span className="text-accent-600">(in corso...)</span>}
          </p>
          <pre className="max-h-72 overflow-y-auto whitespace-pre-wrap text-xs text-slate-500">{log.join("\n")}</pre>
        </div>
      )}

      {confirming && (
        <ConfirmDialog
          title="Avviare l'import?"
          message={`Verranno importati ${selected.length} file nella destinazione scelta. Gli elementi vengono cifrati nel browser prima dell'invio.`}
          confirmLabel="Importa"
          onConfirm={launch}
          onClose={() => setConfirming(false)}
        />
      )}
    </div>
  );
}
