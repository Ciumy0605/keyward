import { create } from "zustand";
import { api } from "../api/client";
import { useVaultStore } from "./vaultStore";
import { toast } from "./toastStore";
import { csvToCredentials } from "../utils/csv";
import {
  classifyFile,
  extOf,
  isExecutable,
  isImage,
  isImportable,
  isKnownType,
  isPdf,
  MAX_FILE_BYTES,
} from "../utils/files";

/**
 * Import runs here, outside the page component, so it keeps going (and keeps
 * appending to the log) when the user navigates away and back. It cannot
 * survive a full page reload: the work is driven by browser `File` objects,
 * which can't be restored after a refresh.
 *
 * All work stays client-side: files are read, classified and encrypted in the
 * browser; the server only ever receives ciphertext.
 */

// The log is mirrored to sessionStorage so a page reload still shows what was
// imported. The import itself cannot resume after a reload (it is driven by
// browser File objects), so a run that was in flight is marked as interrupted.
const LOG_KEY = "vault_import_log";
const RUNNING_KEY = "vault_import_running";

function persistLog(log: string[]) {
  try {
    sessionStorage.setItem(LOG_KEY, JSON.stringify(log));
  } catch {
    /* quota / disabled storage: the in-memory log still works */
  }
}

function persistRunning(running: boolean) {
  try {
    if (running) sessionStorage.setItem(RUNNING_KEY, "1");
    else sessionStorage.removeItem(RUNNING_KEY);
  } catch {
    /* ignore */
  }
}

function restoreLog(): string[] {
  try {
    const raw = sessionStorage.getItem(LOG_KEY);
    const log: string[] = raw ? JSON.parse(raw) : [];
    if (sessionStorage.getItem(RUNNING_KEY) === "1") {
      // The reload killed the run: say so instead of leaving a log that looks
      // complete. Items already created before the reload stay in the vault.
      log.push("⚠ Import interrotto dal ricaricamento della pagina.");
      sessionStorage.removeItem(RUNNING_KEY);
      persistLog(log);
    }
    return log;
  } catch {
    return [];
  }
}

/** Best-effort MIME for an imported attachment (better preview than octet). */
function guessMime(name: string): string {
  if (isPdf(name)) return "application/pdf";
  if (isImage(name)) {
    const e = extOf(name);
    return `image/${e === "jpg" ? "jpeg" : e || "png"}`;
  }
  return "application/octet-stream";
}

type CreateItem = ReturnType<typeof useVaultStore.getState>["createItem"];
type EnsureFolder = (root: number | null, path: string[]) => Promise<number | null>;

async function importGeneric(
  root: number | null,
  name: string,
  bytes: Uint8Array,
  dirPath: string[],
  ensureFolder: EnsureFolder,
  createItem: CreateItem,
  append: (s: string) => void
) {
  if (bytes.length > MAX_FILE_BYTES) {
    append(`✗ ${name}: troppo grande, saltato.`);
    return;
  }
  // Reached from inside an archive, where nothing was vetted at selection time.
  if (isExecutable(name)) {
    append(`✗ ${name}: eseguibile, non importato.`);
    return;
  }
  const parent = await ensureFolder(root, dirPath);
  const cls = classifyFile(name);
  if (cls === "credential-csv") {
    const creds = csvToCredentials(new TextDecoder().decode(bytes));
    if (creds.length) {
      for (const c of creds) {
        const sub = await ensureFolder(root, [...dirPath, ...c.folderPath]);
        await createItem("credential", c.meta, sub);
      }
      append(`✓ ${name}: ${creds.length} credenziali.`);
      return;
    }
  }
  if (cls === "note-text") {
    await createItem("note", { title: name }, parent, new TextEncoder().encode(new TextDecoder().decode(bytes)));
    append(`✓ ${name}: nota.`);
    return;
  }
  if (!isKnownType(name)) append(`• ${name}: tipo sconosciuto (.${extOf(name)}), allegato.`);
  await createItem(
    "file",
    { title: name, filename: name, mime: "application/octet-stream", size: bytes.length },
    parent,
    bytes
  );
  append(`✓ ${name}: allegato cifrato.`);
}

/** A file queued for import. `password` only applies to .kdbx and is per file:
 * a batch of KeePass databases rarely shares one master password, and an empty
 * string means "this database has no password". */
export interface ImportFile {
  file: File;
  password?: string;
}

interface ImportState {
  running: boolean;
  log: string[];
  /** Fire-and-forget: callers must NOT await it, so the confirm dialog can close
   * immediately while the import continues in the background. */
  start: (files: ImportFile[], destination: number | null) => Promise<void>;
  clear: () => void;
}

export const useImportStore = create<ImportState>((set, get) => ({
  running: false,
  log: restoreLog(),

  clear: () => {
    persistLog([]);
    set({ log: [] });
  },

  start: async (files, root) => {
    if (get().running) return; // one import at a time
    persistLog([]);
    persistRunning(true);
    set({ running: true, log: [] });
    const append = (line: string) =>
      set((s) => {
        const log = [...s.log, line];
        persistLog(log);
        return { log };
      });
    const createItem = useVaultStore.getState().createItem;

    // Folder cache: path -> folder item id (creates missing levels under root).
    const folderIds = new Map<string, number>();
    const ensureFolder: EnsureFolder = async (rootId, path) => {
      let parent = rootId;
      let acc = `${rootId ?? "root"}`;
      for (const segment of path) {
        acc += "/" + segment;
        if (folderIds.has(acc)) {
          parent = folderIds.get(acc)!;
          continue;
        }
        const st = useVaultStore.getState();
        const existing = st.items.find(
          (i) => i.item_type === "folder" && i.parent_id === parent && st.metas[i.id]?.title === segment
        );
        if (existing) {
          folderIds.set(acc, existing.id);
          parent = existing.id;
          continue;
        }
        const created = await createItem("folder", { title: segment }, parent);
        folderIds.set(acc, created.id);
        parent = created.id;
      }
      return parent;
    };

    try {
      for (const { file, password } of files) {
        const ext = extOf(file.name);
        // The page filters the selection, but the store is what actually writes
        // to the vault: anything else that reaches here is refused outright
        // rather than filed away as an attachment.
        if (!isImportable(file.name)) {
          append(`✗ ${file.name}: tipo non importabile, saltato.`);
          continue;
        }
        if (ext === "kdbx") {
          append(`→ KeePass ${file.name}...`);
          const { parseKdbx } = await import("../utils/kdbx");
          let creds;
          try {
            creds = await parseKdbx(await file.arrayBuffer(), password ?? "");
          } catch (e: any) {
            append(`✗ ${file.name}: ${e?.message ?? e}`);
            toast.error(e?.message ?? "Import KeePass fallito.");
            continue;
          }
          let attachCount = 0;
          for (const c of creds) {
            const parent = await ensureFolder(root, c.folderPath);
            const cred = await createItem("credential", c.meta, parent);
            for (const att of c.attachments) {
              if (att.bytes.length > MAX_FILE_BYTES) {
                append(`  • allegato "${att.name}" troppo grande, saltato.`);
                continue;
              }
              try {
                const fileItem = await createItem(
                  "file",
                  { title: att.name, filename: att.name, mime: guessMime(att.name), size: att.bytes.length },
                  parent,
                  att.bytes
                );
                await api.post("/api/vault/associations", {
                  file_item_id: fileItem.id,
                  credential_item_id: cred.id,
                  // "verified" is not a status the API accepts, so every one of
                  // these calls was rejected and the attachment arrived with no
                  // link to the entry it came from.
                  status: "confirmed",
                  source: "import",
                });
                attachCount++;
              } catch {
                append(`  • allegato "${att.name}" non importato.`);
              }
            }
          }
          append(
            `✓ ${file.name}: ${creds.length} credenziali importate` +
              (attachCount ? ` (+${attachCount} allegati).` : ".")
          );
        } else if (ext === "zip") {
          append(`→ Estrazione ${file.name}...`);
          const { unzipSync } = await import("fflate");
          const entries = unzipSync(new Uint8Array(await file.arrayBuffer()));
          // Our own export (utils/export.ts) writes a credenziali.csv per folder
          // and, when there are several, credenziali-tutte.csv with all of them
          // again. Each CSV already holds the full folder path (Group column), so
          // exactly one is imported, from the top: the combined one when present.
          const paths = Object.keys(entries);
          const isOwnCsv = (p: string) =>
            p === "credenziali-tutte.csv" || p === "credenziali.csv" || p.endsWith("/credenziali.csv");
          const combined = paths.includes("credenziali-tutte.csv");
          for (const [path, bytes] of Object.entries(entries)) {
            if (path.endsWith("/") || bytes.length === 0) continue;
            if (isOwnCsv(path)) {
              if (combined && path !== "credenziali-tutte.csv") continue;
              await importGeneric(root, path.split("/").pop()!, bytes, [], ensureFolder, createItem, append);
              continue;
            }
            const parts = path.split("/").filter(Boolean);
            const fname = parts.pop()!;
            await importGeneric(root, fname, bytes, parts, ensureFolder, createItem, append);
          }
        } else if (ext === "csv") {
          const creds = csvToCredentials(await file.text());
          if (!creds.length) {
            append(`✗ ${file.name}: nessuna credenziale riconosciuta.`);
            continue;
          }
          for (const c of creds) {
            const parent = await ensureFolder(root, c.folderPath);
            await createItem("credential", c.meta, parent);
          }
          append(`✓ ${file.name}: ${creds.length} credenziali.`);
        } else {
          await importGeneric(
            root,
            file.name,
            new Uint8Array(await file.arrayBuffer()),
            [],
            ensureFolder,
            createItem,
            append
          );
        }
      }
      append("— Import completato —");
      toast.success("Import completato.");
    } catch (e: any) {
      append(`✗ Errore: ${e?.message ?? e}`);
      toast.error("Errore durante l'import.");
    } finally {
      persistRunning(false);
      set({ running: false });
    }
  },
}));
