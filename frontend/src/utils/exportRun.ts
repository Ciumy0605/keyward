/**
 * Shared entry points for every export in the UI.
 *
 * Export decrypts the vault into PLAINTEXT, so every path here goes through the
 * master-password window and is recorded in the audit log. The exported data
 * never leaves the browser — only the audit note is sent to the server.
 */
import { api } from "../api/client";
import type { VaultItem } from "../api/types";
import { useVaultStore } from "../store/vaultStore";
import { useReauthStore } from "../store/reauthStore";
import { toast } from "../store/toastStore";
import {
  buildCredentialsCsv,
  buildSingleCredentialCsv,
  buildVaultZip,
  commonBasePath,
} from "./export";
import { downloadBytes } from "./files";

/**
 * Always ask for the master password, ignoring the 5-minute convenience window.
 * That window is earned by small actions (copying one password); it must not
 * silently authorise dumping the whole vault in plaintext. Throws if cancelled.
 */
async function gate(): Promise<void> {
  await useReauthStore.getState().require("export", true);
}

function audit(format: string, count: number): void {
  api.post("/api/audit/export", { format, items: count }).catch(() => undefined);
}

/** Selected ids + everything underneath them. */
function expandScope(ids: number[]): Set<number> {
  const { descendantsOf } = useVaultStore.getState();
  const scope = new Set<number>(ids);
  for (const id of ids) descendantsOf(id).forEach((d) => scope.add(d.id));
  return scope;
}

function slug(name: string): string {
  return (name || "export").replace(/[\\/:*?"<>|\s]+/g, "-").slice(0, 60);
}

/**
 * ZIP export. `ids` limits it to those items and their subtree; omit for the
 * whole vault. Returns false if the user cancelled the password prompt.
 */
export async function runExportZip(ids?: number[], filename?: string): Promise<boolean> {
  try {
    await gate();
  } catch {
    return false;
  }
  const { items, metas, getContent } = useVaultStore.getState();
  const scope = ids ? expandScope(ids) : undefined;
  // Write relative to what was selected: picking a few credentials out of
  // "Clienti / ACME" must not rebuild that path inside the archive.
  const base = ids ? commonBasePath(ids, items, metas) : [];
  const zip = await buildVaultZip(items, metas, getContent, undefined, scope, base);
  const count = scope ? scope.size : items.length;
  downloadBytes(zip, filename ?? "vault-export.zip", "application/zip");
  audit("zip", count);
  toast.success("Export completato.");
  return true;
}

/** Every credential (or only those in `ids` + subtree) as a single CSV. */
export async function runExportCsv(ids?: number[], filename?: string): Promise<boolean> {
  try {
    await gate();
  } catch {
    return false;
  }
  const { items, metas } = useVaultStore.getState();
  const scope = ids ? expandScope(ids) : undefined;
  const base = ids ? commonBasePath(ids, items, metas) : [];
  const { csv, count } = buildCredentialsCsv(items, metas, scope, base);
  downloadBytes(new TextEncoder().encode(csv), filename ?? "vault-credenziali.csv", "text/csv");
  audit("csv", count);
  toast.success(`Esportate ${count} credenziali.`);
  return true;
}

/** One credential as a one-row CSV. */
export async function runExportCredential(item: VaultItem): Promise<boolean> {
  try {
    await gate();
  } catch {
    return false;
  }
  const { items, metas } = useVaultStore.getState();
  const csv = buildSingleCredentialCsv(item, items, metas);
  downloadBytes(
    new TextEncoder().encode(csv),
    `${slug(metas[item.id]?.title ?? "credenziale")}.csv`,
    "text/csv"
  );
  audit("credential-csv", 1);
  toast.success("Credenziale scaricata.");
  return true;
}

/** ZIP of one folder (its subtree), named after the folder. */
export async function runExportFolder(folder: VaultItem): Promise<boolean> {
  const title = useVaultStore.getState().metas[folder.id]?.title ?? "cartella";
  return runExportZip([folder.id], `${slug(title)}.zip`);
}
