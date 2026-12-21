/**
 * Opening what a credential's URL points at: a web page, or a remote desktop
 * session. Shared by the credential dialog and the quick button on the vault
 * row, so both gate and word things the same way.
 */
import type { ItemMeta } from "../api/types";
import { useReauthStore } from "../store/reauthStore";
import { toast } from "../store/toastStore";
import { downloadBytes } from "./files";
import { buildRdpFile, parseRdpUrl, rdpFileName, rdpLaunchUrl, type RdpTarget } from "./rdp";

export type CredentialLink =
  | { kind: "web"; url: string }
  | { kind: "rdp"; target: RdpTarget }
  | null;

/** What the URL can be opened as — or null, and then no button at all: an
 * "open" button that can't open anything is worse than none. A malformed
 * rdp:// URL is null too, decided here rather than on click. */
export function credentialLink(url: string | undefined | null): CredentialLink {
  const u = (url ?? "").trim();
  if (/^https?:\/\//i.test(u)) return { kind: "web", url: u };
  // A bare host ("intranet.example.com/x") is what people paste: open it as https.
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?([/?#]\S*)?$/i.test(u)) return { kind: "web", url: `https://${u}` };
  const target = parseRdpUrl(u);
  return target ? { kind: "rdp", target } : null;
}

export function openWebLink(url: string) {
  window.open(url, "_blank", "noopener,noreferrer");
}

/**
 * Both RDP actions hand the credential's password to the clipboard, which is
 * what Windows will ask for (it cannot live inside a .rdp file: that field
 * wants a DPAPI blob bound to the target machine). Handing the password over
 * is why they sit behind the same master-password gate as copy and reveal.
 */
async function prepareRdp(meta: ItemMeta): Promise<boolean> {
  try {
    await useReauthStore.getState().require("rdp");
  } catch {
    return false;
  }
  if (meta.password) {
    try {
      await navigator.clipboard.writeText(meta.password);
    } catch {
      toast.error("Password non copiata negli appunti: copiala manualmente.");
    }
  }
  return true;
}

/**
 * Launch the session through the rdp:// protocol. This only does anything on
 * a machine where rdp:// has been registered (tools/rdp-protocol-handler);
 * Windows ships no handler of its own. There is no way to detect one from
 * JavaScript, so the download stays available beside it rather than being a
 * fallback we try to trigger automatically.
 */
export async function openRdpSession(meta: ItemMeta, target: RdpTarget) {
  if (!(await prepareRdp(meta))) return;
  window.location.href = rdpLaunchUrl(target, meta.username);
  // Whether the OS picked the link up is not observable from here, so the
  // message says what was done, not that it worked.
  toast.success(
    meta.password
      ? "Richiesta di connessione inviata, password negli appunti."
      : "Richiesta di connessione inviata."
  );
}

/** The .rdp file, for machines without the protocol handler. */
export async function downloadRdpFile(meta: ItemMeta, target: RdpTarget) {
  if (!(await prepareRdp(meta))) return;
  downloadBytes(
    new TextEncoder().encode(buildRdpFile(target, meta.username)),
    rdpFileName(meta.title, target),
    "application/x-rdp"
  );
  toast.success(meta.password ? "File .rdp scaricato, password negli appunti." : "File .rdp scaricato.");
}
