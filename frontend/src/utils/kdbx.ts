/**
 * KeePass .kdbx import (client-side). Parses the encrypted database entirely
 * in the browser with kdbxweb; nothing about the file is sent to the server
 * until each entry is re-encrypted under the vault's own keys.
 *
 * KDBX4 uses Argon2 for key derivation, so an Argon2 implementation is wired
 * into kdbxweb via hash-wasm (WebAssembly) — reliable in the browser bundle.
 *
 * Imports the full structure: groups/subgroups -> folders, entries ->
 * credentials (with username/password/url/notes), extra string fields and TOTP
 * secrets, file attachments, and custom icons.
 */
import { argon2d, argon2i, argon2id } from "hash-wasm";
import type { ItemMeta } from "../api/types";

export interface KdbxAttachment {
  name: string;
  bytes: Uint8Array;
}

export interface KdbxCredential {
  meta: ItemMeta;
  folderPath: string[];
  attachments: KdbxAttachment[];
}

let argonReady = false;

function ensureArgon2(kdbxweb: typeof import("kdbxweb")): void {
  if (argonReady) return;
  // hash-wasm provides pure-WASM Argon2 that works reliably in the browser
  // bundle (argon2-browser's global attach was flaky → "Argon2 non disponibile").
  kdbxweb.CryptoEngine.setArgon2Impl(
    async (password, salt, memory, iterations, length, parallelism, type) => {
      // type: 0=Argon2d, 1=Argon2i, 2=Argon2id (KDBX4 default = Argon2d).
      const t = type as number;
      const impl = t === 1 ? argon2i : t === 2 ? argon2id : argon2d;
      const hash = await impl({
        password: new Uint8Array(password),
        salt: new Uint8Array(salt),
        parallelism,
        iterations,
        memorySize: memory, // kdbxweb passes memory already in KiB
        hashLength: length,
        outputType: "binary",
      });
      // kdbxweb expects an ArrayBuffer sized exactly to the hash.
      return new Uint8Array(hash).buffer;
    }
  );
  argonReady = true;
}

/** Read a kdbxweb field value that may be a plain string or a ProtectedValue. */
function fieldText(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "string") return v;
  const gt = (v as any).getText;
  return typeof gt === "function" ? gt.call(v) : String(v);
}

/** Normalize a kdbxweb binary reference into raw bytes. Handles the several
 * shapes kdbxweb/KDBX versions use: {value: ArrayBuffer|Uint8Array},
 * ProtectedValue (getBinary), or a raw buffer. */
function binaryBytes(bin: unknown): Uint8Array | null {
  if (!bin) return null;
  let data: any = bin;
  if (typeof data === "object" && "value" in data) data = (data as any).value;
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (data && typeof data.getBinary === "function") return new Uint8Array(data.getBinary());
  if (data && ArrayBuffer.isView(data)) return new Uint8Array(data.buffer);
  return null;
}

const STANDARD_FIELDS = new Set(["Title", "UserName", "Password", "URL", "Notes"]);
const TOTP_FIELDS = ["otp", "TOTP", "TimeOtp-Secret-Base32", "TimeOtp-Secret"];

function customIconDataUrl(
  db: import("kdbxweb").Kdbx,
  entry: import("kdbxweb").KdbxEntry
): string | undefined {
  try {
    const uuid = (entry as any).customIcon;
    if (!uuid) return undefined;
    const icons: Map<string, any> | undefined = (db.meta as any).customIcons;
    const rec = icons?.get(uuid.id ?? uuid);
    const bytes = binaryBytes(rec?.data ?? rec);
    if (!bytes) return undefined;
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    // KeePass custom icons are typically PNG; the browser sniffs regardless.
    return `data:image/png;base64,${btoa(bin)}`;
  } catch {
    return undefined;
  }
}

function entryToCredential(
  db: import("kdbxweb").Kdbx,
  entry: import("kdbxweb").KdbxEntry,
  path: string[]
): KdbxCredential {
  const f = (name: string) => fieldText(entry.fields.get(name));

  // Preserve any non-standard string fields + TOTP in the notes so nothing is lost.
  const extras: string[] = [];
  let totp: string | undefined;
  for (const [name, val] of entry.fields as Map<string, unknown>) {
    if (STANDARD_FIELDS.has(name)) continue;
    const text = fieldText(val);
    if (!text) continue;
    if (TOTP_FIELDS.includes(name)) {
      totp = text;
      continue;
    }
    extras.push(`${name}: ${text}`);
  }

  const baseNotes = f("Notes");
  const notes = [baseNotes, extras.length ? extras.join("\n") : ""].filter(Boolean).join("\n\n");

  const attachments: KdbxAttachment[] = [];
  const binaries = (entry as any).binaries as Map<string, unknown> | undefined;
  if (binaries) {
    for (const [name, bin] of binaries) {
      const bytes = binaryBytes(bin);
      if (bytes && bytes.length) attachments.push({ name, bytes });
    }
  }

  return {
    meta: {
      title: f("Title") || f("URL") || f("UserName") || "Senza titolo",
      username: f("UserName") || undefined,
      password: f("Password") || undefined,
      url: f("URL") || undefined,
      notes: notes || undefined,
      totp,
      icon: customIconDataUrl(db, entry),
    },
    folderPath: path,
    attachments,
  };
}

/** Throws with a friendly message on a wrong password or unreadable file.
 *
 * An empty `password` means the database has no master password, which KeePass
 * allows. That is NOT the same key as a password of "": a passwordless database
 * has no password component in its composite key at all, while some writers do
 * store the hash of an empty one. Both are tried, so either kind opens. */
export async function parseKdbx(buffer: ArrayBuffer, password: string): Promise<KdbxCredential[]> {
  const kdbxweb = await import("kdbxweb");
  ensureArgon2(kdbxweb);

  const keys = password
    ? [kdbxweb.ProtectedValue.fromString(password)]
    : [null, kdbxweb.ProtectedValue.fromString("")];

  let db: import("kdbxweb").Kdbx | null = null;
  let lastError: unknown = null;
  for (const key of keys) {
    try {
      // Load on a copy: a failed attempt must leave the bytes intact for the
      // next one.
      db = await kdbxweb.Kdbx.load(buffer.slice(0), new kdbxweb.Credentials(key as never));
      break;
    } catch (e) {
      lastError = e;
    }
  }
  if (!db) {
    const msg = String((lastError as any)?.message ?? lastError);
    // kdbxweb reports a bad key as "Error InvalidKey" — no space — so the
    // spaced spelling alone never matched and users got the raw string.
    if (/invalid[ _-]?key|BadSignature|credential|HMAC|integrity/i.test(msg)) {
      throw new Error(
        password
          ? "Password del file errata o file non valido."
          : "Il file richiede una password: inseriscila nella riga del file."
      );
    }
    throw new Error("Impossibile leggere il file .kdbx: " + msg);
  }

  const out: KdbxCredential[] = [];
  const walk = (group: import("kdbxweb").KdbxGroup, path: string[]) => {
    // Skip the KeePass Recycle Bin.
    if (db.meta.recycleBinUuid && group.uuid.equals(db.meta.recycleBinUuid)) return;
    for (const entry of group.entries) {
      out.push(entryToCredential(db, entry, path));
    }
    for (const sub of group.groups) {
      walk(sub, [...path, sub.name || "Gruppo"]);
    }
  };

  const root = db.getDefaultGroup();
  // Top-level entries go to the vault root; nested groups become folders.
  for (const entry of root.entries) {
    out.push(entryToCredential(db, entry, []));
  }
  for (const sub of root.groups) {
    walk(sub, [sub.name || "Gruppo"]);
  }
  return out;
}
