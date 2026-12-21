/**
 * CSV import: Passbolt / KeePass / Bitwarden exports.
 * - autodetects separator (comma / semicolon / tab)
 * - strips BOM
 * - recognizes both EN and IT header names
 * Everything runs client-side; rows are encrypted before leaving the browser.
 */
import type { ItemMeta } from "../api/types";

export interface CsvCredential {
  meta: ItemMeta;
  folderPath: string[]; // e.g. ["Clienti", "ACME"]
}

function detectSeparator(headerLine: string): string {
  const candidates = [",", ";", "\t"];
  let best = ",";
  let bestCount = 0;
  for (const c of candidates) {
    const count = headerLine.split(c).length;
    if (count > bestCount) {
      bestCount = count;
      best = c;
    }
  }
  return best;
}

/** RFC-4180-ish parser handling quoted fields and escaped quotes. */
export function parseCsv(text: string): string[][] {
  const clean = text.replace(/^﻿/, "");
  const firstLine = clean.split(/\r?\n/, 1)[0] ?? "";
  const sep = detectSeparator(firstLine);

  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === sep) {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && clean[i + 1] === "\n") i++;
      row.push(field);
      field = "";
      if (row.some((f) => f.trim() !== "")) rows.push(row);
      row = [];
    } else {
      field += ch;
    }
  }
  row.push(field);
  if (row.some((f) => f.trim() !== "")) rows.push(row);
  return rows;
}

const HEADER_ALIASES: Record<string, string[]> = {
  title: ["name", "title", "titolo", "nome", "account"],
  username: ["username", "user", "login", "utente", "login_username", "user name", "email"],
  password: ["password", "pass", "login_password"],
  url: ["url", "uri", "web site", "website", "login_uri", "sito", "indirizzo"],
  notes: ["notes", "note", "comment", "commento", "description", "descrizione"],
  folder: ["folder", "group", "grouping", "cartella", "gruppo", "folder_parent", "path", "category"],
};

function mapHeaders(headers: string[]): Record<string, number> {
  const map: Record<string, number> = {};
  headers.forEach((h, idx) => {
    const norm = h.trim().toLowerCase();
    for (const [key, aliases] of Object.entries(HEADER_ALIASES)) {
      if (aliases.includes(norm) && map[key] === undefined) {
        map[key] = idx;
      }
    }
  });
  return map;
}

export function csvToCredentials(text: string): CsvCredential[] {
  const rows = parseCsv(text);
  if (rows.length < 2) return [];
  const map = mapHeaders(rows[0]);
  if (map.title === undefined && map.username === undefined && map.password === undefined) {
    return [];
  }
  const out: CsvCredential[] = [];
  for (const row of rows.slice(1)) {
    const raw = (key: string) => (map[key] !== undefined ? row[map[key]] ?? "" : "");
    const get = (key: string) => raw(key).trim();
    const title = get("title") || get("url") || get("username") || "Senza titolo";
    const folderRaw = get("folder");
    const folderPath = folderRaw
      ? folderRaw.split(/[\\/]|>/).map((p) => p.trim()).filter(Boolean)
      : [];
    out.push({
      meta: {
        title,
        // Secrets and free text are kept exactly as exported: spaces can be part of them.
        username: raw("username") || undefined,
        password: raw("password") || undefined,
        url: get("url") || undefined,
        notes: raw("notes") || undefined,
      },
      folderPath,
    });
  }
  return out;
}
