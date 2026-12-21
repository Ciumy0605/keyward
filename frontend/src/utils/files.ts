export const MAX_FILE_BYTES = 10 * 1024 * 1024; // client-side cap per attachment

const TEXT_EXT = ["txt", "md", "log", "cfg", "conf", "ini", "json", "xml", "yml", "yaml"];
const IMAGE_EXT = ["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp"];
const KNOWN_BINARY_EXT = [
  "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "7z", "rar", "gz",
  "p12", "pfx", "pem", "crt", "cer", "key", "ovpn", "rdp", "exe", "msi", "bin",
];

/** The only things the import page takes: a KeePass database, a credentials
 * CSV, or an archive of them. It exists to bring credentials and folders in
 * from another manager — single documents belong to the vault's own upload,
 * which is where they get a destination, a name and an owner. The page used to
 * accept any type at all and quietly file whatever it was given as an
 * attachment, installers included. */
export const IMPORT_EXT = ["kdbx", "csv", "zip"];

export function isImportable(name: string): boolean {
  return IMPORT_EXT.includes(extOf(name));
}

/** Programs and scripts. A password vault is not a software repository, and an
 * encrypted binary sitting in a folder everyone can reach is a distribution
 * channel nobody asked for. Refused on import, including inside an archive. */
const EXECUTABLE_EXT = [
  "exe", "msi", "bat", "cmd", "com", "scr", "ps1", "psm1", "vbs", "vbe", "js",
  "jse", "wsf", "hta", "jar", "dll", "sys", "apk", "app", "dmg", "pkg", "deb",
  "rpm", "sh", "bash", "run", "bin",
];

export function isExecutable(name: string): boolean {
  return EXECUTABLE_EXT.includes(extOf(name));
}

export function extOf(name: string): string {
  const idx = name.lastIndexOf(".");
  return idx >= 0 ? name.slice(idx + 1).toLowerCase() : "";
}

export type FileClass = "credential-csv" | "note-text" | "attachment";

/** Import classification: CSV → credentials, text → note, known binary → file. */
export function classifyFile(name: string): FileClass {
  const ext = extOf(name);
  if (ext === "csv") return "credential-csv";
  if (TEXT_EXT.includes(ext)) return "note-text";
  return "attachment";
}

export function isImage(name: string, mime?: string): boolean {
  return mime?.startsWith("image/") || IMAGE_EXT.includes(extOf(name));
}

export function isPdf(name: string, mime?: string): boolean {
  return mime === "application/pdf" || extOf(name) === "pdf";
}

export function isText(name: string, mime?: string): boolean {
  return mime?.startsWith("text/") || TEXT_EXT.includes(extOf(name));
}

export function isKnownType(name: string): boolean {
  const ext = extOf(name);
  return (
    TEXT_EXT.includes(ext) || IMAGE_EXT.includes(ext) || KNOWN_BINARY_EXT.includes(ext) || ext === "csv"
  );
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** A note always downloads as text.
 *
 * The title is free text the user controls, so an extension typed there used to
 * become the downloaded file's extension — naming a note "foto.png" produced a
 * "foto.png" that Windows would open as an image. The extension is appended,
 * never substituted: stripping whatever follows the last dot would eat the tail
 * of a legitimate title like "release v1.2".
 */
export const NOTE_EXT = ".txt";

export function noteDownloadName(base: string): string {
  return base.toLowerCase().endsWith(NOTE_EXT) ? base : `${base}${NOTE_EXT}`;
}

export function downloadBytes(bytes: Uint8Array, filename: string, mime = "application/octet-stream") {
  const buf = new ArrayBuffer(bytes.length);
  new Uint8Array(buf).set(bytes);
  const blob = new Blob([buf], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

/**
 * Il tipo con cui un'anteprima può creare il blob.
 *
 * NON si passa mai `meta.mime` a `bytesToObjectUrl`: quel campo sta dentro il
 * ciphertext dei metadati, quindi lo scrive chi ha creato o condiviso l'item e
 * il server non lo vede nemmeno. `isPdf()` accetta un file per l'ESTENSIONE del
 * nome, indipendentemente dal mime — quindi un file chiamato `contratto.pdf`
 * con `mime: "text/html"` superava il controllo e finiva in un blob dichiarato
 * HTML, reso dentro un `<iframe>`. Un URL `blob:` eredita l'origin di chi lo
 * crea: quel documento girava nell'origin dell'app, accanto al `sessionStorage`
 * che contiene la chiave privata del vault. La CSP bloccava l'esecuzione degli
 * script, ma era l'unica cosa a farlo.
 *
 * Qui il tipo lo decide il ramo di anteprima che si è appena superato, non il
 * dato: dal PDF esce un PDF, da un'immagine esce un'immagine.
 */
export function previewMime(kind: "pdf" | "image", declared?: string): string {
  if (kind === "pdf") return "application/pdf";
  return declared && declared.startsWith("image/") ? declared : "application/octet-stream";
}

/** I byte iniziano davvero con la firma di un PDF?
 *
 * `isPdf()` si accontenta dell'estensione del nome, che chi condivide sceglie
 * liberamente. Prima di mandare un file dentro un `<iframe>` conviene guardare
 * cosa c'è dentro: un documento che non è un PDF lì non ci deve entrare. */
export function looksLikePdf(bytes: Uint8Array): boolean {
  // "%PDF-" — la firma può essere preceduta da qualche byte di spazzatura nei
  // file mal generati, quindi si guarda una finestra corta invece del solo
  // offset 0.
  const head = new TextDecoder("latin1").decode(bytes.subarray(0, 1024));
  return head.includes("%PDF-");
}

export function bytesToObjectUrl(bytes: Uint8Array, mime: string): string {
  const buf = new ArrayBuffer(bytes.length);
  new Uint8Array(buf).set(bytes);
  return URL.createObjectURL(new Blob([buf], { type: mime }));
}
