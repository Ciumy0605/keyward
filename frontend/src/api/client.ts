/** Thin fetch wrapper: cookies + CSRF header + JSON + generic errors. */

const BASE = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, "") ?? "";

let csrfToken: string | null = sessionStorage.getItem("vault_csrf_token");
// Cookies are shared across tabs; this identity and epoch belong to this tab.
// A recovered token must never authorize old vault data as a different user.
let sessionUserId: number | null = null;
let authEpoch = 0;
let csrfRecovery: { epoch: number; promise: Promise<string> } | null = null;

function storeCsrfToken(token: string | null) {
  csrfToken = token;
  if (token) sessionStorage.setItem("vault_csrf_token", token);
  else sessionStorage.removeItem("vault_csrf_token");
}

export function setCsrfToken(token: string | null, userId: number | null = null) {
  authEpoch++;
  sessionUserId = token ? userId : null;
  csrfRecovery = null;
  storeCsrfToken(token);
}

export class ApiError extends Error {
  status: number;
  /** The error body as the server sent it, for the few callers that read more
   * than `detail` (the login reads `legacy`). */
  data: Record<string, unknown> | null;
  constructor(status: number, message: string, data: Record<string, unknown> | null = null) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

/** True when the request never got served: no network, or the server — or the
 * proxy standing in for it — failed outright. The API is reached through a
 * same-origin proxy, so a backend that is down arrives as 5xx rather than as a
 * failed fetch; treating only failed fetches as "offline" would miss the most
 * common case. A 4xx is an answer and does not count: the session is genuinely
 * refused, and stale local data must not paper over that. */
export function isUnreachable(e: unknown): boolean {
  return !(e instanceof ApiError) || e.status >= 500;
}

/** Called when the server rejects a request because the session is gone.
 *
 * Only for requests that are supposed to be authenticated: `/api/auth/*` uses
 * 401 for "wrong password" too — on login, on change-password, on disabling
 * MFA — and a mistyped password must not throw the user out of a session that
 * is perfectly alive. */
let onSessionLost: (() => void) | null = null;

export function setSessionLostHandler(handler: (() => void) | null) {
  onSessionLost = handler;
}

const CSRF_ERROR = "CSRF token mancante o non valido.";
/** Shown instead of the browser's own "Failed to fetch" (a plain Error, so
 * isUnreachable still counts it as unreachable). */
export const UNREACHABLE_MSG = "Server non raggiungibile: controlla la connessione.";
const PRE_AUTH_PATHS = new Set([
  "/api/auth/login", "/api/auth/register", "/api/auth/activate",
  "/api/auth/forgot-password", "/api/auth/reset-password", "/api/auth/logout",
]);

function assertAuthEpoch(epoch: number) {
  if (authEpoch !== epoch) {
    throw new ApiError(409, "Sessione cambiata. Ripeti l'operazione dalla sessione corrente.");
  }
}

async function fetchCurrentCsrf(userId: number, epoch: number): Promise<string> {
  assertAuthEpoch(epoch);
  const resp = await fetch(BASE + "/api/auth/csrf", { credentials: "include", cache: "no-store" });
  // A login/logout completed while this probe was in flight. Do not replace
  // its token or sign out that new session with a late response.
  assertAuthEpoch(epoch);
  if (resp.status === 401) {
    setCsrfToken(null);
    onSessionLost?.();
    throw new ApiError(401, "Sessione scaduta. Accedi di nuovo.");
  }
  if (!resp.ok) throw new ApiError(resp.status, "Verifica della sessione non riuscita. Riprova.");
  const data = await resp.json();
  assertAuthEpoch(epoch);
  if (!Number.isInteger(data.user_id) || typeof data.csrf_token !== "string" || !data.csrf_token) {
    // Older backends without identity metadata must fail closed on recovery.
    throw new ApiError(503, "Verifica della sessione non riuscita. Riprova.");
  }
  if (data.user_id !== userId) {
    setCsrfToken(null);
    onSessionLost?.();
    throw new ApiError(401, "Account cambiato in un'altra scheda. Accedi di nuovo.");
  }
  storeCsrfToken(data.csrf_token);
  return data.csrf_token;
}

async function recoverCsrf(userId: number, epoch: number): Promise<string> {
  assertAuthEpoch(epoch);
  if (!csrfRecovery || csrfRecovery.epoch !== epoch) {
    csrfRecovery = { epoch, promise: fetchCurrentCsrf(userId, epoch) };
  }
  const recovery = csrfRecovery;
  try { return await recovery.promise; }
  finally { if (csrfRecovery === recovery) csrfRecovery = null; }
}

// Field names users can recognise; anything else stays a generic message.
const FIELD_LABELS: Record<string, string> = {
  email: "email", password: "password", current_password: "password attuale",
  new_password: "nuova password", title: "titolo", name: "nome", display_name: "nome",
  code: "codice", email_code: "codice email", totp_code: "codice MFA", role: "ruolo",
  permission: "permesso",
};

/** A pydantic 422 list → which field was refused, in Italian. */
function validationMessage(errors: unknown[]): string {
  const first = errors[0] as { loc?: unknown[] } | undefined;
  const field = Array.isArray(first?.loc) ? String(first.loc[first.loc.length - 1]) : "";
  // EmailStr refuses malformed addresses and reserved domains (.local, .test…) alike.
  if (field === "email") return "Indirizzo email non valido o dominio non accettato.";
  const label = FIELD_LABELS[field];
  return label ? `Campo non valido: ${label}.` : "Dati non validi.";
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  meta?: { etag?: string | null }
): Promise<T> {
  const epoch = authEpoch;
  const userId = sessionUserId;
  let token = csrfToken;
  const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
  for (let attempt = 0; attempt < 2; attempt++) {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (token && method !== "GET") headers["X-CSRF-Token"] = token;
    let resp: Response;
    try {
      resp = await fetch(BASE + path, { method, headers, credentials: "include", body: serializedBody });
    } catch {
      throw new Error(UNREACHABLE_MSG);
    }
    if (resp.ok) {
      if (meta) meta.etag = resp.headers.get("ETag");
      return (await resp.json()) as T;
    }

    // A 5xx without a JSON detail is the proxy saying the backend is down.
    let detail = resp.status >= 500 ? UNREACHABLE_MSG : "Errore di rete";
    let errorData: Record<string, unknown> | null = null;
    try {
      const data = await resp.json();
      if (data && typeof data === "object" && !Array.isArray(data)) errorData = data;
      if (typeof data.detail === "string") detail = data.detail;
      else if (Array.isArray(data.detail)) detail = validationMessage(data.detail);
    } catch { /* body not JSON */ }
    // This exact rejection happens before any mutation. Never retry timeouts,
    // network errors, generic 403s, or credential-bearing pre-auth requests.
    if (attempt === 0 && method !== "GET" && !PRE_AUTH_PATHS.has(path.split("?")[0]) &&
        resp.status === 403 && detail === CSRF_ERROR && userId !== null) {
      token = await recoverCsrf(userId, epoch);
      assertAuthEpoch(epoch);
      continue;
    }
    if (resp.status === 401 && !path.startsWith("/api/auth/") && authEpoch === epoch) onSessionLost?.();
    throw new ApiError(resp.status, detail, errorData);
  }
  throw new ApiError(403, CSRF_ERROR);
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  /** GET that also returns the response's ETag (null when there is none). */
  getWithEtag: async <T>(path: string): Promise<{ data: T; etag: string | null }> => {
    const meta: { etag?: string | null } = {};
    const data = await request<T>("GET", path, undefined, meta);
    return { data, etag: meta.etag ?? null };
  },
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body ?? {}),
  delete: <T>(path: string, body?: unknown) => request<T>("DELETE", path, body),
};
