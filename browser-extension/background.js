/**
 * MV3 service worker.
 *
 * Security model:
 * - While unlocked, chrome.storage.session holds the decrypted credentials AND
 *   the RSA private key (PKCS#8, base64), so the list can be re-decrypted when
 *   the vault changes without asking the password again. That storage is
 *   memory-backed (never written to disk), cleared when the browser closes, and
 *   readable only by the extension's own pages and this worker — content
 *   scripts are kept out (TRUSTED_CONTEXTS, set explicitly below). The key is
 *   no worse there than the passwords next to it: either one opens the vault.
 * - Everything is wiped by: the 20-minute sliding auto-lock, the lock button,
 *   the operating system locking the screen (chrome.idle "locked"), and the
 *   browser closing.
 * - A content script lives in a page nobody vetted. It gets only the
 *   credentials matching its own document (as the BROWSER reports that
 *   document, never as the message claims), never a password in a list, and a
 *   single password only for a credential of its own site. Anything else needs
 *   the user to say yes in a window of the extension, which a page cannot draw
 *   or click.
 */
import {
  decryptPrivateKey,
  decryptJson,
  unwrapKey,
  hybridUnwrapPrivateKey,
  exportPrivateKeyB64,
  importPrivateKeyB64,
  deriveAuthKey,
  authSaltFor,
  b64encode,
} from "./crypto.js";

const AUTO_LOCK_MINUTES = 20;

// The KeyWard server, as the user typed it in the popup (SET_SERVER): its
// origin only. It must be the SAME address people sign in on in the browser:
// the extension rides the web app's session cookie, and cookies are per
// hostname. Redirects are never followed (see apiFetch), so an address that
// redirects elsewhere fails loudly instead of half working.
const SERVER_KEY = "serverUrl";

// Content scripts are kept out of storage.local too: one running in a hostile
// page must not be able to repoint the extension at another server.
chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});

async function getConfig() {
  const { [SERVER_KEY]: apiUrl } = await chrome.storage.local.get(SERVER_KEY);
  return { apiUrl: apiUrl || "" };
}

/** The origin of a typed server address, or null: https, or http only for
 * this machine (a local test install). */
function serverOrigin(input) {
  let u;
  try {
    u = new URL(String(input || "").trim());
  } catch {
    return null;
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;
  return u.origin;
}

/** A server that accepts the connection and then never answers would leave
 * the popup blank for as long as the browser waits (minutes). */
const REQUEST_TIMEOUT_MS = 12_000;

/** Pydantic's 422 `detail` is a list of {loc, msg}: name the fields in Italian
 * instead of showing "[object Object]". */
const FIELD_NAMES = { email: "email", password: "password", code: "codice" };
function detailMessage(detail, status) {
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) {
    const fields = [...new Set(detail.map((d) => d && Array.isArray(d.loc) && d.loc[d.loc.length - 1]).filter(Boolean))];
    const names = fields.map((f) => FIELD_NAMES[f] || f);
    return names.length ? `Controlla i campi: ${names.join(", ")}.` : "Dati non validi.";
  }
  return status >= 500 ? "Errore del server KeyWard: riprova tra poco." : `Richiesta non riuscita (HTTP ${status}).`;
}

async function apiFetch(path, options = {}) {
  const { apiUrl } = await getConfig();
  if (!apiUrl) {
    const err = new Error("Indirizzo del server KeyWard non impostato.");
    err.status = 0;
    err.data = null;
    throw err;
  }
  let resp;
  try {
    resp = await fetch(apiUrl + path, {
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      ...options,
      // Never followed. A followed redirect silently turns the login POST into a
      // GET (the 405 above), or with a 307/308 re-sends the login secret to
      // wherever the redirect points. A redirect here means the server moved:
      // say so instead of half working.
      redirect: "manual",
    });
  } catch (e) {
    // "Failed to fetch" (no server, no network) or our own timeout.
    console.warn("KeyWard: richiesta non riuscita", path, e);
    const err = new Error(
      e && e.name === "TimeoutError" ? "Il server KeyWard non risponde: riprova tra poco." : "Server KeyWard non raggiungibile."
    );
    err.status = 0;
    err.data = null;
    throw err;
  }
  if (resp.type === "opaqueredirect" || (resp.status >= 300 && resp.status < 400)) {
    const err = new Error("Il server KeyWard ha cambiato indirizzo: aggiorna l'estensione.");
    err.status = resp.status || 301;
    err.data = null;
    throw err;
  }
  if (!resp.ok) {
    let data = null;
    try {
      data = await resp.json();
    } catch (e) {
      /* not json */
    }
    const err = new Error(detailMessage(data && data.detail, resp.status));
    err.status = resp.status;
    err.data = data && typeof data === "object" ? data : null;
    throw err;
  }
  return resp.json();
}

/** The text the popup shows for a failure. Our own errors (API answers, the
 * checks in unlockVault) are already Italian sentences; anything else is a
 * bug or the browser complaining, which the user cannot act on: logged here,
 * replaced by a sentence there. */
function userMessage(e) {
  if (e && (typeof e.status === "number" || e.kw)) return e.message;
  console.error("KeyWard:", e);
  return "Errore imprevisto: riprova o riapri il sito KeyWard.";
}

/** An Error whose message is meant for the user. */
function kwError(message) {
  const err = new Error(message);
  err.kw = true;
  return err;
}

// ---------- session state (chrome.storage.session only) ----------

async function getState() {
  const data = await chrome.storage.session.get(["credentials", "expiresAt", "userEmail"]);
  if (!data.credentials || !data.expiresAt || Date.now() > data.expiresAt) {
    return { unlocked: false, credentials: [], userEmail: null };
  }
  return { unlocked: true, credentials: data.credentials, userEmail: data.userEmail };
}

async function touchExpiry() {
  const data = await chrome.storage.session.get("expiresAt");
  if (data.expiresAt) {
    await chrome.storage.session.set({ expiresAt: Date.now() + AUTO_LOCK_MINUTES * 60_000 });
  }
}

/** Bumped by every lock, so a refresh that started before it cannot write after it. */
let lockGen = 0;

async function lock() {
  lockGen++;
  // userEmail too: the unlock screen names the user of the CURRENT web
  // session, as the server reports it, never the one unlocked before.
  await chrome.storage.session.remove(["credentials", "credCts", "expiresAt", "pk", "stateToken", "userEmail", PENDING_FILL_KEY]);
  // A password copied a moment ago should not outlive the lock either.
  await clearClipboardIfOurs();
}

/** Why the vault was locked behind the user's back, for the popup to say:
 * "expired" (logout on the site, session gone) or "switch" (another account
 * signed in on the site). Read once by GET_STATE. */
const SESSION_ENDED_KEY = "sessionEnded";

/** The web session that unlocked the vault is over, or now belongs to someone
 * else: the decrypted data goes, as with the lock button. */
async function endSession(reason) {
  await lock();
  await chrome.storage.session.set({ [SESSION_ENDED_KEY]: reason });
}

/** Does the answer of /api/auth/me (`{ me }` or `{ error }`) still fit the
 * vault unlocked for `userEmail`? Returns the reason to lock, or null. Only a
 * 401 ends it: a server that is down says nothing about the session. */
function sessionProblem(result, userEmail) {
  if (result.error) return result.error.status === 401 ? "expired" : null;
  const now = String((result.me && result.me.email) || "").toLowerCase();
  return now && userEmail && now !== String(userEmail).toLowerCase() ? "switch" : null;
}

// Default already, but this is the line content scripts are kept out by: say it.
chrome.storage.session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});

// The screen locking means the user walked away: lock with it, whatever is left
// of the 20 minutes.
chrome.idle?.onStateChanged.addListener((state) => {
  if (state === "locked") lock();
});

chrome.alarms.create("autolock-check", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === CLIPBOARD_ALARM) {
    await clearClipboardIfOurs();
    return;
  }
  if (alarm.name !== "autolock-check") return;
  const data = await chrome.storage.session.get("expiresAt");
  if (data.expiresAt && Date.now() > data.expiresAt) {
    await lock();
  } else {
    // Keep the credential list in sync with the web app while unlocked.
    await refreshVault();
  }
});

// ---------- unlock: full client-side decryption pass ----------

/** Decrypt every accessible credential with the given private key. Group keys
 * are derived fresh from the current groups list so new memberships are picked
 * up on refresh.
 *
 * `prev` is the previous pass: `{ credentials, cts }`, where `cts` maps each
 * credential id to the meta ciphertext it was decrypted from. A credential whose
 * ciphertext is unchanged and that we can still open (our own wrap, or a wrap of
 * a group we hold the key of) is reused as it is. A refresh used to redo every
 * RSA unwrap — 1-1.5 s on 2000 credentials, once a minute and at every popup
 * opening — to pick up a single change. Returns `{ credentials, cts }`. */
async function decryptCredentials(privateKey, items, groups, prev = null) {
  const old = new Map(((prev && prev.credentials) || []).map((c) => [c.id, c]));
  const oldCts = (prev && prev.cts) || {};
  const held = new Set(groups.filter((g) => g.my_wrapped_private_key).map((g) => g.id));
  // Only opened when an item actually needs one.
  let groupPrivates = null;
  const groupKeys = async () => {
    if (groupPrivates) return groupPrivates;
    groupPrivates = {};
    for (const g of groups) {
      if (g.my_wrapped_private_key) {
        try {
          groupPrivates[g.id] = await hybridUnwrapPrivateKey(privateKey, g.my_wrapped_private_key);
        } catch (e) {
          /* stale wrap */
        }
      }
    }
    return groupPrivates;
  };
  const credentials = [];
  const cts = {};
  for (const item of items) {
    if (item.item_type !== "credential") continue;
    const reachable =
      !!item.wrapped_key || (item.group_wraps || []).some((w) => held.has(w.group_id));
    const cached = old.get(item.id);
    if (cached && reachable && oldCts[item.id] === item.meta_ciphertext) {
      credentials.push(cached);
      cts[item.id] = item.meta_ciphertext;
      continue;
    }
    try {
      let raw;
      if (item.wrapped_key) {
        raw = await unwrapKey(privateKey, item.wrapped_key);
      } else {
        const keys = await groupKeys();
        const gw = (item.group_wraps || []).find((w) => keys[w.group_id]);
        if (!gw) continue;
        raw = await unwrapKey(keys[gw.group_id], gw.wrapped_key);
      }
      const meta = await decryptJson(raw, item.meta_ciphertext);
      credentials.push({
        id: item.id,
        title: meta.title || "",
        username: meta.username || "",
        password: meta.password || "",
        url: meta.url || "",
      });
      cts[item.id] = item.meta_ciphertext;
    } catch (e) {
      /* skip undecryptable */
    }
  }
  return { credentials, cts };
}

async function currentStateToken() {
  try {
    const { state_token } = await apiFetch("/api/vault/items/summary");
    return state_token || "";
  } catch (e) {
    return "";
  }
}

async function unlockVault(password) {
  const me = await apiFetch("/api/auth/me"); // requires an active session
  const keys = await apiFetch("/api/vault/keys/me");
  if (!keys.enrolled) throw kwError("Account non ancora attivato: apri prima il sito KeyWard.");
  if (keys.needs_reenroll) throw kwError("Il tuo account va riattivato: apri il sito KeyWard.");

  let privateKey;
  try {
    privateKey = await decryptPrivateKey(keys.encrypted_private_key, password);
  } catch (e) {
    throw kwError("Password errata."); // AES-GCM refuses a wrong key
  }

  const [items, groups] = await Promise.all([
    apiFetch("/api/vault/items"),
    apiFetch("/api/groups"),
  ]);
  const { credentials, cts } = await decryptCredentials(privateKey, items, groups);

  // The private key is kept ONLY in session storage (memory-backed, cleared on
  // browser close and auto-lock), alongside the already-decrypted credentials,
  // so the list can be refreshed on vault changes without re-entering the
  // password. Never written to disk.
  await chrome.storage.session.set({
    credentials,
    credCts: cts,
    userEmail: me.email,
    pk: await exportPrivateKeyB64(privateKey),
    stateToken: await currentStateToken(),
    expiresAt: Date.now() + AUTO_LOCK_MINUTES * 60_000,
  });
  lastRefreshAt = Date.now();
  await chrome.storage.session.remove(SESSION_ENDED_KEY);
  return { count: credentials.length, userEmail: me.email };
}

/** Re-decrypt the vault when it changed on the server (add/edit/delete/move/
 * rename). Cheap no-op when the state token is unchanged. Requires the vault to
 * be unlocked (private key present in session). */
let refreshing = null;
/** When a refresh (or the unlock) last checked the server. In memory only: a
 * worker that was asleep starts at 0, i.e. stale. */
let lastRefreshAt = 0;
function refreshVault() {
  // The minute alarm and a popup opening often coincide: one pass at a time.
  if (!refreshing) refreshing = doRefreshVault().finally(() => (refreshing = null));
  return refreshing;
}

/** Before the page menu shows rows or a password goes into a page: a password
 * changed in the web app a moment ago must be the one filled, not the one the
 * minute alarm last saw. Same single-flight, delta-based refresh; a server
 * slow to answer delays the menu by STALE_MAX_WAIT_MS at most, then the cache
 * serves. */
const STALE_MS = 2_000;
const STALE_MAX_WAIT_MS = 3_000;
async function refreshIfStale() {
  if (Date.now() - lastRefreshAt < STALE_MS) return;
  await Promise.race([refreshVault(), new Promise((r) => setTimeout(r, STALE_MAX_WAIT_MS))]);
}

async function doRefreshVault() {
  const gen = lockGen;
  const data = await chrome.storage.session.get(["pk", "stateToken", "expiresAt", "credentials", "credCts", "userEmail"]);
  if (!data.pk || !data.expiresAt || Date.now() > data.expiresAt) return false;
  try {
    // Who the session belongs to now, beside the state token: after a logout
    // (401) or an account switch on the site, the vault unlocked for the
    // previous user locks, instead of being re-filled with whatever the new
    // session lets the old key open.
    const [me, token] = await Promise.all([apiFetch("/api/auth/me"), currentStateToken()]);
    const problem = sessionProblem({ me }, data.userEmail);
    if (problem) {
      if (gen === lockGen) await endSession(problem);
      return false;
    }
    lastRefreshAt = Date.now();
    if (token && token === data.stateToken) return false;
    const privateKey = await importPrivateKeyB64(data.pk);
    const [items, groups] = await Promise.all([
      apiFetch("/api/vault/items"),
      apiFetch("/api/groups"),
    ]);
    const { credentials, cts } = await decryptCredentials(privateKey, items, groups, {
      credentials: data.credentials,
      cts: data.credCts,
    });
    // Locked while we were decrypting: writing now would bring the list back.
    // The generation check and the write below run in the same turn, so no
    // lock() can slip in between them.
    const still = await chrome.storage.session.get("pk");
    if (still.pk !== data.pk || gen !== lockGen) return false;
    await chrome.storage.session.set({ credentials, credCts: cts, stateToken: token });
    return true;
  } catch (e) {
    // The session is over (401 on any of the calls): lock. Anything else
    // (server down, timeout) is transient: keep the existing list.
    if (sessionProblem({ error: e }, data.userEmail) && gen === lockGen) await endSession("expired");
    return false;
  }
}

// ---------- what a content script is allowed to see ----------

/** Cap on the rows a page-side search can pull back in one go. */
const SEARCH_RESULT_LIMIT = 20;

/** One of the extension's own pages (popup, confirm window, offscreen
 * document). The browser fills `sender.url`; a content script's is the URL of
 * the site it runs in, never one under the extension's origin. */
function isExtensionPage(sender) {
  return !!(sender && sender.id === chrome.runtime.id && sender.url &&
    sender.url.startsWith(chrome.runtime.getURL("")));
}

/** Anything that is not one of our pages is treated as a content script — code
 * running inside a site's document. The distinction decides how much of the
 * vault the answer may carry. (It used to be `sender.tab`, which also put the
 * popup opened in a tab on the wrong side.) */
function isFromContentScript(sender) {
  return !isExtensionPage(sender);
}

/** The document a content-script message really comes from. Taken from what
 * the browser reports — `sender.url` is the sending frame's own document, so a
 * login form inside an iframe is judged by the iframe — and never from a field
 * of the message, which the page side writes. */
function senderPage(sender) {
  const raw = (sender && (sender.url || (sender.tab && sender.tab.url))) || "";
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.protocol !== "http:") return { host: "", https: false };
    return { host: u.hostname.toLowerCase(), https: u.protocol === "https:" };
  } catch (e) {
    return { host: "", https: false };
  }
}

/** May this credential go into that page without asking? The rules of
 * guardFor(), which is what the page itself checks at the moment of filling:
 * its host or a subdomain of it (not under a public suffix), and https when the
 * saved URL says https. */
function allowedOn(credUrl, page) {
  return guardAllows(guardFor(credUrl), page);
}

/** The same test for a guard already made (a credential's, or the host the
 * user just confirmed). */
function guardAllows(guard, page) {
  if (!guard || !page || !page.host) return false;
  const hostOk = page.host === guard.host || (guard.sub && page.host.endsWith("." + guard.host));
  return hostOk && (!guard.https || page.https);
}

/** A credential stripped of its secret: what a page-side menu needs to draw a
 * row, and nothing more. */
function publicView(c) {
  return { id: c.id, title: c.title, username: c.username, url: c.url };
}

// ---------- domain matching ----------

function hostnameOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (e) {
    return "";
  }
}

/* Suffissi sotto cui i sottodomini appartengono a gente diversa.
 *
 * Un elenco corto e dichiaratamente INCOMPLETO: quello completo è la Public
 * Suffix List, che qui non si può usare perché l'estensione non ha un passo di
 * build in cui incorporarla, e scaricarla a runtime significherebbe far
 * dipendere una decisione di sicurezza dalla rete. Servono i casi che questo
 * deployment tocca davvero, più i più comuni.
 *
 * Da allungare quando serve: una voce mancante non apre un buco automatico —
 * serve che qualcuno abbia salvato una credenziale con QUEL suffisso nudo come
 * URL — ma è comunque la direzione in cui questo elenco sbaglia. */
const PUBLIC_SUFFIXES = new Set([
  "azurestaticapps.net",
  "azurewebsites.net",
  "cloudapp.azure.com",
  "trafficmanager.net",
  "blob.core.windows.net",
  "github.io",
  "gitlab.io",
  "pages.dev",
  "workers.dev",
  "netlify.app",
  "vercel.app",
  "herokuapp.com",
  "firebaseapp.com",
  "web.app",
  "appspot.com",
  "amplifyapp.com",
  "elasticbeanstalk.com",
  "s3.amazonaws.com",
  "sharepoint.com",
  "onmicrosoft.com",
  "co.uk",
  "com.au",
  "co.jp",
  "com.br",
  "co.za",
]);

/* Una credenziale vale per questo sito? Lo decidono guardFor() e
 * guardAllows(), per il popup come per la pagina (prima il popup usava una
 * matchesDomain() senza la regola https, e suggeriva credenziali che poi la
 * compilazione rifiutava).
 *
 * Due regole di prima sono state tolte, e per motivi diversi.
 *
 * `credHost.endsWith("." + host)` faceva il verso opposto: una credenziale
 * salvata per `admin.cliente.it` veniva proposta navigando su `cliente.it`.
 * Chi controlla il dominio padre non è per forza chi controlla il
 * sottodominio, e non c'è nessun caso d'uso che lo giustifichi.
 *
 * `host.endsWith("." + credHost)` resta, perché è quello che fa funzionare la
 * credenziale salvata come `acme.com` su `login.acme.com` — ma non quando
 * `credHost` è un suffisso pubblico. Con quella riga senza guardia, una
 * credenziale salvata per `azurestaticapps.net` finiva proposta su OGNI sito
 * sotto quel suffisso, cioè su siti di estranei. Dal fix delle risposte al
 * content script questa regola non decide più solo quale riga ha la
 * stellina: decide quali credenziali vengono spedite dentro la pagina.
 * Il TLD nudo (nessun punto) non vale mai per i sottodomini: non è il dominio
 * di qualcuno.
 */

// ---------- autofill (injected into the target page) ----------

/**
 * Runs IN the target page (via chrome.scripting.executeScript). Fills the
 * password field and the best-matching username field using native setters so
 * React/Vue/Angular forms register the change. Returns which fields were set.
 */
function fillFields(username, password, guard, keepTypedUser) {
  // Checked here, in the page, at the instant of writing — not before the
  // injection: a redirect, a slow navigation or a tab switch in between would
  // otherwise hand the password to whatever page happens to be loaded.
  if (guard) {
    const h = location.hostname.toLowerCase();
    const hostOk = h === guard.host || (guard.sub && h.endsWith("." + guard.host));
    if (!hostOk || (guard.https && location.protocol !== "https:")) {
      return { blocked: true, host: h, https: location.protocol === "https:" };
    }
  }
  const setVal = (el, val) => {
    if (!el || val == null) return false;
    const proto = Object.getPrototypeOf(el);
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && desc.set) desc.set.call(el, val);
    else el.value = val;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  };
  const pw = document.querySelector("input[type=password]:not([disabled])");
  let user = null;
  const all = Array.from(document.querySelectorAll("input"));
  if (pw) {
    const idx = all.indexOf(pw);
    for (let i = idx - 1; i >= 0; i--) {
      const t = (all[i].type || "text").toLowerCase();
      if (["text", "email", "tel"].includes(t)) {
        user = all[i];
        break;
      }
    }
  }
  if (!user) {
    user = document.querySelector(
      "input[autocomplete=username], input[type=email], input[name*=user i], input[name*=email i], input[id*=user i], input[id*=email i]"
    );
  }
  // Repeated fills (gotoAndFill retries until the password field shows up)
  // leave a username field alone once it holds something: the user may be
  // typing in it, or it was filled by the previous round already.
  const okU = keepTypedUser && user && user.value ? user.value === username : setVal(user, username);
  return { okU, okP: setVal(pw, password) };
}

/** Where a credential may be filled, by the rules described above:
 * its host, or a subdomain of it unless the host is a public suffix. An
 * explicit https:// URL also requires https, so a downgraded page gets nothing. */
function guardFor(credUrl) {
  if (!credUrl) return null;
  const host = hostnameOf(/^https?:\/\//i.test(credUrl) ? credUrl : "https://" + credUrl);
  if (!host) return null;
  return {
    host,
    sub: !PUBLIC_SUFFIXES.has(host) && host.indexOf(".") >= 0,
    https: /^https:\/\//i.test(credUrl),
  };
}

/** Runs IN every frame of the tab, before any secret is sent: where is it, and
 * does it hold a login form? */
function probeFrame() {
  return {
    host: location.hostname.toLowerCase(),
    https: location.protocol === "https:",
    hasPw: !!document.querySelector("input[type=password]:not([disabled])"),
  };
}

/** Inject the fill into a tab, retrying once for SPAs that mount late. Without a
 * guard nothing is filled: the caller decides where the credential may go.
 *
 * A login form is often inside an iframe. The frames are probed first (no
 * secret in that pass), and the credential is then sent ONLY to the frames
 * whose own origin passes the guard — preferably those holding a password
 * field — never to every frame of the page: a third-party frame (ads, chat
 * widgets) never receives it, not even to refuse it. fillFields re-checks the
 * guard inside each frame at the instant of writing.
 * Resolves to { ok, blocked, host, https }: blocked names the frame the user
 * would have to confirm — the one with the form, else the page itself.
 * The page itself (frame 0) must also pass `guard` or `trustedTop`: the right
 * site framed inside another one (clickjacking) is filled only after the user
 * has confirmed that outer page. */
async function injectFill(tabId, cred, guard, trustedTop = null) {
  if (!guard) return { ok: false, blocked: true };
  const args = [cred.username || "", cred.password || "", guard];
  try {
    const probed = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, func: probeFrame });
    const frames = (probed || []).filter((r) => r && r.result);
    const allowed = frames.filter((f) => guardAllows(guard, f.result));
    const withPw = allowed.filter((f) => f.result.hasPw);
    // Nothing of the credential's site here, or its site is here but the form
    // sits in a frame of another one: that is what the user must confirm.
    if (!allowed.length || (!withPw.length && frames.some((f) => f.result.hasPw))) {
      const other = frames.find((f) => f.result.hasPw) || frames.find((f) => f.frameId === 0) || frames[0];
      return { ok: false, blocked: true, host: other ? other.result.host : "", https: !!(other && other.result.https) };
    }
    const top = frames.find((f) => f.frameId === 0);
    if (top && !guardAllows(guard, top.result) && !guardAllows(trustedTop, top.result)) {
      return { ok: false, blocked: true, host: top.result.host, https: !!top.result.https };
    }
    const target = { tabId, frameIds: (withPw.length ? withPw : allowed).map((f) => f.frameId) };
    const res = await chrome.scripting.executeScript({ target, func: fillFields, args });
    const results = (res || []).map((r) => (r && r.result) || {});
    const blocked = results.find((r) => r.blocked);
    if (results.length && results.every((r) => r.blocked)) {
      return { ok: false, blocked: true, host: blocked.host, https: !!blocked.https };
    }
    if (!results.some((r) => r.okP)) {
      setTimeout(() => {
        chrome.scripting.executeScript({ target, func: fillFields, args }).catch(() => {});
      }, 1500);
    }
    return { ok: true };
  } catch (e) {
    return { ok: false }; // non-injectable page (chrome://, store, ...)
  }
}

/** How long "Vai al sito e compila" keeps trying, and how often. A slow site, a
 * redirect chain or an SSO hop can take far longer than the old single attempt
 * (load + 700 ms, or 6 s at the latest), after which the guard refused the
 * not-yet-arrived page and nothing ever tried again. */
const GOTO_FILL_MAX_MS = 45_000;
const GOTO_FILL_RETRY_MS = 750;

/** Navigations the user makes with the browser itself (address bar, bookmark,
 * home page, back/forward): the end of the errand. Links, form posts and
 * redirects are the site's own flow (an SSO hop included) and do not stop it. */
const USER_NAV_TYPES = new Set(["typed", "auto_bookmark", "generated", "keyword", "keyword_generated", "start_page"]);
const USER_NAV_QUALIFIERS = ["forward_back", "from_address_bar"];

/** Open the credential URL in a NEW tab, next to the one the popup was opened
 * on (whatever the user was doing there stays), then fill when the login form
 * is there. Lives in the service worker so it survives the popup closing (the
 * reason fill failed).
 *
 * Retries every GOTO_FILL_RETRY_MS until the password is written, for at most
 * GOTO_FILL_MAX_MS. Each round fills only if the tab is on the credential's
 * site (allowedOn) — and fillFields checks the same rules once more inside the
 * page at the instant of writing, so waiting longer never means filling a page
 * that is not the right one. Stops without a word when the tab is closed or the
 * user takes it elsewhere; when time runs out with nothing filled, says so on
 * the toolbar icon (badge "!" and the notice in the popup). */
async function gotoAndFill(openerTabId, url, cred) {
  let tabId;
  try {
    tabId = (await chrome.tabs.create({ url, active: true, ...(openerTabId != null ? { openerTabId } : {}) })).id;
  } catch (e) {
    return;
  }

  const guard = guardFor(cred.url || url);
  const deadline = Date.now() + GOTO_FILL_MAX_MS;
  let done = false;
  let running = false; // one round at a time; a round in flight schedules the next
  let timer = null;
  let ownCommitSeen = false; // webNavigation: the first top-level commit is ours
  let filledUser = false;
  let last = { reason: "blocked", host: "" };

  const stop = (why) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    chrome.tabs.onUpdated.removeListener(onUpdated);
    chrome.tabs.onRemoved.removeListener(onRemoved);
    chrome.tabs.onReplaced.removeListener(onReplaced);
    chrome.webNavigation?.onCommitted.removeListener(onCommitted);
    // The popup is long closed by now: say on the toolbar icon that nothing
    // was filled and why, instead of leaving an empty form unexplained. A
    // username already written is there on the page to see: no notice.
    if (why === "timeout" && !filledUser) {
      noteBlocked(tabId, last.host, guard ? guard.host : "", last.reason);
    }
  };

  const remaining = () => Math.max(0, deadline - Date.now());

  const schedule = (ms) => {
    if (done || running) return;
    clearTimeout(timer);
    if (!remaining()) return stop("timeout");
    timer = setTimeout(round, Math.min(ms, remaining()));
  };

  /** One try. Resolves to false when the errand is over. */
  const tryOnce = async () => {
    if (!guard) {
      stop("timeout");
      return false;
    }
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch (e) {
      stop("gone");
      return false;
    }
    // A navigation still in flight (pendingUrl) means the page shown is not
    // the one that will be there: nothing to fill yet.
    if (tab.pendingUrl) return true;
    const raw = tab.url || "";
    const page = { host: hostnameOf(raw), https: /^https:/i.test(raw) };
    if (!allowedOn(cred.url || url, page)) {
      // Not there yet: a redirect, an SSO hop, an interstitial. Wait.
      last = { reason: "blocked", host: page.host };
      return true;
    }
    let result = null;
    try {
      // Raced against the time left: on a page still loading, the injection
      // can wait a long while for the document.
      const res = await Promise.race([
        chrome.scripting.executeScript({
          target: { tabId },
          func: fillFields,
          args: [cred.username || "", cred.password || "", guard, filledUser],
        }),
        new Promise((resolve) => setTimeout(() => resolve(null), remaining())),
      ]);
      result = (res && res[0] && res[0].result) || null;
    } catch (e) {
      result = null; // between two documents, or an error page: try again
    }
    if (done) return false;
    if (result && result.blocked) {
      last = { reason: "blocked", host: result.host };
    } else if (result) {
      if (result.okU) filledUser = true;
      if (result.okP) {
        stop("filled");
        return false;
      }
      last = { reason: "noform", host: page.host }; // right site, no form yet
    }
    return true;
  };

  const round = async () => {
    if (done || running) return;
    running = true;
    let again = false;
    try {
      again = await tryOnce();
    } finally {
      running = false;
    }
    if (again) schedule(GOTO_FILL_RETRY_MS);
  };

  const onUpdated = (id, info) => {
    if (id !== tabId || done) return;
    // A page that just finished loading is the likeliest moment: try now.
    if (info.status === "complete") schedule(300);
  };
  const onRemoved = (id) => {
    if (id === tabId) stop("gone");
  };
  const onReplaced = (added, removed) => {
    // Prerendered page swapped in: same tab for the user, new id for us.
    if (removed !== tabId || done) return;
    tabId = added;
  };
  const onCommitted = (d) => {
    if (d.tabId !== tabId || d.frameId !== 0 || done) return;
    if (!ownCommitSeen) {
      // The navigation we started (the tab opened with it). Should that commit
      // land before this listener, the first redirect is taken for it: still
      // safe, every round checks the site anyway.
      ownCommitSeen = true;
      return;
    }
    const qualifiers = d.transitionQualifiers || [];
    if (USER_NAV_TYPES.has(d.transitionType) || USER_NAV_QUALIFIERS.some((q) => qualifiers.includes(q))) {
      stop("user"); // the user took the tab somewhere else themselves
    }
  };

  chrome.tabs.onUpdated.addListener(onUpdated);
  chrome.tabs.onRemoved.addListener(onRemoved);
  chrome.tabs.onReplaced.addListener(onReplaced);
  chrome.webNavigation?.onCommitted.addListener(onCommitted);
  schedule(GOTO_FILL_RETRY_MS);
}

// ---------- "Vai al sito e compila" blocked: tell the user ----------

const BLOCKED_KEY = "blockedFill";

/** reason: "blocked" — the tab never got to the credential's site (or the page
 * refused at the last instant); "noform" — it did, but no password field showed
 * up before gotoAndFill gave up. */
async function noteBlocked(tabId, host, credHost, reason = "blocked") {
  const title =
    reason === "noform"
      ? `KeyWard: su ${host || credHost} non è comparso il modulo di accesso. Apri KeyWard per i dettagli.`
      : `KeyWard: compilazione bloccata. Questa pagina è ${host || "un altro sito"}, ` +
        `la credenziale è per ${credHost || "nessun sito"}. Apri KeyWard per i dettagli.`;
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#dc2626" });
    await chrome.action.setBadgeText({ tabId, text: "!" });
    await chrome.action.setTitle({ tabId, title });
  } catch (e) {
    /* tab gone */
  }
  await chrome.storage.session.set({
    [BLOCKED_KEY]: { tabId, host: host || "", credHost: credHost || "", reason, at: Date.now() },
  });
}

async function clearBlocked(tabId) {
  const notice = (await chrome.storage.session.get(BLOCKED_KEY))[BLOCKED_KEY];
  if (!notice || notice.tabId !== tabId) return null;
  await chrome.storage.session.remove(BLOCKED_KEY);
  try {
    await chrome.action.setBadgeText({ tabId, text: "" });
    await chrome.action.setTitle({ tabId, title: "" }); // back to the default title
  } catch (e) {
    /* tab gone */
  }
  return notice;
}

// The notice is about the page that refused the fill: gone with it.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.url) clearBlocked(tabId);
});

// ---------- fill a credential outside its own site: ask in our own window ----------
//
// The in-page menu can search the whole vault, so a click can pick a credential
// saved for another site. That used to be filled straight away. Now the page
// gets nothing, and the question goes to a small window of the extension: a
// page can neither draw nor click it, and a message cannot answer it, because
// the answer is accepted only from that window and only for the one nonce it
// was opened with. The fill then goes back to the exact document that asked.

const PENDING_FILL_KEY = "pendingFill";
const PENDING_FILL_MS = 60_000;

function randomNonce() {
  return b64encode(crypto.getRandomValues(new Uint8Array(18))).replace(/[+/=]/g, "");
}

async function askToFillElsewhere(cred, page, sender) {
  if (!page.host || !sender.tab || sender.tab.id == null) return false;
  // One question at a time: a new one replaces the old.
  const old = (await chrome.storage.session.get(PENDING_FILL_KEY))[PENDING_FILL_KEY];
  if (old && old.windowId != null) chrome.windows.remove(old.windowId).catch(() => {});

  const nonce = randomNonce();
  const pending = {
    nonce,
    credId: cred.id,
    host: page.host,
    https: page.https,
    tabId: sender.tab.id,
    frameId: sender.frameId || 0,
    documentId: sender.documentId || null,
    expiresAt: Date.now() + PENDING_FILL_MS,
    windowId: null,
  };
  // Stored before the window exists, so its first question finds it.
  await chrome.storage.session.set({ [PENDING_FILL_KEY]: pending });
  try {
    const win = await chrome.windows.create({
      url: chrome.runtime.getURL("confirm.html#" + nonce),
      type: "popup",
      width: 420,
      height: 340,
      focused: true,
    });
    const now = (await chrome.storage.session.get(PENDING_FILL_KEY))[PENDING_FILL_KEY];
    if (now && now.nonce === nonce) {
      await chrome.storage.session.set({ [PENDING_FILL_KEY]: { ...now, windowId: win.id } });
    }
    return true;
  } catch (e) {
    await chrome.storage.session.remove(PENDING_FILL_KEY);
    return false;
  }
}

/** The pending question, if `nonce` is it and it has not expired. */
async function pendingFor(nonce) {
  const p = (await chrome.storage.session.get(PENDING_FILL_KEY))[PENDING_FILL_KEY];
  if (!p || !nonce || p.nonce !== nonce || Date.now() > p.expiresAt) return null;
  return p;
}

chrome.windows.onRemoved.addListener(async (windowId) => {
  const p = (await chrome.storage.session.get(PENDING_FILL_KEY))[PENDING_FILL_KEY];
  if (p && p.windowId === windowId) await chrome.storage.session.remove(PENDING_FILL_KEY);
});

// ---------- clipboard: a copied password does not stay there ----------
//
// The popup copies; the popup also closes a second later, so the clearing is
// done from here, through an offscreen document (a service worker has no
// clipboard). Only a hash of the copied value is kept, and the clipboard is
// emptied only if it still holds that value: whatever the user copied since is
// left alone.

const CLIPBOARD_KEY = "clipboardArmed";
const CLIPBOARD_ALARM = "clipboard-clear";

async function armClipboardClear(hash, seconds) {
  if (!hash) return;
  const delay = Math.max(30, Number(seconds) || 30);
  await chrome.storage.session.set({ [CLIPBOARD_KEY]: { hash, at: Date.now() } });
  await chrome.alarms.create(CLIPBOARD_ALARM, { delayInMinutes: delay / 60 });
}

async function clearClipboardIfOurs() {
  const armed = (await chrome.storage.session.get(CLIPBOARD_KEY))[CLIPBOARD_KEY];
  if (!armed) return;
  await chrome.storage.session.remove(CLIPBOARD_KEY);
  chrome.alarms.clear(CLIPBOARD_ALARM).catch(() => {});
  if (!chrome.offscreen) return;
  try {
    const has = chrome.offscreen.hasDocument ? await chrome.offscreen.hasDocument() : false;
    if (!has) {
      await chrome.offscreen.createDocument({
        url: "offscreen.html",
        reasons: ["CLIPBOARD"],
        justification: "Svuotare gli appunti dalla password copiata dal vault.",
      });
    }
    await chrome.runtime.sendMessage({ target: "offscreen", type: "CLEAR_IF_HASH", hash: armed.hash });
  } catch (e) {
    /* nothing we can do: the clipboard stays as the user left it */
  } finally {
    chrome.offscreen.closeDocument().catch(() => {});
  }
}

// ---------- login secret (scheme 2) ----------
//
// The server receives a key derived from the password, never the password: the
// password is what decrypts the vault. See frontend/src/crypto/authKey.ts — the
// same rules, kept here because the extension has no build step to share code.

/* No deadline for moving old accounts (there was one, 31/12/2026): an old
 * account moves at its first login whenever that is, and no user ever has to
 * reset. The server's `legacy` answer and the record of accounts this browser
 * has seen moved decide. Same rules as frontend/src/crypto/authKey.ts. */
const MIGRATED_KEY = "authV2Tags";

async function emailTag(email) {
  return b64encode(await authSaltFor(email)).slice(0, 16);
}

async function legacyAllowed(email) {
  const tags = (await chrome.storage.local.get(MIGRATED_KEY))[MIGRATED_KEY] || [];
  return !tags.includes(await emailTag(email));
}

async function markMigrated(email) {
  const tag = await emailTag(email);
  const tags = (await chrome.storage.local.get(MIGRATED_KEY))[MIGRATED_KEY] || [];
  if (!tags.includes(tag)) await chrome.storage.local.set({ [MIGRATED_KEY]: [...tags, tag].slice(-50) });
}

/** Always the auth key. The fallback to the plain password when /api/health
 * said the server predated scheme 2 is gone: it served only during the deploy,
 * and meant that a server merely claiming to be old received the password. */
async function loginSecret(email, password) {
  return { password: await deriveAuthKey(email, password), scheme: 2 };
}

/** The server's word on a failed scheme-2 login: is this account still on the
 * old hash, so that a retry with the password can help? Made up (stably) by
 * the server for addresses with no account. Missing = an older backend = yes,
 * as before. Same rule as serverSaysLegacy() in the web app. */
function serverSaysLegacy(data) {
  return !data || data.legacy !== false;
}

async function loginRequest(email, password) {
  const secret = await loginSecret(email, password);
  const body = { email, ...secret };
  const post = (b) => apiFetch("/api/auth/login", { method: "POST", body: JSON.stringify(b) });
  let resp;
  try {
    resp = await post(body);
  } catch (e) {
    // An account created before scheme 2 can't match the derived key: one retry
    // with the password lets the server move it. Only when the server says the
    // account is still old (a typo on a migrated account no longer sends the
    // password), and never for an account this browser has already seen moved.
    const generic = e.status === 401 && e.message === "Credenziali non valide.";
    if (!generic || secret.scheme !== 2 || !serverSaysLegacy(e.data) || !(await legacyAllowed(email))) throw e;
    resp = await post({ ...body, legacy_password: password });
  }
  if (resp.user && resp.user.auth_scheme === 2) await markMigrated(email);
  return resp;
}

// ---------- message router ----------

/** Messages only the extension's own pages may send. A content script asking
 * for one of these gets nothing: none of them has a reason to come from a site. */
const EXTENSION_PAGE_ONLY = new Set([
  "GET_STATE",
  "SET_SERVER",
  "LOGIN",
  "UNLOCK",
  "LOCK",
  "FILL_ACTIVE",
  "GOTO_FILL",
  "ARM_CLIPBOARD_CLEAR",
  "TAKE_BLOCKED_NOTICE",
  "PENDING_FILL",
  "ANSWER_FILL",
]);

/** The confirm window, and only it, may read and answer the pending question. */
function isConfirmWindow(sender) {
  return isExtensionPage(sender) && sender.url.startsWith(chrome.runtime.getURL("confirm.html"));
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.target === "offscreen") return false; // for the offscreen document
  if (EXTENSION_PAGE_ONLY.has(msg.type) && !isExtensionPage(sender)) {
    sendResponse({ ok: false });
    return false;
  }
  (async () => {
    switch (msg.type) {
      case "SET_SERVER": {
        const origin = serverOrigin(msg.url);
        if (!origin) {
          sendResponse({ ok: false, error: "Indirizzo non valido: serve https:// (http:// solo per localhost)." });
          break;
        }
        // Checked before saving: a typo must not leave the popup pointing nowhere.
        try {
          const r = await fetch(origin + "/api/health", {
            credentials: "omit",
            redirect: "manual",
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
          });
          const body = r.ok ? await r.json() : null;
          if (!body || body.status !== "ok") throw new Error("not keyward");
        } catch {
          sendResponse({ ok: false, error: "A questo indirizzo non risponde un server KeyWard." });
          break;
        }
        const { apiUrl } = await getConfig();
        if (apiUrl !== origin) {
          await lock(); // what was unlocked belongs to the other server
          await chrome.storage.local.set({ [SERVER_KEY]: origin });
        }
        sendResponse({ ok: true });
        break;
      }
      case "GET_STATE": {
        if (!(await getConfig()).apiUrl) {
          sendResponse({ needsServer: true });
          break;
        }
        // Opening the popup is a good moment to pull in any web-app changes.
        // The session check does not depend on it: both go out together.
        const session = apiFetch("/api/auth/me").then((me) => ({ me }), (error) => ({ error }));
        await refreshVault();
        let state = await getState();
        const result = await session;
        // The refresh checks the same, but may have been a pass that started
        // before the logout: the answer of this very moment decides too.
        const problem = state.unlocked ? sessionProblem(result, state.userEmail) : null;
        if (problem) {
          await endSession(problem);
          state = await getState();
        }
        const ended = (await chrome.storage.session.get(SESSION_ENDED_KEY))[SESSION_ENDED_KEY] || null;
        if (ended) await chrome.storage.session.remove(SESSION_ENDED_KEY);
        sendResponse({
          loggedIn: !!result.me,
          // Shown on the unlock screen: the user of the session as the server
          // reports it now.
          sessionEmail: result.me ? result.me.email : null,
          serverError: result.error && result.error.status !== 401 ? userMessage(result.error) : null,
          sessionEnded: ended,
          unlocked: state.unlocked,
          count: state.credentials.length,
          userEmail: state.userEmail,
          webUrl: (await getConfig()).apiUrl,
        });
        break;
      }
      case "LOGIN": {
        try {
          const resp = await loginRequest(msg.email, msg.password);
          if (resp.mfa_required) {
            sendResponse({
              ok: false,
              error: "Il tuo account usa la verifica in due passaggi: accedi prima dal sito KeyWard, poi torna qui per sbloccare.",
            });
            break;
          }
          const result = await unlockVault(msg.password);
          sendResponse({ ok: true, ...result });
        } catch (e) {
          sendResponse({ ok: false, error: userMessage(e) });
        }
        break;
      }
      case "UNLOCK": {
        try {
          const result = await unlockVault(msg.password);
          sendResponse({ ok: true, ...result });
        } catch (e) {
          sendResponse({ ok: false, error: e.status === 401 ? "Sessione scaduta: fai login." : userMessage(e) });
        }
        break;
      }
      case "LOCK": {
        await lock();
        sendResponse({ ok: true });
        break;
      }
      case "FILL_ACTIVE": {
        // Fill the current page directly (no navigation). Only on the
        // credential's own site, unless the user has just confirmed this exact
        // host in the popup — and even then the page must still be that host.
        if (msg.tabId == null) {
          sendResponse({ ok: false });
          break;
        }
        const confirmed = msg.confirmedHost
          ? {
              host: String(msg.confirmedHost).toLowerCase(),
              sub: false,
              // The scheme the page had when the user said yes: a switch to
              // http in between gets nothing.
              https: msg.confirmedHttps === true,
            }
          : null;
        const credGuard = guardFor(msg.credential?.url);
        const guard = confirmed || credGuard;
        let res;
        if (confirmed) {
          // Confirmed the outer page: the credential's own frame inside it may
          // now be filled; else the confirmed host itself, framed by the
          // credential's site or standing alone.
          res = await injectFill(msg.tabId, msg.credential, credGuard, confirmed);
          if (!res.ok) res = await injectFill(msg.tabId, msg.credential, confirmed, credGuard);
        } else {
          res = await injectFill(msg.tabId, msg.credential, guard);
        }
        if (!res.ok && res.blocked && !confirmed) {
          let host = res.host;
          let https = !!res.https;
          if (!host) {
            try {
              const tabUrl = (await chrome.tabs.get(msg.tabId)).url || "";
              host = hostnameOf(tabUrl);
              https = /^https:/i.test(tabUrl);
            } catch (e) {
              host = "";
            }
          }
          sendResponse({ ok: false, mismatch: true, host, https, credHost: guard ? guard.host : "" });
        } else {
          sendResponse({ ok: res.ok });
        }
        break;
      }
      case "GOTO_FILL": {
        // Navigate to the credential URL and fill when loaded — runs here so it
        // survives the popup closing.
        if (msg.tabId != null && msg.url) {
          gotoAndFill(msg.tabId, msg.url, msg.credential);
        }
        sendResponse({ ok: true });
        break;
      }
      case "GET_CREDENTIALS": {
        // The page menu opening: a password just changed in the web app must
        // be the one offered. (The popup has just refreshed in GET_STATE.)
        if (isFromContentScript(sender)) await refreshIfStale();
        const state = await getState();
        if (!state.unlocked) {
          sendResponse({ unlocked: false, credentials: [] });
          break;
        }
        await touchExpiry();
        // A content script lives in the document of an untrusted site. It gets
        // the matches for THAT site and nothing else: the full list used to go
        // out with every request, which put the title and username of every
        // credential in the team's vault one message away from any page the
        // user happened to open the menu on. "That site" is the sender's
        // document as the browser reports it — `msg.host` is ignored here — and
        // matching includes the https rule the fill itself applies.
        if (isFromContentScript(sender)) {
          const page = senderPage(sender);
          const suggested = state.credentials.filter((c) => allowedOn(c.url, page));
          sendResponse({
            unlocked: true,
            suggested: suggested.map(publicView),
            otherCount: state.credentials.length - suggested.length,
          });
          break;
        }

        // The popup is an extension page: its own document, its own origin, no
        // site sharing it. The full list is fine here, and the host it names is
        // the tab it is looking at. Suggested by the rules the fill applies
        // (https included), so nothing is offered that the fill then refuses.
        const host = String(msg.host || "").toLowerCase();
        const suggested = state.credentials.filter((c) => allowedOn(c.url, { host, https: msg.https === true }));
        const suggestedIds = new Set(suggested.map((c) => c.id));
        const others = state.credentials.filter((c) => !suggestedIds.has(c.id));
        sendResponse({
          unlocked: true,
          credentials: msg.all ? state.credentials : suggested,
          suggested,
          others,
          all: state.credentials,
        });
        break;
      }
      case "SEARCH_CREDENTIALS": {
        // Search on behalf of a content script. The query is the user's own
        // typing, the answer is capped and carries no password: enough to draw
        // the menu, not enough to be worth harvesting.
        const state = await getState();
        if (!state.unlocked || !isFromContentScript(sender)) {
          sendResponse({ unlocked: false, matches: [] });
          break;
        }
        await touchExpiry();
        const q = String(msg.query || "").trim().toLowerCase();
        if (!q) {
          sendResponse({ unlocked: true, matches: [] });
          break;
        }
        const page = senderPage(sender);
        const matches = state.credentials
          .filter((c) =>
            [c.title, c.username, c.url]
              .filter(Boolean)
              .some((f) => f.toLowerCase().includes(q))
          )
          .sort((a, b) => (allowedOn(b.url, page) ? 1 : 0) - (allowedOn(a.url, page) ? 1 : 0))
          .slice(0, SEARCH_RESULT_LIMIT)
          .map((c) => ({ ...publicView(c), suggested: allowedOn(c.url, page) }));
        sendResponse({ unlocked: true, matches });
        break;
      }
      case "GET_CREDENTIAL_SECRET": {
        // The password of ONE credential, after the user clicked its row — and
        // only if the credential belongs to the document asking, judged by the
        // URL the browser reports for it. Any id used to come back with its
        // password to any page; now a credential of another site is not sent
        // at all: the user is asked in an extension window, and the fill (if
        // they say yes) goes to that one document from there.
        await refreshIfStale(); // fill the password as it is now on the server
        const state = await getState();
        if (!state.unlocked || !isFromContentScript(sender)) {
          sendResponse({ ok: false });
          break;
        }
        await touchExpiry();
        const cred = state.credentials.find((c) => c.id === msg.id);
        if (!cred) {
          sendResponse({ ok: false });
          break;
        }
        const page = senderPage(sender);
        if (allowedOn(cred.url, page)) {
          sendResponse({
            ok: true,
            username: cred.username || "",
            password: cred.password || "",
            // Checked once more by the page side right before writing.
            guard: guardFor(cred.url),
          });
          break;
        }
        sendResponse({ ok: false, confirming: await askToFillElsewhere(cred, page, sender) });
        break;
      }
      case "PENDING_FILL": {
        // The confirm window asking what it is confirming.
        if (!isConfirmWindow(sender)) {
          sendResponse({ ok: false });
          break;
        }
        const p = await pendingFor(msg.nonce);
        const state = await getState();
        const cred = p && state.unlocked ? state.credentials.find((c) => c.id === p.credId) : null;
        if (!cred) {
          sendResponse({ ok: false });
          break;
        }
        const guard = guardFor(cred.url);
        sendResponse({
          ok: true,
          pageHost: p.host,
          pageHttps: p.https,
          credHost: guard ? guard.host : "",
          title: cred.title || "",
          username: cred.username || "",
          expiresAt: p.expiresAt,
        });
        break;
      }
      case "ANSWER_FILL": {
        if (!isConfirmWindow(sender)) {
          sendResponse({ ok: false });
          break;
        }
        const p = await pendingFor(msg.nonce);
        // One answer per question, whatever it is.
        if (p) await chrome.storage.session.remove(PENDING_FILL_KEY);
        if (!p || msg.accept !== true) {
          sendResponse({ ok: !!p });
          break;
        }
        const state = await getState();
        const cred = state.unlocked ? state.credentials.find((c) => c.id === p.credId) : null;
        if (!cred) {
          sendResponse({ ok: false });
          break;
        }
        await touchExpiry();
        // To the document that asked and to no other: documentId stops at a
        // navigation, and the page side re-checks the exact host and scheme the
        // user just saw named in the window.
        const target = p.documentId ? { documentId: p.documentId } : { frameId: p.frameId };
        try {
          const filled = await chrome.tabs.sendMessage(
            p.tabId,
            {
              type: "FILL_CREDENTIAL",
              credential: { username: cred.username || "", password: cred.password || "" },
              guard: { host: p.host, sub: false, https: p.https },
            },
            target
          );
          if (!filled || !filled.ok) {
            sendResponse({ ok: false, gone: true }); // no longer the page the user saw
            break;
          }
          try {
            const tab = await chrome.tabs.update(p.tabId, { active: true });
            if (tab && tab.windowId != null) await chrome.windows.update(tab.windowId, { focused: true });
          } catch (e) {
            /* focus is a courtesy */
          }
          sendResponse({ ok: true });
        } catch (e) {
          sendResponse({ ok: false, gone: true }); // the page navigated or closed
        }
        break;
      }
      case "ARM_CLIPBOARD_CLEAR": {
        await armClipboardClear(String(msg.hash || ""), msg.seconds);
        sendResponse({ ok: true });
        break;
      }
      case "TAKE_BLOCKED_NOTICE": {
        sendResponse({ notice: msg.tabId != null ? await clearBlocked(msg.tabId) : null });
        break;
      }
      default:
        sendResponse({ error: "unknown message" });
    }
  })();
  return true; // async response
});
