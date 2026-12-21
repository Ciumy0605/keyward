/** Popup UI: settings → login → unlock → credential list/detail. */

import { buildRdpFile, parseRdpUrl, rdpFileName, rdpLaunchUrl } from "./rdp.js";
import { copySecret } from "./clip.js";

const view = document.getElementById("view");
const btnLock = document.getElementById("btn-lock");
const hdrEmail = document.getElementById("hdr-email");
const openWeb = document.getElementById("open-web");

let allCredentials = [];
let currentHost = "";
let currentHttps = false;
let currentTabId = null;
/** Said once on the login/unlock screen: why the vault is locked. */
let notice = "";

function render(templateId) {
  view.innerHTML = "";
  const tpl = document.getElementById(templateId);
  view.appendChild(tpl.content.cloneNode(true));
}

function send(message) {
  return new Promise((resolve) => chrome.runtime.sendMessage(message, resolve));
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function init() {
  const tab = await getActiveTab();
  currentTabId = tab?.id ?? null;
  try {
    // Only a website has a host to suggest for: edge://newtab is not "newtab".
    const u = new URL(tab?.url || "");
    currentHost = /^https?:$/.test(u.protocol) ? u.hostname.toLowerCase() : "";
    currentHttps = u.protocol === "https:";
  } catch (e) {
    currentHost = "";
  }

  // The server is set once, from here; then the extension reuses the website
  // session automatically when present.
  const state = (await send({ type: "GET_STATE" })) || {};
  if (state.needsServer) return showServer();
  if (state.webUrl) {
    openWeb.hidden = false;
    openWeb.onclick = (e) => {
      e.preventDefault();
      chrome.tabs.create({ url: state.webUrl });
      window.close();
    };
  }
  notice =
    state.sessionEnded === "switch"
      ? "Sul sito KeyWard è entrato un altro account: il vault è stato bloccato."
      : state.sessionEnded === "expired"
        ? "La sessione sul sito KeyWard è terminata: il vault è stato bloccato."
        : state.serverError || "";
  if (state.unlocked) return showList(state.userEmail);
  if (state.loggedIn) return showUnlock(state.sessionEmail); // web session → only unlock
  showLogin();
}

/** The notice above, in the view just drawn. */
function showNotice() {
  const el = document.getElementById("notice");
  if (!el || !notice) return;
  el.textContent = notice;
  el.hidden = false;
}

function setHeaderEmail(email) {
  hdrEmail.textContent = email || "";
  hdrEmail.title = email || "";
  hdrEmail.hidden = !email;
}

function showServer() {
  render("tpl-server");
  btnLock.hidden = true;
  openWeb.hidden = true;
  setHeaderEmail("");
  const input = document.getElementById("server-url");
  const errEl = document.getElementById("server-error");
  const btn = document.getElementById("do-server");
  input.focus();
  document.getElementById("server-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    btn.disabled = true;
    errEl.hidden = true;
    const resp = (await send({ type: "SET_SERVER", url: input.value })) || {};
    btn.disabled = false;
    if (!resp.ok) {
      errEl.textContent = resp.error || "Server non raggiungibile.";
      errEl.hidden = false;
      return;
    }
    init();
  });
}

function showLogin() {
  render("tpl-login");
  document.getElementById("change-server").onclick = showServer;
  btnLock.hidden = true;
  setHeaderEmail("");
  showNotice();
  const errEl = document.getElementById("login-error");
  const btn = document.getElementById("do-login");
  // A <form>: Enter in either field submits, as on any login page.
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    errEl.hidden = true;
    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;
    if (!email || !password) {
      errEl.textContent = "Inserisci email e password.";
      errEl.hidden = false;
      return;
    }
    btn.disabled = true;
    const resp = await send({ type: "LOGIN", email, password });
    btn.disabled = false;
    if (resp && resp.ok) showList(resp.userEmail);
    else {
      errEl.textContent = (resp && resp.error) || "Errore di accesso.";
      errEl.hidden = false;
    }
  });
}

function showUnlock(email) {
  render("tpl-unlock");
  btnLock.hidden = true;
  setHeaderEmail("");
  showNotice();
  document.getElementById("session-email").textContent = email || "sito KeyWard";
  const errEl = document.getElementById("unlock-error");
  const doUnlock = async () => {
    errEl.hidden = true;
    const password = document.getElementById("unlock-password").value;
    const resp = await send({ type: "UNLOCK", password });
    if (resp && resp.ok) showList(resp.userEmail);
    else {
      errEl.textContent = (resp && resp.error) || "Password errata.";
      errEl.hidden = false;
    }
  };
  document.getElementById("do-unlock").addEventListener("click", doUnlock);
  document.getElementById("unlock-password").addEventListener("keydown", (e) => {
    if (e.key === "Enter") doUnlock();
  });
}

async function showList(email) {
  render("tpl-list");
  btnLock.hidden = false;
  if (email) setHeaderEmail(email);
  const resp = await send({ type: "GET_CREDENTIALS", host: currentHost, https: currentHttps });
  allCredentials = resp.all || resp.credentials || [];
  const suggested = resp.suggested || [];
  const others = resp.others || allCredentials;

  // "Vai al sito e compila" refused by the guard after the popup had closed:
  // the toolbar icon shows "!", and this says what happened.
  const blocked = currentTabId != null ? await send({ type: "TAKE_BLOCKED_NOTICE", tabId: currentTabId }) : null;
  if (blocked && blocked.notice) {
    const n = blocked.notice;
    const el = document.getElementById("blocked-notice");
    el.textContent =
      n.reason === "noform"
        ? `Compilazione non riuscita: su ${n.host || n.credHost} il modulo di accesso non è comparso in tempo. ` +
          "Quando è pronto, usa «Compila in questa pagina»."
        : `Compilazione bloccata: la pagina è ${n.host || "un altro sito"}, ` +
          `la credenziale è per ${n.credHost || "nessun sito"}. ` +
          "Se è il sito giusto, usa «Compila in questa pagina».";
    el.hidden = false;
  }

  const label = document.getElementById("domain-label");
  label.textContent = currentHost
    ? `${suggested.length} suggerite per ${currentHost} · ${allCredentials.length} totali`
    : `${allCredentials.length} credenziali`;

  const listEl = document.getElementById("cred-list");
  const searchEl = document.getElementById("search");

  const addHeader = (text) => {
    const li = document.createElement("li");
    li.className = "list-header";
    li.textContent = text;
    listEl.appendChild(li);
  };

  const addRow = (c, suggestedRow) => {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    if (suggestedRow) btn.classList.add("suggested");
    const t = document.createElement("strong");
    t.textContent = c.title;
    const s = document.createElement("span");
    s.textContent = [c.username, c.url].filter(Boolean).join(" · ");
    btn.title = [c.title, s.textContent].filter(Boolean).join("\n"); // the full text the ellipsis cuts
    btn.append(t, s);
    btn.addEventListener("click", () => showDetail(c));
    li.appendChild(btn);
    listEl.appendChild(li);
  };

  // Default view: suggested for this site on top, then every other credential.
  const renderDefault = () => {
    listEl.innerHTML = "";
    if (!allCredentials.length) {
      addHeader("Nessuna credenziale.");
      return;
    }
    if (suggested.length) {
      addHeader(`Suggerite per ${currentHost}`);
      suggested.forEach((c) => addRow(c, true));
      if (others.length) addHeader("Altre credenziali");
    }
    others.forEach((c) => addRow(c, false));
  };

  const renderSearch = (creds) => {
    listEl.innerHTML = "";
    if (!creds.length) {
      addHeader("Nessun risultato.");
      return;
    }
    creds.forEach((c) => addRow(c, false));
  };

  renderDefault();
  // Enter opens the first row shown.
  searchEl.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const first = listEl.querySelector("li button");
    if (first) first.click();
  });
  searchEl.addEventListener("input", () => {
    const q = searchEl.value.trim().toLowerCase();
    if (!q) return renderDefault();
    renderSearch(
      allCredentials.filter((c) =>
        [c.title, c.username, c.url].some((f) => f && f.toLowerCase().includes(q))
      )
    );
  });
}

function showDetail(credential) {
  render("tpl-detail");
  document.getElementById("d-title").textContent = credential.title;
  document.getElementById("d-username").value = credential.username;
  document.getElementById("d-password").value = credential.password;
  document.getElementById("d-url").value = credential.url;

  document.getElementById("back").addEventListener("click", () => showList());
  document.getElementById("d-toggle").addEventListener("click", () => {
    const pw = document.getElementById("d-password");
    pw.type = pw.type === "password" ? "text" : "password";
  });
  view.querySelectorAll(".copy").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const value = credential[btn.dataset.field] || "";
      if (btn.dataset.field === "password" && value) {
        // Emptied again in 30 s by the service worker, if still there.
        await copySecret(value, 30);
        document.getElementById("d-copy-hint").hidden = false;
      } else {
        await navigator.clipboard.writeText(value);
      }
      btn.textContent = "✓";
      setTimeout(() => (btn.textContent = "⧉"), 1200);
    });
  });
  // rdp:// credential: offer the connection file instead of the autofill
  // buttons, which have no web form to act on. Parsing decides whether the
  // button exists at all, so a malformed rdp:// never advertises an action
  // that would fail.
  const rdpTarget = parseRdpUrl(credential.url);
  const rdpBtn = document.getElementById("d-rdp");
  const rdpFileBtn = document.getElementById("d-rdp-file");
  const rdpHint = document.getElementById("d-rdp-hint");
  if (rdpTarget) {
    document.getElementById("d-fill-here").hidden = true;
    document.getElementById("d-fill").hidden = true;
    rdpBtn.hidden = false;
    rdpFileBtn.hidden = false;
    rdpHint.hidden = false;
    rdpHint.textContent = `${rdpTarget.host}:${rdpTarget.port} — la password viene copiata negli appunti: non può essere inserita nel file. Se la sessione non si avvia, installa l'handler RDP o usa il file .rdp.`;

    // The password cannot live inside a .rdp file, so both actions put it on
    // the clipboard for the prompt Windows shows.
    const copyPassword = async () => {
      if (!credential.password) return;
      try {
        // Longer than the detail copy: the Windows prompt comes after the
        // connection starts.
        await copySecret(credential.password, 90);
      } catch (e) {
        /* clipboard denied: it can still be copied by hand above */
      }
    };
    const flash = (btn, text, restore) => {
      btn.textContent = text;
      setTimeout(() => (btn.textContent = restore), 2500);
    };

    // Works only where rdp:// has been registered as a protocol handler
    // (tools/rdp-protocol-handler); Windows ships none. Nothing in JavaScript
    // can detect that, so the file stays available beside it.
    rdpBtn.addEventListener("click", async () => {
      await copyPassword();
      // location.href, not chrome.tabs.update: navigating a tab to a
      // non-http scheme is not reliably allowed, while the popup handing the
      // URL to the OS is the same path the website uses.
      window.location.href = rdpLaunchUrl(rdpTarget, credential.username);
      // Whether the OS picked the link up is not observable from here, so this
      // reports what was done, not that it worked.
      flash(rdpBtn, "Richiesta inviata", "Apri sessione remota");
    });

    rdpFileBtn.addEventListener("click", async () => {
      await copyPassword();
      const file = buildRdpFile(rdpTarget, credential.username);
      const href = URL.createObjectURL(new Blob([file], { type: "application/x-rdp" }));
      const a = document.createElement("a");
      a.href = href;
      a.download = rdpFileName(credential.title, rdpTarget);
      a.click();
      // Keep the popup open: closing it here can cancel the download before the
      // browser has taken the blob. Revoke late for the same reason.
      setTimeout(() => URL.revokeObjectURL(href), 30_000);
      flash(rdpFileBtn, "✓ Scaricato", "Scarica file .rdp");
    });
  }

  // Fill the current page directly, without navigating (handled in background
  // via chrome.scripting so it works even after the popup closes).
  document.getElementById("d-fill-here").addEventListener("click", async () => {
    if (currentTabId == null) return window.close();
    await fillHere(credential);
  });

  document.getElementById("d-fill").addEventListener("click", async () => {
    const url = credential.url;
    const sameSite = currentHost && url && url.toLowerCase().includes(currentHost.toLowerCase());
    if (!sameSite && /^https?:\/\//i.test(url)) {
      // Navigate + fill orchestrated by the service worker (survives popup close).
      await send({ type: "GOTO_FILL", tabId: currentTabId, url, credential });
      window.close();
    } else if (currentTabId != null) {
      await fillHere(credential);
    } else {
      window.close();
    }
  });
}

/** Fill the open tab. On a site that isn't the credential's own, ask first —
 * and name both sites, so a look-alike domain is visible before it gets a
 * password. The question is drawn in the popup: window.confirm() is not
 * reliable in an extension popup (it can close the popup or never show). The
 * popup closes once there is nothing left to ask. */
async function fillHere(credential) {
  const resp = await send({ type: "FILL_ACTIVE", tabId: currentTabId, credential });
  if (!resp || !resp.mismatch || !resp.host) return window.close();
  render("tpl-confirm");
  // Same host: what differs is the protocol (the credential asks for https).
  const sameHost = resp.credHost && resp.host === resp.credHost;
  const fPage = document.getElementById("f-page");
  fPage.textContent = sameHost ? `«${resp.https ? "https" : "http"}://${resp.host}»` : `«${resp.host}»`;
  if (sameHost) fPage.after(" (connessione non protetta)");
  document.getElementById("f-cred").textContent = resp.credHost
    ? sameHost
      ? `«https://${resp.credHost}»`
      : `«${resp.credHost}»`
    : "nessun sito (credenziale senza URL)";
  const no = document.getElementById("f-no");
  const yes = document.getElementById("f-yes");
  no.addEventListener("click", () => showDetail(credential));
  yes.addEventListener("click", async () => {
    yes.disabled = true;
    no.disabled = true;
    await send({ type: "FILL_ACTIVE", tabId: currentTabId, credential, confirmedHost: resp.host, confirmedHttps: resp.https === true });
    window.close();
  });
  // Safe default under the cursor: Annulla.
  no.focus();
}

btnLock.addEventListener("click", async () => {
  await send({ type: "LOCK" });
  init();
});

init();
