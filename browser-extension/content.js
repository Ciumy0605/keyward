/**
 * Content script: badge on password fields + inline credential menu + autofill.
 * Uses native input value setters so React/Vue/Angular forms register changes.
 *
 * SECURITY. This code runs inside the document of a site nobody vetted, so it
 * is written on two assumptions: the page is hostile, and it can see anything
 * that reaches the page's DOM.
 *
 *   - The UI lives in a CLOSED shadow root. Badge and menu used to be appended
 *     straight to document.body, which put the title and username of every row
 *     on show where the page's own scripts could read them, and let the page's
 *     CSS restyle the rows — relabel one, and the user hands a password to the
 *     wrong site believing they picked the right one. A closed root is opaque to
 *     both: the page cannot query into it and its stylesheets do not cross the
 *     boundary. That is also why the styles are inlined here instead of being
 *     injected as a page-level stylesheet.
 *   - The background hands this script only the credentials matching THIS site,
 *     and never a password. The password of a single credential is fetched the
 *     moment the user clicks its row, and is not kept afterwards.
 *   - "This site" is decided by the background from the URL the browser reports
 *     for this document, not from anything this script says. A credential of
 *     another site (found with the search) is never sent here on a click: the
 *     background asks the user in a window of the extension and, on a yes,
 *     sends the fill to this document only (FILL_CREDENTIAL below).
 */
(() => {
  if (window.__keywardContentLoaded) return;
  window.__keywardContentLoaded = true;

  // Never decorate the vault's own web app (login/settings have password
  // fields but must not show the autofill badge on themselves). Recognised by
  // the marker in its index.html, wherever it is installed. A site copying the
  // marker only switches the badge off on itself.
  if (document.querySelector('meta[name="application-name"][content="KeyWard"]')) return;

  const BADGE_CLASS = "keyward-badge";
  const MENU_ID = "keyward-menu";

  /* Styles for the shadow root. Inside a closed root the page's rules never
     reach these elements, but inherited properties (font, colour) still cross
     the boundary — hence the explicit values. The !important on the badge is
     kept because it costs nothing and documents which dimensions are load
     bearing. */
  const SHADOW_CSS = `
.keyward-badge {
  all: unset;
  position: absolute !important;
  z-index: 2147483646 !important;
  box-sizing: border-box !important;
  display: block;
  width: 26px !important;
  height: 26px !important;
  min-width: 26px !important;
  min-height: 26px !important;
  max-width: 26px !important;
  max-height: 26px !important;
  padding: 0 !important;
  margin: 0 !important;
  border: none !important;
  border-radius: 7px !important;
  line-height: 1 !important;
  cursor: pointer !important;
  background-color: #059669 !important;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='white'%3E%3Cpath d='M12 2a5 5 0 0 0-5 5v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5zm-3 5a3 3 0 1 1 6 0v3H9V7zm3 7a1.5 1.5 0 0 1 .75 2.8V18a.75.75 0 1 1-1.5 0v-1.2A1.5 1.5 0 0 1 12 14z'/%3E%3C/svg%3E") !important;
  background-size: 15px 15px !important;
  background-repeat: no-repeat !important;
  background-position: center !important;
  box-shadow: 0 2px 6px rgba(5, 150, 105, 0.35) !important;
  opacity: 0.92 !important;
  transition: transform 0.12s ease, box-shadow 0.12s ease, opacity 0.12s ease !important;
}
.keyward-badge:hover {
  opacity: 1 !important;
  transform: scale(1.08) !important;
  box-shadow: 0 3px 10px rgba(5, 150, 105, 0.5) !important;
}
.keyward-badge:active {
  transform: scale(0.96) !important;
}

#keyward-menu {
  position: absolute;
  z-index: 2147483647;
  min-width: 260px;
  max-width: 340px;
  overflow: hidden;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.18);
  font-family: system-ui, -apple-system, sans-serif;
  font-size: 13px;
  padding: 4px;
}
.keyward-search {
  box-sizing: border-box;
  width: 100%;
  margin: 2px 0 4px;
  padding: 8px 10px;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  font-size: 13px;
  font-family: inherit;
  color: #0f172a;
  background: #f8fafc;
  outline: none;
}
.keyward-search:focus {
  border-color: #059669;
  background: #ffffff;
}
.keyward-list {
  max-height: 260px;
  overflow-y: auto;
}
.keyward-row {
  display: flex;
  flex-direction: column;
  gap: 1px;
  width: 100%;
  padding: 8px 10px;
  border: none;
  background: transparent;
  border-radius: 6px;
  cursor: pointer;
  text-align: left;
  color: #0f172a;
  font-family: inherit;
  font-size: 13px;
}
.keyward-row:hover {
  background: #f1f5f9;
}
.keyward-row strong {
  font-weight: 600;
}
.keyward-row span {
  color: #64748b;
  font-size: 12px;
}
.keyward-muted {
  color: #94a3b8;
  cursor: default;
}
.keyward-header {
  padding: 6px 10px 3px;
  font-size: 10px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #94a3b8;
}
.keyward-row.suggested {
  background: #ecfdf5;
}
.keyward-row.suggested:hover {
  background: #d1fae5;
}
`;

  /* The one element of ours the page can see. It carries no content — the UI is
     behind its closed root — and is pinned to the document origin so the
     absolute coordinates inside it stay page coordinates, exactly as they were
     when badge and menu sat in the body. */
  let shadow = null;
  let host = null;

  function ui() {
    if (shadow) return shadow;
    host = document.createElement("div");
    host.style.cssText =
      "all:initial;position:absolute;top:0;left:0;width:0;height:0;z-index:2147483647";
    shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = SHADOW_CSS;
    shadow.appendChild(style);
    document.body.appendChild(host);
    return shadow;
  }

  function setNativeValue(input, value) {
    const proto = input instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
    setter.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function findUsernameInput(passwordInput) {
    const form = passwordInput.closest("form") || document;
    const candidates = Array.from(
      form.querySelectorAll(
        'input[type="text"], input[type="email"], input:not([type])'
      )
    ).filter((i) => i.offsetParent !== null);
    // Prefer the visible text/email input closest before the password field.
    let best = null;
    for (const c of candidates) {
      const pos = passwordInput.compareDocumentPosition(c);
      if (pos & Node.DOCUMENT_POSITION_PRECEDING) best = c;
    }
    return best || candidates[0] || null;
  }

  /** The password for one credential, asked for at the moment of the click.
   * The background answers only for a credential of this very document; for
   * any other it sends nothing and asks the user in a window of its own
   * (`confirming`), filling from there if they agree. */
  function fetchSecret(id) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: "GET_CREDENTIAL_SECRET", id }, (resp) => {
        resolve(resp || null);
      });
    });
  }

  /** The same test the background ran, made again here at the moment of
   * writing: same host (or a subdomain, when the guard allows it) and https
   * when required. */
  function pageMatches(guard) {
    if (!guard || !guard.host) return false;
    const h = location.hostname.toLowerCase();
    const hostOk = h === guard.host || (guard.sub && h.endsWith("." + guard.host));
    return hostOk && (!guard.https || location.protocol === "https:");
  }

  function fillFields(credential) {
    const passwordInput =
      document.querySelector('input[type="password"]:not([disabled])') || null;
    if (passwordInput) {
      if (credential.password) setNativeValue(passwordInput, credential.password);
      const usernameInput = findUsernameInput(passwordInput);
      if (usernameInput && credential.username) {
        setNativeValue(usernameInput, credential.username);
      }
      return true;
    }
    // No password field: maybe a username-only step. Fill the first visible
    // text/email input if we have a username.
    if (credential.username) {
      const textInput = Array.from(
        document.querySelectorAll('input[type="text"], input[type="email"], input:not([type])')
      ).find((i) => i.offsetParent !== null);
      if (textInput) {
        setNativeValue(textInput, credential.username);
        return true;
      }
    }
    return false;
  }

  /** Click on a menu row: fetch that one secret, fill, forget it. */
  async function fillById(id) {
    const secret = await fetchSecret(id);
    closeMenu();
    if (!secret || !secret.ok || !pageMatches(secret.guard)) return false;
    return fillFields(secret);
  }

  /** Retry filling while the login form finishes rendering (SPA / slow load). */
  function fillWithRetry(credential, attempts = 10) {
    if (fillFields(credential) || attempts <= 0) return;
    setTimeout(() => fillWithRetry(credential, attempts - 1), 300);
  }

  function siteOf(url) {
    if (!url) return "";
    try {
      return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : "https://" + url).hostname;
    } catch (e) {
      return "";
    }
  }

  function closeMenu() {
    shadow?.getElementById(MENU_ID)?.remove();
  }

  function openMenu(anchor) {
    closeMenu();
    chrome.runtime.sendMessage({ type: "GET_CREDENTIALS" }, (resp) => {
      const root = ui();
      const menu = document.createElement("div");
      menu.id = MENU_ID;
      const rect = anchor.getBoundingClientRect();
      menu.style.top = `${rect.bottom + window.scrollY + 4}px`;
      menu.style.left = `${rect.left + window.scrollX}px`;

      // Only what matches this site, and never a password: see the note at the
      // top of the file.
      const suggested = resp && resp.suggested ? resp.suggested : [];
      const otherCount = resp && resp.otherCount ? resp.otherCount : 0;

      if (!resp || !resp.unlocked) {
        const row = document.createElement("div");
        row.className = "keyward-row keyward-muted";
        row.textContent = "Vault bloccato — apri l'estensione per sbloccare";
        menu.appendChild(row);
      } else {
        const search = document.createElement("input");
        search.type = "text";
        search.className = "keyward-search";
        search.placeholder = "Cerca credenziali...";
        search.addEventListener("click", (e) => e.stopPropagation());
        menu.appendChild(search);

        const list = document.createElement("div");
        list.className = "keyward-list";
        menu.appendChild(list);

        const addHeader = (text) => {
          const h = document.createElement("div");
          h.className = "keyward-header";
          h.textContent = text;
          list.appendChild(h);
        };
        const addMuted = (text) => {
          const row = document.createElement("div");
          row.className = "keyward-row keyward-muted";
          row.textContent = text;
          list.appendChild(row);
        };
        const addRow = (c, favorite) => {
          const row = document.createElement("button");
          row.type = "button";
          row.className = favorite ? "keyward-row suggested" : "keyward-row";
          const title = document.createElement("strong");
          title.textContent = favorite ? `★ ${c.title}` : c.title;
          const sub = document.createElement("span");
          // A row of another site fills only after a yes in KeyWard's own
          // window: say so before the click, and name the site.
          sub.textContent = favorite
            ? c.username
            : [c.username, `altro sito${siteOf(c.url) ? ": " + siteOf(c.url) : ""} · chiede conferma`]
                .filter(Boolean)
                .join(" · ");
          row.append(title, sub);
          row.addEventListener("click", () => fillById(c.id));
          list.appendChild(row);
        };

        const showSuggested = () => {
          list.textContent = "";
          if (suggested.length) {
            addHeader(`Suggerite per ${location.hostname}`);
            suggested.forEach((c) => addRow(c, true));
          } else {
            addMuted("Nessuna credenziale per questo sito");
          }
          if (otherCount) {
            addHeader(
              otherCount === 1
                ? "Un'altra credenziale nel vault — cerca per titolo, utente o indirizzo"
                : `Altre ${otherCount} credenziali nel vault — cerca per titolo, utente o indirizzo`
            );
          }
        };

        // The rest of the vault is reachable only through a search the user
        // types, answered by the background with a capped, password-free list.
        // Nothing arrives in this page just because the menu was opened.
        let queryToken = 0;
        const runSearch = (query) => {
          const q = query.trim();
          if (!q) {
            showSuggested();
            return;
          }
          const token = ++queryToken;
          chrome.runtime.sendMessage(
            { type: "SEARCH_CREDENTIALS", query: q },
            (r) => {
              if (token !== queryToken) return; // a later keystroke already won
              list.textContent = "";
              const matches = (r && r.matches) || [];
              if (!matches.length) return addMuted("Nessun risultato");
              matches.forEach((c) => addRow(c, !!c.suggested));
            }
          );
        };

        showSuggested();
        search.addEventListener("input", () => runSearch(search.value));
        setTimeout(() => search.focus(), 0);
      }
      root.appendChild(menu);
      setTimeout(() => {
        document.addEventListener("click", function onDoc(e) {
          // Events from inside a closed root are retargeted to the host, so the
          // host is what a click of ours shows up as from out here.
          if (!e.composedPath().includes(host)) {
            closeMenu();
            document.removeEventListener("click", onDoc);
          }
        });
      }, 0);
    });
  }

  function decorate(input) {
    if (input.dataset.keywardDecorated) return;
    input.dataset.keywardDecorated = "1";
    const badge = document.createElement("button");
    badge.type = "button";
    badge.className = BADGE_CLASS;
    badge.title = "KeyWard — compila credenziali";
    badge.setAttribute("aria-label", "Compila dal vault");
    badge.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      openMenu(input);
    });

    const BADGE = 20;
    const GAP = 6;
    const place = () => {
      // The SPA dropped the field: drop the badge and stop listening with it.
      if (!input.isConnected) {
        window.removeEventListener("resize", place);
        window.removeEventListener("scroll", place);
        badge.remove();
        return;
      }
      const rect = input.getBoundingClientRect();
      if (rect.width === 0) {
        badge.style.display = "none";
        return;
      }
      badge.style.display = "block";
      badge.style.top = `${rect.top + window.scrollY + (rect.height - BADGE) / 2}px`;
      // Sit just OUTSIDE the right edge so we never cover the site's own field
      // icons (clear/reveal). Tuck inside only if there's no room to the right.
      const outside = rect.right + GAP + BADGE <= window.innerWidth;
      badge.style.left = outside
        ? `${rect.right + window.scrollX + GAP}px`
        : `${rect.right + window.scrollX - BADGE - 4}px`;
    };
    place();
    ui().appendChild(badge);
    window.addEventListener("resize", place, { passive: true });
    window.addEventListener("scroll", place, { passive: true });
    // The field is often laid out AFTER we first run (SPA / async login form):
    // re-place a few times and whenever the input resizes, so the badge doesn't
    // stay hidden until something else forces a repaint.
    [150, 400, 800, 1500, 3000].forEach((ms) => setTimeout(place, ms));
    if (typeof ResizeObserver !== "undefined") {
      try {
        new ResizeObserver(place).observe(input);
      } catch (e) {
        /* ignore */
      }
    }
  }

  function visiblePasswordFields() {
    return Array.from(document.querySelectorAll('input[type="password"]')).filter(
      (i) => i.offsetParent !== null
    );
  }

  /** Heuristic: only show the badge on login-like fields, not on registration /
   * change-password / config forms (e.g. cloud consoles that ask for several
   * account passwords). Login pages have a single "current-password" field;
   * forms with multiple password fields or an explicit new-password are not
   * a login. */
  function isLoginField(input, visibleCount) {
    const ac = (input.getAttribute("autocomplete") || "").toLowerCase();
    if (ac === "new-password") return false; // registration / set-new-password
    if (ac === "current-password") return true; // explicit login field
    // Otherwise decorate only when it's the single visible password field.
    return visibleCount() <= 1;
  }

  function scan() {
    // Counted once per scan, and only if a field needs it: it forces a layout.
    let visible = null;
    const visibleCount = () => (visible ??= visiblePasswordFields().length);
    document
      .querySelectorAll('input[type="password"]:not([data-keyward-decorated])')
      .forEach((input) => {
        if (isLoginField(input, visibleCount)) decorate(input);
      });
  }

  // A busy single-page app mutates the DOM many times a frame: one scan per
  // frame sees the same fields as one per mutation batch.
  let scanQueued = false;
  const queueScan = () => {
    if (scanQueued) return;
    scanQueued = true;
    requestAnimationFrame(() => {
      scanQueued = false;
      scan();
    });
  };

  scan();
  new MutationObserver(queueScan).observe(document.documentElement, {
    childList: true,
    subtree: true,
  });

  // A fill the user approved in the extension's confirm window, for a
  // credential of another site. Only the background can send this (it comes
  // through chrome.tabs.sendMessage), and only to this document; the host and
  // scheme the user saw named are checked again here before writing.
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type !== "FILL_CREDENTIAL" || sender.id !== chrome.runtime.id) return;
    if (!pageMatches(msg.guard)) {
      sendResponse({ ok: false });
      return;
    }
    fillWithRetry(msg.credential);
    sendResponse({ ok: true });
  });
})();
