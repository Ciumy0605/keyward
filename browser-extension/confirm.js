/** Confirm window: "fill a credential of another site into this page?".
 *
 * Knows only the nonce in its own URL. What is being confirmed comes from the
 * service worker, which answers this window and nothing else; the answer goes
 * back the same way, once. The password never passes through here. */

const nonce = location.hash.slice(1);
const $ = (id) => document.getElementById(id);

function send(message) {
  return new Promise((resolve) => chrome.runtime.sendMessage(message, resolve));
}

function gone() {
  $("ask").hidden = true;
  $("c-gone").hidden = false;
  setTimeout(() => window.close(), 4000);
}

async function answer(accept) {
  $("c-yes").disabled = true;
  $("c-no").disabled = true;
  const resp = await send({ type: "ANSWER_FILL", nonce, accept });
  if (accept && (!resp || !resp.ok)) {
    $("ask").hidden = true;
    $("c-error").textContent =
      "Non compilato: la pagina è cambiata, è stata chiusa o il vault si è bloccato.";
    $("c-error").hidden = false;
    setTimeout(() => window.close(), 4000);
    return;
  }
  window.close();
}

async function init() {
  const p = await send({ type: "PENDING_FILL", nonce });
  if (!p || !p.ok) return gone();
  $("c-page").textContent = `${p.pageHttps ? "https" : "http"}://${p.pageHost}`;
  $("c-title").textContent = `«${p.title || "senza titolo"}»`;
  $("c-cred").textContent = p.credHost || "nessun sito (credenziale senza URL)";
  $("c-user").textContent = p.username ? `Utente: ${p.username}` : "";
  $("ask").hidden = false;
  $("c-yes").addEventListener("click", () => answer(true));
  $("c-no").addEventListener("click", () => answer(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") answer(false);
  });
  // Safe default under the cursor: Annulla.
  $("c-no").focus();

  const tick = () => {
    const left = Math.ceil((p.expiresAt - Date.now()) / 1000);
    if (left <= 0) return gone();
    $("c-timer").textContent = `La richiesta scade tra ${left} s.`;
    setTimeout(tick, 1000);
  };
  tick();
}

init();
