/** Shared by the popup (which copies) and the offscreen document (which
 * clears): the clipboard is compared by hash, so the copied password itself is
 * never handed to the service worker a second time. */

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Copy a password and have the service worker empty the clipboard after
 * `seconds`, if it still holds it then. */
export async function copySecret(value, seconds = 30) {
  await navigator.clipboard.writeText(value);
  const hash = await sha256Hex(value);
  await new Promise((resolve) =>
    chrome.runtime.sendMessage({ type: "ARM_CLIPBOARD_CLEAR", hash, seconds }, resolve)
  );
}
