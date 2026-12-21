/** Offscreen document: clipboard access for the service worker.
 *
 * An offscreen document never has focus, so navigator.clipboard is not usable
 * here; document.execCommand is, with the clipboardRead / clipboardWrite
 * permissions. The clipboard is emptied only if it still holds the value whose
 * hash the worker kept — anything the user copied since is left alone. */

import { sha256Hex } from "./clip.js";

function readClipboard() {
  const area = document.getElementById("clip");
  area.value = "";
  area.focus();
  if (!document.execCommand("paste")) return null;
  return area.value;
}

function emptyClipboard() {
  const onCopy = (e) => {
    e.clipboardData.setData("text/plain", "");
    e.preventDefault();
  };
  document.addEventListener("copy", onCopy);
  try {
    return document.execCommand("copy");
  } finally {
    document.removeEventListener("copy", onCopy);
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.target !== "offscreen" || sender.id !== chrome.runtime.id) return;
  if (msg.type !== "CLEAR_IF_HASH") return;
  (async () => {
    const current = readClipboard();
    if (current == null || !current) return sendResponse({ cleared: false });
    if ((await sha256Hex(current)) !== msg.hash) return sendResponse({ cleared: false });
    sendResponse({ cleared: emptyClipboard() });
  })();
  return true;
});
