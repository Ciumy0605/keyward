import { create } from "zustand";

/**
 * Sensitive-operation authorization window, SEPARATE from the login/unlock
 * session. Copying/revealing a password, exporting or a critical delete asks
 * for the master (login) password once, then stays authorized for a while so
 * the user isn't prompted again for every copy. After the window expires the
 * next sensitive action prompts again.
 *
 * The password is verified client-side by `verifyPassword` in the vault store
 * (it decrypts the private key with it); nothing is sent to the server here.
 */
const AUTH_WINDOW_MS = 15 * 60 * 1000;

// Persist the authorization deadline so a page refresh doesn't drop the
// window (session-scoped: cleared on tab close and on vault lock, same as the
// unlocked private key). No secret is stored — only a timestamp.
const REAUTH_KEY = "vault_reauth_until";
function loadAuthorizedUntil(): number {
  const v = Number(sessionStorage.getItem(REAUTH_KEY) || 0);
  return Number.isFinite(v) ? v : 0;
}
function saveAuthorizedUntil(ts: number) {
  if (ts > Date.now()) sessionStorage.setItem(REAUTH_KEY, String(ts));
  else sessionStorage.removeItem(REAUTH_KEY);
}

type ReauthReason = "copy" | "reveal" | "export" | "delete" | "rdp" | "generic";

interface ReauthRequest {
  reason: ReauthReason;
  /** Asked regardless of the window: the dialog must not promise 15 minutes. */
  force: boolean;
  resolve: () => void;
  reject: (err: Error) => void;
}

interface ReauthState {
  authorizedUntil: number;
  request: ReauthRequest | null;
  /** True while the reauth modal should be visible. */
  isAuthorized: () => boolean;
  /** Extend the authorization window (call after a successful verification). */
  grant: () => void;
  /** Resolve now if still authorized, otherwise open the modal and wait.
   * `force` ignores the open window and always asks — used for exports, where
   * the convenience window (earned by e.g. a single password copy) must not
   * unlock bulk plaintext extraction. */
  require: (reason?: ReauthReason, force?: boolean) => Promise<void>;
  /** Called by the modal on a successful password verification. */
  complete: () => void;
  /** Called by the modal when the user cancels. */
  cancel: () => void;
  /** Drop the window + any pending request (on lock/logout). */
  reset: () => void;
}

export const useReauthStore = create<ReauthState>((set, get) => ({
  authorizedUntil: loadAuthorizedUntil(),
  request: null,

  isAuthorized: () => Date.now() < get().authorizedUntil,

  grant: () => {
    const until = Date.now() + AUTH_WINDOW_MS;
    saveAuthorizedUntil(until);
    set({ authorizedUntil: until });
  },

  require: (reason = "generic", force = false) => {
    if (!force && get().isAuthorized()) return Promise.resolve();
    // If a request is already open, chain onto it so a second sensitive action
    // doesn't stack a second modal.
    const existing = get().request;
    if (existing) {
      return new Promise<void>((resolve, reject) => {
        const origResolve = existing.resolve;
        const origReject = existing.reject;
        existing.resolve = () => {
          origResolve();
          resolve();
        };
        existing.reject = (e) => {
          origReject(e);
          reject(e);
        };
      });
    }
    return new Promise<void>((resolve, reject) => {
      set({ request: { reason, force, resolve, reject } });
    });
  },

  complete: () => {
    const req = get().request;
    const until = Date.now() + AUTH_WINDOW_MS;
    saveAuthorizedUntil(until);
    set({ authorizedUntil: until, request: null });
    req?.resolve();
  },

  cancel: () => {
    const req = get().request;
    set({ request: null });
    req?.reject(new Error("reauth-cancelled"));
  },

  reset: () => {
    const req = get().request;
    saveAuthorizedUntil(0);
    set({ authorizedUntil: 0, request: null });
    req?.reject(new Error("reauth-cancelled"));
  },
}));
