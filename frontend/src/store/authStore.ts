import { create } from "zustand";
import { api, ApiError, isUnreachable, setCsrfToken } from "../api/client";
import type { LoginResponse, User } from "../api/types";
import { legacyAllowed, markMigrated, secretFields, serverSaysLegacy } from "../crypto/authKey";
import * as offlineDb from "../offline/db";
import { useFilterStore } from "./filterStore";

interface AuthState {
  user: User | null;
  checking: boolean;
  /** The startup probe reached no server. `navigator.onLine` cannot tell us
   * this — it only reports a network interface being up, and says "online" on
   * a wifi with no route out — so this is what the login screen goes by when
   * deciding whether the local copy is worth offering. */
  serverUnreachable: boolean;
  mfaRequired: boolean;
  /** The session ran out while the app was open, rather than the user leaving.
   * Kept so the login screen can say why it is being shown. */
  sessionExpired: boolean;
  /** True while a logout is tearing down the session — drives the fade overlay. */
  loggingOut: boolean;
  /** Login password kept ONLY transiently in memory to unlock/enroll the
   * vault right after login. Cleared as soon as it is consumed. */
  transientPassword: string | null;
  bootstrap: () => Promise<void>;
  /** Enter using the local snapshot's identity, for when the API is unreachable
   * and the session cookie is gone. Resolves false when there is nothing usable
   * to enter with. Grants no access on its own: the vault behind it is still
   * sealed until the master password opens it. */
  enterOffline: () => Promise<boolean>;
  login: (email: string, password: string, totp?: string) => Promise<boolean>;
  /** The session is gone (expired, or revoked server-side) while the app was
   * open. Drops the identity so the router falls back to the login screen on
   * its own. Deliberately NOT a logout: the local copy stays, and the caller
   * seals the vault separately. */
  expireSession: () => void;
  /** Sign out. `keepOffline` keeps the encrypted local copy on this device so
   * it can still be opened from the login screen without a network — the
   * user's explicit choice in Settings → Accesso offline ("Mantieni la copia
   * anche dopo l'uscita"), never the default. */
  logout: (opts?: { keepOffline?: boolean }) => Promise<void>;
  consumeTransientPassword: () => string | null;
  setUser: (u: User) => void;
}

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  checking: true,
  serverUnreachable: false,
  mfaRequired: false,
  sessionExpired: false,
  loggingOut: false,
  transientPassword: null,

  bootstrap: async () => {
    try {
      // Both calls only need the session cookie, so run them together to shave
      // a round-trip off the initial load.
      const [user, csrf] = await Promise.all([
        api.get<User>("/api/auth/me"),
        api.get<{ csrf_token: string; user_id?: number }>("/api/auth/csrf"),
      ]);
      if (csrf.user_id !== undefined && csrf.user_id !== user.id) {
        setCsrfToken(null);
        throw new ApiError(401, "La sessione è cambiata durante la verifica. Accedi di nuovo.");
      }
      setCsrfToken(csrf.csrf_token, user.id);
      set({ user, checking: false, serverUnreachable: false });
    } catch (e) {
      const unreachable = isUnreachable(e);
      // No network, offline access on, and the user did not log out: the
      // network simply dropped (or the tab was reloaded without it). Carry on
      // with the local copy as if nothing happened — the session cookie is
      // still there and the vault goes back online by itself when the server
      // answers again. Sending this user to the login page looked exactly like
      // being logged out.
      //
      // After an explicit logout the start goes through the login page instead,
      // which then leads with "Apri copia offline". And with the server
      // reachable but no session (a 401), never the copy: that gate could only
      // fail.
      if (unreachable && offlineDb.isOfflineEnabled() && !offlineDb.isSignedOut()) {
        // One retry: opening IndexedDB right after a tab restart can fail
        // transiently.
        let snapshot = await offlineDb.usableSnapshot().catch(() => null);
        if (!snapshot) {
          await new Promise((r) => setTimeout(r, 150));
          snapshot = await offlineDb.usableSnapshot().catch(() => null);
        }
        if (snapshot) {
          set({ user: snapshot.me, checking: false, serverUnreachable: true });
          return;
        }
      }
      set({ user: null, checking: false, serverUnreachable: unreachable });
    }
  },

  enterOffline: async () => {
    if (!offlineDb.isOfflineEnabled()) return false;
    const snapshot = await offlineDb.usableSnapshot().catch(() => null);
    if (!snapshot) return false;
    set({ user: snapshot.me, checking: false, mfaRequired: false });
    return true;
  },

  login: async (email, password, totp) => {
    // The password itself stays here: the server gets a key derived from it
    // (crypto/authKey.ts), and the password is kept only to unlock the vault.
    const secret = await secretFields(email, password);
    const body: Record<string, unknown> = { email, ...secret };
    if (totp) body.totp_code = totp;
    let resp: LoginResponse;
    try {
      resp = await api.post<LoginResponse>("/api/auth/login", body);
    } catch (e) {
      // An account created before scheme 2 has an old hash the derived key
      // can't match. Retry once with the password so the server can move it —
      // only when the server says the account is still on the old hash (a
      // typo on a migrated account used to send an almost-right password),
      // and never for an account this device has already seen moved.
      const generic = e instanceof ApiError && e.status === 401 && e.message === "Credenziali non valide.";
      if (!generic || secret.scheme !== 2 || !serverSaysLegacy(e.data) || !(await legacyAllowed(email))) throw e;
      resp = await api.post<LoginResponse>("/api/auth/login", { ...body, legacy_password: password });
    }
    if (resp.user?.auth_scheme === 2) void markMigrated(email);
    // A copy kept on this device by a previous account goes now, before
    // anything of the new account is shown or written next to it.
    // usableSnapshot() wipes a snapshot of any other user (and an expired one).
    if (resp.user) await offlineDb.usableSnapshot(resp.user.id).catch(() => null);
    if (!resp.mfa_required) offlineDb.setSignedOut(false);
    if (resp.mfa_required) {
      set({ mfaRequired: true });
      return false;
    }
    setCsrfToken(resp.csrf_token, resp.user?.id ?? null);
    set({
      user: resp.user,
      mfaRequired: false,
      sessionExpired: false,
      loggingOut: false,
      transientPassword: password,
    });
    return true;
  },

  expireSession: () => {
    if (!get().user) return; // already out: nothing to tear down, no second toast
    setCsrfToken(null);
    set({ user: null, transientPassword: null, mfaRequired: false, sessionExpired: true });
  },

  logout: async (opts) => {
    set({ loggingOut: true });
    try {
      await api.post("/api/auth/logout");
    } catch {
      // Offline, or the session already gone: there is nothing to revoke from
      // here, and the local teardown below must happen regardless.
    } finally {
      setCsrfToken(null);
      // The saved filter stays on disk for this user's next login; what must go
      // is the copy in memory, so the next account to log in on this machine
      // never renders through someone else's view.
      useFilterStore.getState().forget();
      // By default logging out takes the offline copy with it, or signing out
      // would leave a vault behind on a shared machine. Kept only when the user
      // turned on "Mantieni la copia anche dopo l'uscita" in Settings: the copy stays encrypted, opens only with the
      // master password, expires with its TTL, and the next login of another
      // account wipes it (see login above). The preference itself stays either
      // way, so the next login re-populates it.
      if (!opts?.keepOffline) await offlineDb.wipe().catch(() => undefined);
      // The user left on purpose: a later start with no network goes through
      // the login page, not straight back into the copy.
      offlineDb.setSignedOut(true);
      set({ user: null, transientPassword: null, sessionExpired: false });
    }
  },

  consumeTransientPassword: () => {
    const pw = get().transientPassword;
    set({ transientPassword: null });
    return pw;
  },

  setUser: (u) => set({ user: u }),
}));
