import { Component, ErrorInfo, lazy, ReactNode, Suspense, useEffect } from "react";
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { CloudOff } from "lucide-react";
import { setSessionLostHandler } from "./api/client";
import { useAuthStore } from "./store/authStore";
import { initOfflineWatchers } from "./store/offlineStore";
import { useVaultStore } from "./store/vaultStore";
import Layout from "./components/Layout";
import VaultGate from "./components/vault/VaultGate";
import LoginPage from "./pages/LoginPage";
import RegisterPage from "./pages/RegisterPage";
import ForgotPasswordPage from "./pages/ForgotPasswordPage";
import TokenPasswordPage from "./pages/TokenPasswordPage";
import VaultPage from "./pages/VaultPage";

// Secondary pages are lazy-loaded to keep the initial bundle small. Kept as
// named loaders so they can also be warmed up ahead of time — see prefetch().
const loaders = {
  groups: () => import("./pages/GroupsPage"),
  users: () => import("./pages/UsersPage"),
  imports: () => import("./pages/ImportPage"),
  settings: () => import("./pages/SettingsPage"),
  audit: () => import("./pages/AuditPage"),
  legal: () => import("./pages/LegalPage"),
};

const GroupsPage = lazy(loaders.groups);
const UsersPage = lazy(loaders.users);
const ImportPage = lazy(loaders.imports);
const SettingsPage = lazy(loaders.settings);
const AuditPage = lazy(loaders.audit);
const LegalPage = lazy(loaders.legal);

/**
 * Pull every lazy chunk down while the network is there.
 *
 * The service worker caches build assets as they are requested, so a page the
 * user had never opened had no chunk on disk — and offline its import() simply
 * rejected, leaving Suspense waiting forever on a blank screen. Fetching them
 * up front is what makes every page, not just the vault, survive going offline.
 * Idle-time and failure-tolerant: this is a warm-up, never a blocker.
 */
function prefetchPages() {
  if (typeof navigator !== "undefined" && navigator.onLine === false) return;
  const run = () => {
    for (const load of Object.values(loaders)) load().catch(() => undefined);
  };
  if (typeof requestIdleCallback === "function") requestIdleCallback(run, { timeout: 4000 });
  else setTimeout(run, 1500);
}

/**
 * A chunk that cannot be fetched throws inside Suspense, which on its own
 * renders nothing at all. Catch it and say what happened instead of showing a
 * black screen.
 */
class PageBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Caricamento pagina non riuscito", error, info);
  }

  componentDidUpdate(prev: { children: ReactNode }) {
    // Navigating elsewhere clears the error, so one broken page does not wedge
    // the whole app until a reload.
    if (this.state.failed && prev.children !== this.props.children) {
      this.setState({ failed: false });
    }
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="mx-auto max-w-md py-16 text-center">
        <p className="text-sm font-semibold">Pagina non disponibile</p>
        <p className="mt-1 text-sm text-slate-500">
          Non è stato possibile caricarla. Se sei offline, apri questa sezione almeno una volta
          con la rete attiva.
        </p>
        <button className="btn-secondary mt-4" onClick={() => window.location.reload()}>
          Riprova
        </button>
      </div>
    );
  }
}

/**
 * Shown instead of a page that cannot work from the local copy. These sections
 * read live server state — group membership, the user directory, the audit
 * trail — so rendering them from a snapshot would show figures that are merely
 * old, with no way to tell how old. Better to say the section is unavailable
 * than to present stale data as current.
 */
function OfflineUnavailable() {
  return (
    <div className="mx-auto max-w-md py-20 text-center">
      <span className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-slate-100 text-slate-400 dark:bg-slate-800">
        <CloudOff size={22} />
      </span>
      <p className="text-sm font-semibold">Sezione non disponibile offline</p>
      <p className="mt-1.5 text-sm text-slate-500">
        Questa sezione richiede una connessione. Senza rete è consultabile solo il vault, in sola
        lettura.
      </p>
      <Link to="/" className="btn-secondary mt-5 inline-flex">
        Torna al vault
      </Link>
    </div>
  );
}

function Protected({
  children,
  /** False for sections that need the server; offline they are replaced by a
   * notice rather than rendered from stale data. */
  availableOffline = true,
}: {
  children: ReactNode;
  availableOffline?: boolean;
}) {
  const user = useAuthStore((s) => s.user);
  const checking = useAuthStore((s) => s.checking);
  const offline = useVaultStore((s) => s.offline);
  const location = useLocation();
  if (checking) {
    return (
      <div className="flex min-h-dvh items-center justify-center">
        <div className="h-10 w-10 animate-spin rounded-full border-4 border-slate-300 border-t-accent-600" />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search + location.hash }} />;
  // The vault gate wraps EVERY authenticated page, not just the vault: once it
  // auto-locks on inactivity, nothing behind the login (groups, users, audit,
  // settings) is reachable until the password is re-entered. It sits inside the
  // Layout so the sidebar — and with it "Esci" and the theme switch — stays
  // usable while locked.
  return (
    <Layout>
      <VaultGate>{offline && !availableOffline ? <OfflineUnavailable /> : children}</VaultGate>
    </Layout>
  );
}

const fallback = (
  <div className="flex h-[50vh] items-center justify-center">
    <div className="h-8 w-8 animate-spin rounded-full border-4 border-slate-300 border-t-accent-600" />
  </div>
);

export default function App() {
  const bootstrap = useAuthStore((s) => s.bootstrap);
  useEffect(() => {
    // A session that runs out mid-use used to leave the app standing there: the
    // 401s surfaced as stray error toasts and the only hint was a line of text
    // telling the user to go back to the login page themselves. Drop the
    // identity instead — `Protected` then routes to /login on its own — and
    // seal the vault so the decrypted key does not outlive the session it
    // belonged to. An in-use session slides forward server-side, so this only
    // fires on a session that really is over.
    setSessionLostHandler(() => {
      // Offline the API is expected to fail; the snapshot is the point.
      if (useVaultStore.getState().offline) return;
      useAuthStore.getState().expireSession();
      useVaultStore.getState().endSession();
    });
    initOfflineWatchers();
    bootstrap();
    prefetchPages();
    // Coming back online is the next chance to warm anything that was missed.
    window.addEventListener("online", prefetchPages);
    return () => window.removeEventListener("online", prefetchPages);
  }, [bootstrap]);

  return (
    <BrowserRouter>
      <PageBoundary>
      <Suspense fallback={fallback}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/activate" element={<TokenPasswordPage mode="activate" />} />
          <Route path="/reset-password" element={<TokenPasswordPage mode="reset" />} />
          <Route path="/privacy" element={<LegalPage />} />
          <Route path="/" element={<Protected><VaultPage /></Protected>} />
          <Route path="/groups" element={<Protected availableOffline={false}><GroupsPage /></Protected>} />
          <Route path="/users" element={<Protected availableOffline={false}><UsersPage /></Protected>} />
          <Route path="/import" element={<Protected availableOffline={false}><ImportPage /></Protected>} />
          {/* Settings stays reachable offline on purpose: it holds the controls
              for the local copy itself and the way out of the session. Locking
              it would strand a user with no way to turn the copy off. */}
          <Route path="/settings" element={<Protected><SettingsPage /></Protected>} />
          <Route path="/audit" element={<Protected availableOffline={false}><AuditPage /></Protected>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
      </PageBoundary>
    </BrowserRouter>
  );
}
