import { FormEvent, useEffect, useState } from "react";
import { CloudOff } from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuthStore } from "../store/authStore";
import { ApiError, isUnreachable } from "../api/client";
import * as offlineDb from "../offline/db";
import { Wordmark } from "../components/Wordmark";

export default function LoginPage() {
  const login = useAuthStore((s) => s.login);
  const enterOffline = useAuthStore((s) => s.enterOffline);
  const mfaRequired = useAuthStore((s) => s.mfaRequired);
  const sessionExpired = useAuthStore((s) => s.sessionExpired);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // Landing here with no network used to be a dead end: signing in needs the
  // server, so a usable local copy was unreachable from the one screen the app
  // sends you to. Offer it explicitly instead — but only when it is actually
  // the way out. With a working connection it just muddies the screen, since
  // the snapshot is read-only and frozen at whenever it was taken.
  const [snapshotAt, setSnapshotAt] = useState<number | null>(null);
  const [online, setOnline] = useState(() => navigator.onLine !== false);
  // navigator.onLine only reports a network interface being up — it says
  // "online" on a wifi with no route out — so on its own it would hide the
  // local copy exactly when it is the only way in. These two say the server
  // itself did not answer: the startup probe, and any login that fails on the
  // network rather than being refused.
  const bootstrapUnreachable = useAuthStore((s) => s.serverUnreachable);
  const [loginUnreachable, setLoginUnreachable] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();
  const from: unknown = location.state?.from;
  // Only internal authenticated routes can be restored from a login redirect.
  const returnTo = typeof from === "string" &&
    ["/", "/users", "/groups", "/audit", "/settings", "/import"].includes(from.split(/[?#]/)[0])
    ? from : "/";

  useEffect(() => {
    if (!offlineDb.isOfflineEnabled()) return;
    offlineDb
      .usableSnapshot()
      .then((s) => setSnapshotAt(s?.savedAt ?? null))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    const goOn = () => {
      setOnline(true);
      setLoginUnreachable(false);
    };
    const goOff = () => setOnline(false);
    window.addEventListener("online", goOn);
    window.addEventListener("offline", goOff);
    return () => {
      window.removeEventListener("online", goOn);
      window.removeEventListener("offline", goOff);
    };
  }, []);

  const offerSnapshot =
    snapshotAt != null && (!online || bootstrapUnreachable || loginUnreachable);

  // Landed here because the server did not answer at startup: keep asking. A
  // session that is still valid comes back by itself the moment the network
  // does — or straight into the local copy if the network is still down and
  // the user never logged out — instead of leaving the user on a form they
  // have no reason to fill in.
  const user = useAuthStore((s) => s.user);
  const bootstrap = useAuthStore((s) => s.bootstrap);
  useEffect(() => {
    if (!bootstrapUnreachable) return;
    const retry = () => {
      if (navigator.onLine !== false) void bootstrap();
    };
    const timer = setInterval(retry, 15_000);
    window.addEventListener("online", retry);
    return () => {
      clearInterval(timer);
      window.removeEventListener("online", retry);
    };
  }, [bootstrapUnreachable, bootstrap]);
  useEffect(() => {
    if (user) navigate(returnTo, { replace: true });
  }, [user, navigate, returnTo]);

  const goOffline = async () => {
    if (await enterOffline()) navigate("/");
    else setError("Nessuna copia offline utilizzabile su questo dispositivo.");
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const ok = await login(email, password, totp || undefined);
      if (ok) navigate(returnTo, { replace: true });
    } catch (err) {
      setLoginUnreachable(isUnreachable(err));
      setError(err instanceof ApiError ? err.message : "Errore di connessione.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-dvh items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
      <div className="card w-full max-w-sm p-6 sm:p-8">
        <div className="mb-6 flex flex-col items-center gap-2">
          <img src="/icon.svg" alt="" className="h-14 w-14" />
          <h1><Wordmark className="text-2xl" /></h1>
          <p className="text-sm text-slate-500">Credenziali, note e documenti del team</p>
        </div>
        {sessionExpired && (
          <p className="mb-4 rounded-lg bg-amber-500/10 px-3 py-2 text-center text-sm text-amber-600 dark:text-amber-400">
            La sessione è scaduta. Accedi di nuovo per riprendere.
          </p>
        )}
        {/* No server to sign in against, and a copy of this device's vault to
            read: that copy is the way in, so it comes first and is the primary
            action. The form stays below for when the connection returns. */}
        {offerSnapshot && (
          <div className="mb-5 rounded-lg border border-accent-600/30 bg-accent-600/5 p-4">
            <p className="mb-3 text-center text-sm text-slate-600 dark:text-slate-300">
              {online ? "Il server non risponde." : "Sei offline."} Su questo dispositivo c'è una copia
              cifrata del vault.
            </p>
            <button type="button" className="btn-primary w-full" onClick={goOffline}>
              <CloudOff size={17} /> Apri copia offline
            </button>
            <p className="mt-2 text-center text-xs text-slate-400">
              Sola lettura, dati aggiornati al{" "}
              {new Date(snapshotAt).toLocaleString("it-IT", { dateStyle: "short", timeStyle: "short" })}.
              Richiede la password principale.
            </p>
          </div>
        )}
        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="label" htmlFor="email">Email</label>
            <input
              id="email"
              type="email"
              className="input"
              autoComplete="username"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div>
            <label className="label" htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              className="input"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          {mfaRequired && (
            <div>
              <label className="label" htmlFor="totp">Codice MFA</label>
              <input
                id="totp"
                inputMode="numeric"
                autoComplete="one-time-code"
                className="input"
                placeholder="123456"
                value={totp}
                onChange={(e) => setTotp(e.target.value)}
              />
            </div>
          )}
          {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
          <button type="submit" className={`${offerSnapshot ? "btn-secondary" : "btn-primary"} w-full`} disabled={busy}>
            {busy ? "Accesso..." : "Accedi"}
          </button>
        </form>
        <div className="mt-4 space-y-2 text-center">
          <Link to="/forgot-password" state={{ email: email.trim() }} className="text-sm text-accent-600 hover:underline">
            Password dimenticata?
          </Link>
          <p className="text-sm text-slate-500">
            Non hai un account?{" "}
            <Link to="/register" className="text-accent-600 hover:underline">Registrati</Link>
          </p>
        </div>
      </div>
      <Link
        to="/privacy"
        className="fixed bottom-2 right-3 text-[10px] text-slate-400 hover:text-slate-500 dark:text-slate-600 dark:hover:text-slate-400"
      >
        Privacy &amp; conformità
      </Link>
    </div>
  );
}
