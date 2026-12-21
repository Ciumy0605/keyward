import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, setCsrfToken } from "../api/client";
import { ApiError } from "../api/client";
import { useAuthStore } from "../store/authStore";
import type { LoginResponse } from "../api/types";
import { markMigrated, secretFields } from "../crypto/authKey";
import { PASSWORD_RULE, weakPasswordReason } from "../utils/passwordRule";

/** Shared page for /activate (invite) and /reset-password (reset token). */
export default function TokenPasswordPage({ mode }: { mode: "activate" | "reset" }) {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  // Validate the link up front (without consuming it) so an already-used or
  // expired link is refused immediately, not only after typing a password.
  const [checking, setChecking] = useState(true);
  const [invalidReason, setInvalidReason] = useState<string | null>(null);
  // The account's address, from the link check: the derived login key needs it.
  // A backend that doesn't return it predates scheme 2 and gets the password.
  const [email, setEmail] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    if (!token) {
      setChecking(false);
      return;
    }
    const purpose = mode === "activate" ? "invite" : "reset";
    api
      .get<{ valid: boolean; reason?: string; email?: string | null }>(
        `/api/auth/token-status?token=${encodeURIComponent(token)}&purpose=${purpose}`
      )
      .then((r) => {
        setInvalidReason(r.valid ? null : r.reason ?? "invalid");
        setEmail(r.email ?? null);
      })
      .catch(() => setInvalidReason(null)) // network hiccup: let the form try
      .finally(() => setChecking(false));
  }, [token, mode]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    if (password !== confirm) {
      setError("Le password non coincidono.");
      return;
    }
    const weak = weakPasswordReason(password, email);
    if (weak) {
      setError(weak);
      return;
    }
    setBusy(true);
    try {
      const secret = email ? await secretFields(email, password) : { password, scheme: 1 as const };
      if (mode === "activate") {
        const resp = await api.post<LoginResponse>("/api/auth/activate", { token, ...secret });
        if (email && resp.user?.auth_scheme === 2) void markMigrated(email);
        setCsrfToken(resp.csrf_token, resp.user?.id ?? null);
        useAuthStore.setState({ user: resp.user, transientPassword: password });
        navigate("/");
      } else {
        await api.post("/api/auth/reset-password", { token, ...secret });
        if (email && secret.scheme === 2) void markMigrated(email);
        setDone(true);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Errore di connessione.");
    } finally {
      setBusy(false);
    }
  };

  if (!token) {
    return (
      <div className="flex min-h-dvh items-center justify-center p-4">
        <div className="card max-w-sm p-6 text-center">
          <p className="text-sm">Link non valido: token mancante.</p>
          <Link to="/login" className="btn-secondary mt-4 w-full">Vai al login</Link>
        </div>
      </div>
    );
  }

  if (checking) {
    return (
      <div className="flex min-h-dvh items-center justify-center p-4">
        <div className="h-10 w-10 animate-spin rounded-full border-4 border-slate-300 border-t-accent-600" />
      </div>
    );
  }

  if (invalidReason) {
    const msg =
      invalidReason === "used"
        ? mode === "reset"
          ? "Questo link è già stato utilizzato: la password è già stata reimpostata."
          : "Questo link di invito è già stato utilizzato: l'account è già attivo."
        : invalidReason === "expired"
          ? "Questo link è scaduto. Richiedine uno nuovo."
          : "Link non valido.";
    return (
      <div className="flex min-h-dvh items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
        <div className="card w-full max-w-sm p-6 text-center sm:p-8">
          <h1 className="mb-2 text-lg font-bold">Link non utilizzabile</h1>
          <p className="text-sm text-slate-600 dark:text-slate-300">{msg}</p>
          <Link to="/login" className="btn-primary mt-5 w-full">Vai al login</Link>
          {mode === "reset" && (
            <Link to="/forgot-password" className="btn-secondary mt-2 w-full">
              Richiedi nuovo reset
            </Link>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-dvh items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
      <div className="card w-full max-w-sm p-6 sm:p-8">
        <h1 className="mb-2 text-xl font-bold">
          {mode === "activate" ? "Attiva il tuo account" : "Nuova password"}
        </h1>
        {done ? (
          <div className="space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-300">
              Password aggiornata. Accedi e tieni pronto il codice di recupero: ti farà ritrovare
              tutto il vault.
            </p>
            <Link to="/login" className="btn-primary w-full">Accedi</Link>
          </div>
        ) : (
          <form onSubmit={submit} className="space-y-4">
            {mode === "reset" && (
              <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
                Al primo accesso dopo il reset ti verrà chiesto il <strong>codice di recupero</strong>:
                inseriscilo e ritrovi tutto il vault, elementi nascosti compresi. Senza codice, gli
                elementi che solo tu potevi aprire non saranno recuperabili.
              </p>
            )}
            <div>
              <label className="label" htmlFor="pw">Password (min 10 caratteri)</label>
              <input
                id="pw"
                type="password"
                className="input"
                autoComplete="new-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <p className="mt-1 text-xs text-slate-400">{PASSWORD_RULE}</p>
            </div>
            <div>
              <label className="label" htmlFor="pw2">Conferma password</label>
              <input
                id="pw2"
                type="password"
                className="input"
                autoComplete="new-password"
                required
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
            </div>
            {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
            <button type="submit" className="btn-primary w-full" disabled={busy}>
              {busy ? "..." : mode === "activate" ? "Attiva account" : "Imposta password"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
