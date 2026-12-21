import { FormEvent, useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { api, ApiError } from "../api/client";
import { markMigrated, secretFields } from "../crypto/authKey";
import { PASSWORD_RULE, weakPasswordReason } from "../utils/passwordRule";

/** Seconds before "send a new code" is offered again. */
const RESEND_AFTER = 30;

/**
 * Forgotten password, all on one page: the email gets a six-digit code (not a
 * link), the code goes back here with the new password. The server answers the
 * first step the same way for every address, so the page never says whether
 * the account exists; a wrong code and an unknown address read the same too.
 */
export default function ForgotPasswordPage() {
  const [step, setStep] = useState<"email" | "code" | "done">("email");
  // The login page hands over what was typed there (router state, never the URL).
  const location = useLocation();
  const [email, setEmail] = useState<string>(() => (location.state as { email?: string } | null)?.email ?? "");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [cooldown, setCooldown] = useState(0);

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = setTimeout(() => setCooldown((c) => c - 1), 1000);
    return () => clearTimeout(t);
  }, [cooldown]);

  // A double click fires twice before `busy` re-renders the button: one request only.
  const sending = useRef(false);
  const requestCode = async () => {
    if (sending.current) return;
    sending.current = true;
    setBusy(true);
    setError("");
    try {
      // The server answers 200 for every address; only a request that was not
      // served (rate limit, network) gets here as an error, and saying so
      // reveals nothing about the account.
      await api.post("/api/auth/forgot-password", { email });
      setStep("code");
      setCooldown(RESEND_AFTER);
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 429
          ? "Troppe richieste: riprova tra un minuto."
          : "Richiesta non inviata: controlla la connessione e riprova."
      );
    } finally {
      sending.current = false;
      setBusy(false);
    }
  };

  const submitEmail = (e: FormEvent) => {
    e.preventDefault();
    void requestCode();
  };

  const submitReset = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    const digits = code.replace(/\D/g, "");
    if (digits.length !== 6) return setError("Il codice è di 6 cifre.");
    if (password !== confirm) return setError("Le password non coincidono.");
    const weak = weakPasswordReason(password, email);
    if (weak) return setError(weak);
    setBusy(true);
    try {
      const secret = await secretFields(email, password);
      await api.post("/api/auth/reset-password", { email, code: digits, ...secret });
      if (secret.scheme === 2) void markMigrated(email);
      setStep("done");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Errore di connessione.");
    } finally {
      setBusy(false);
    }
  };

  const recoveryNote = (
    <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
      Al primo accesso dopo il reset ti verrà chiesto il <strong>codice di recupero</strong>:
      inseriscilo e ritrovi tutto il vault, elementi nascosti compresi. Senza codice, gli
      elementi che solo tu potevi aprire non saranno recuperabili.
    </p>
  );

  return (
    <div className="flex min-h-dvh items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
      <div className="card w-full max-w-sm p-6 sm:p-8">
        <h1 className="mb-2 text-xl font-bold">Password dimenticata</h1>
        {step === "email" && (
          <form onSubmit={submitEmail} className="space-y-4">
            <p className="text-sm text-slate-500">
              Inserisci la tua email: ti invieremo un codice di 6 cifre per impostare una nuova
              password.
            </p>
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
            {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
            <button type="submit" className="btn-primary w-full" disabled={busy}>
              {busy ? "Invio..." : "Invia il codice"}
            </button>
            <Link to="/login" className="block text-center text-sm text-accent-600 hover:underline">
              Torna al login
            </Link>
          </form>
        )}
        {step === "code" && (
          <form onSubmit={submitReset} className="space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-300">
              Se <strong>{email}</strong> corrisponde a un account, ti abbiamo inviato un codice.
              Scade dopo 10 minuti.
            </p>
            {recoveryNote}
            <div>
              <label className="label" htmlFor="code">Codice ricevuto via email</label>
              <input
                id="code"
                className="input text-center font-mono text-xl tracking-[0.4em]"
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="000000"
                maxLength={7}
                required
                autoFocus
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^\d ]/g, ""))}
              />
            </div>
            <div>
              <label className="label" htmlFor="pw">Nuova password (min 10 caratteri)</label>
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
              {busy ? "..." : "Imposta la nuova password"}
            </button>
            <div className="flex justify-between text-sm">
              <button
                type="button"
                className="text-accent-600 hover:underline disabled:text-slate-400 disabled:no-underline"
                disabled={busy || cooldown > 0}
                onClick={() => void requestCode()}
              >
                {cooldown > 0 ? `Nuovo codice (${cooldown}s)` : "Invia un nuovo codice"}
              </button>
              <button
                type="button"
                className="text-slate-500 hover:underline"
                onClick={() => {
                  setStep("email");
                  setCode("");
                  setError("");
                }}
              >
                Cambia email
              </button>
            </div>
          </form>
        )}
        {step === "done" && (
          <div className="space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-300">
              Password aggiornata. Accedi e tieni pronto il codice di recupero: ti farà ritrovare
              tutto il vault.
            </p>
            <Link to="/login" className="btn-primary w-full">Accedi</Link>
          </div>
        )}
      </div>
    </div>
  );
}
