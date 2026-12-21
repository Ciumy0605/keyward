import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { CheckCircle2 } from "lucide-react";
import { api, ApiError } from "../api/client";
import { secretFields } from "../crypto/authKey";
import { Wordmark } from "../components/Wordmark";
import { PASSWORD_RULE, weakPasswordReason } from "../utils/passwordRule";

export default function RegisterPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    if (password !== confirmation) {
      setError("Le password non coincidono.");
      return;
    }
    // The server only receives the derived key, so the strength rule is checked here.
    const weak = weakPasswordReason(password, email.trim());
    if (weak) {
      setError(weak);
      return;
    }
    setBusy(true);
    try {
      const secret = await secretFields(email.trim(), password);
      const result = await api.post<{ message: string }>("/api/auth/register", { email: email.trim(), ...secret });
      setMessage(result.message);
      setPassword("");
      setConfirmation("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Errore di connessione. Riprova.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-dvh items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
      <div className="card w-full max-w-sm p-6 sm:p-8">
        <div className="mb-6 flex flex-col items-center gap-2">
          <img src="/icon.svg" alt="" className="h-14 w-14" />
          <Wordmark className="text-2xl" />
          <h1 className="text-lg font-semibold">Richiedi registrazione</h1>
        </div>
        {message ? (
          <div role="status" className="space-y-3 text-center">
            <CheckCircle2 className="mx-auto text-emerald-600" size={32} />
            <p className="text-sm text-slate-600 dark:text-slate-300">{message}</p>
            <p className="text-sm text-slate-500">L'accesso resta bloccato fino all'approvazione. Nessuna email di attivazione viene inviata prima della decisione.</p>
          </div>
        ) : (
          <form onSubmit={submit} className="space-y-4">
            <p className="text-sm text-slate-500">
              Gli amministratori esaminano la richiesta. Riceverai un'email sia in caso di approvazione sia in caso di rifiuto.
            </p>
            <div>
              <label className="label" htmlFor="register-email">Email</label>
              <input id="register-email" className="input" type="email" autoComplete="username" required maxLength={320}
                value={email} onChange={(event) => setEmail(event.target.value)} disabled={busy} />
            </div>
            <div>
              <label className="label" htmlFor="register-password">Password</label>
              <input id="register-password" className="input" type="password" autoComplete="new-password" required minLength={10} maxLength={1024}
                value={password} onChange={(event) => setPassword(event.target.value)} disabled={busy} aria-describedby="password-help" />
              <p id="password-help" className="mt-1 text-xs text-slate-400">{PASSWORD_RULE} Dopo l'approvazione userai questa password per accedere.</p>
            </div>
            <div>
              <label className="label" htmlFor="register-confirmation">Conferma password</label>
              <input id="register-confirmation" className="input" type="password" autoComplete="new-password" required minLength={10} maxLength={1024}
                value={confirmation} onChange={(event) => setConfirmation(event.target.value)} disabled={busy} />
            </div>
            <p className="text-xs text-slate-500">I dati sono trattati come descritto nell'<Link to="/privacy" className="text-accent-600 hover:underline">informativa privacy</Link>.</p>
            {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
            <button type="submit" className="btn-primary w-full" disabled={busy}>{busy ? "Invio..." : "Invia richiesta"}</button>
          </form>
        )}
        <div className="mt-5 text-center"><Link to="/login" className="text-sm text-accent-600 hover:underline">Torna al login</Link></div>
      </div>
    </div>
  );
}
