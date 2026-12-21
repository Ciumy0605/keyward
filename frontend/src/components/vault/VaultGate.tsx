import { FormEvent, ReactNode, useEffect, useRef, useState } from "react";
import { KeyRound, LifeBuoy, ShieldPlus } from "lucide-react";
import { useAuthStore } from "../../store/authStore";
import { useVaultStore } from "../../store/vaultStore";
import { toast } from "../../store/toastStore";
import { ApiError } from "../../api/client";
import RecoveryCodeDialog from "./RecoveryCodeDialog";
import { ConfirmDialog } from "../ui";

/** Gates vault pages: enroll on first access, unlock afterwards. Consumes the
 * login password transiently for a frictionless first unlock. */
export default function VaultGate({ children }: { children: ReactNode }) {
  const { locked, enrolled, needsReenroll, keysChecked, keysError, hasRecovery, checkKeys, unlock, enroll, tryRestore, restoreWithRecovery } =
    useVaultStore();
  const consumeTransientPassword = useAuthStore((s) => s.consumeTransientPassword);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [autoTried, setAutoTried] = useState(false);
  const [restoring, setRestoring] = useState(true);
  // After a reset with a recovery copy on the server: the login password is
  // held here (memory only) until the user types the code or gives up on it.
  const resetPassword = useRef<string | null>(null);
  const [code, setCode] = useState("");
  const [giveUp, setGiveUp] = useState(false);
  // Giving up on the code re-enrolls for good: confirmed first, then the form
  // is submitted again with this set.
  const [confirmGiveUp, setConfirmGiveUp] = useState(false);
  const giveUpConfirmed = useRef(false);
  const formRef = useRef<HTMLFormElement>(null);

  // On mount, try to restore the unlocked state from sessionStorage (survives
  // a page refresh without re-asking the password). Only then check keys.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const restored = await tryRestore().catch(() => false);
      if (cancelled) return;
      if (!restored && !keysChecked) {
        await checkKeys().catch(() => undefined);
      }
      if (!cancelled) setRestoring(false);
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Auto-unlock/enroll with the password typed at login (memory only).
  useEffect(() => {
    if (restoring || !keysChecked || autoTried || !locked) return;
    const pw = consumeTransientPassword();
    setAutoTried(true);
    if (!pw) return;
    // SAFETY: if the key-state fetch failed the state is UNKNOWN. Never
    // auto-enroll here — regenerating the keypair would destroy access to the
    // existing vault. Fall back to the manual (unlock) form instead.
    if (keysError) {
      setError("Verifica non riuscita: inserisci la password per sbloccare.");
      return;
    }
    // A re-enroll now would throw away the recovery copy and every key only
    // this user held: ask for the code first.
    if (needsReenroll && hasRecovery) {
      resetPassword.current = pw;
      return;
    }
    setBusy(true);
    const action = enrolled && !needsReenroll ? unlock(pw) : enroll(pw);
    action
      .catch(() => setError("Sblocco automatico fallito: inserisci la password."))
      .finally(() => setBusy(false));
  }, [restoring, keysChecked, keysError, autoTried, locked, enrolled, needsReenroll, hasRecovery, unlock, enroll, consumeTransientPassword]);

  if (!locked)
    return (
      <>
        {children}
        <RecoveryCodeDialog />
      </>
    );

  if (restoring || !keysChecked || busy) {
    return (
      <div className="flex h-[60vh] flex-col items-center justify-center gap-3">
        <div className="h-10 w-10 animate-spin rounded-full border-4 border-slate-300 border-t-accent-600" />
        <p className="text-sm text-slate-500">{busy ? "Sblocco del vault..." : "Verifica..."}</p>
      </div>
    );
  }

  if (!keysError && needsReenroll && hasRecovery && !giveUp) {
    const recover = async (e: FormEvent) => {
      e.preventDefault();
      setError("");
      const pw = resetPassword.current ?? password;
      if (!pw) return setError("Inserisci la nuova password.");
      setBusy(true);
      try {
        await restoreWithRecovery(code, pw);
        resetPassword.current = null;
        setCode("");
        setPassword("");
        toast.success("Vault recuperato: è tutto come prima.");
      } catch (err) {
        setError(
          err instanceof ApiError
            ? err.status === 401
              ? "Sessione scaduta: torna al login ed accedi di nuovo."
              : `Problema di connessione al server (HTTP ${err.status}). Riprova.`
            : (err as Error).message
        );
      } finally {
        setBusy(false);
      }
    };
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="card w-full max-w-sm p-6 text-center sm:p-8">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-600/10 text-accent-600">
            <LifeBuoy size={28} />
          </div>
          <h2 className="text-lg font-bold">Password reimpostata</h2>
          <p className="mt-1 text-sm text-slate-500">
            Inserisci il codice di recupero per ritrovare tutto il vault, comprese le cartelle e gli elementi
            nascosti.
          </p>
          <form onSubmit={recover} className="mt-5 space-y-4">
            <input
              className="input text-center font-mono uppercase"
              placeholder="XXXX-XXXX-XXXX-…"
              autoComplete="off"
              spellCheck={false}
              required
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
            {!resetPassword.current && (
              <input
                type="password"
                className="input text-center"
                placeholder="La password con cui hai appena effettuato l'accesso"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            )}
            {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
            <button type="submit" className="btn-primary w-full" disabled={busy}>
              {busy ? "..." : "Recupera il vault"}
            </button>
          </form>
          <button
            type="button"
            className="mt-4 text-xs text-slate-500 underline"
            onClick={() => {
              setError("");
              setGiveUp(true);
              if (resetPassword.current) setPassword(resetPassword.current);
            }}
          >
            Non ho il codice
          </button>
        </div>
      </div>
    );
  }

  // Only offer enrollment when the server POSITIVELY confirmed the user is not
  // enrolled. On an unknown state (fetch failed) default to unlock — enrolling
  // would clobber the existing keypair.
  const isEnrollFlow = !keysError && (!enrolled || needsReenroll);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (giveUp && isEnrollFlow && !giveUpConfirmed.current) {
      setConfirmGiveUp(true);
      return;
    }
    giveUpConfirmed.current = false;
    setError("");
    setBusy(true);
    try {
      if (isEnrollFlow) {
        await enroll(password);
        toast.success("Vault inizializzato.");
      } else {
        await unlock(password);
      }
      setPassword("");
    } catch (err) {
      // A network / HTTP failure (session expired, connectivity) is NOT a wrong
      // password — say so, so the real cause is visible (esp. on mobile).
      if (err instanceof ApiError) {
        setError(
          err.status === 401
            ? "Sessione scaduta: torna al login ed accedi di nuovo."
            : `Problema di connessione al server (HTTP ${err.status}). Riprova.`
        );
        setBusy(false);
        return;
      }
      // Unlock failed: the server state may have changed (e.g. an admin reset
      // the password → the key must be re-enrolled). Refresh key state so the
      // UI switches to the correct flow instead of dead-ending on an error.
      if (!isEnrollFlow) {
        const keys = await checkKeys().catch(() => null);
        if (keys && (!keys.enrolled || keys.needs_reenroll)) {
          setError(
            keys.has_recovery
              ? "La password è stata reimpostata: inserisci il codice di recupero."
              : "La password è stata reimpostata: verrà rigenerata la chiave del vault."
          );
          setBusy(false);
          return;
        }
      }
      setError(
        isEnrollFlow
          ? "Errore durante la generazione delle chiavi."
          : "Password errata o chiave non valida."
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-[60vh] items-center justify-center">
      <div className="card w-full max-w-sm p-6 text-center sm:p-8">
        <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-accent-600/10 text-accent-600">
          {isEnrollFlow ? <ShieldPlus size={28} /> : <KeyRound size={28} />}
        </div>
        <h2 className="text-lg font-bold">
          {isEnrollFlow ? "Inizializza il tuo vault" : "Vault bloccato"}
        </h2>
        <p className="mt-1 text-sm text-slate-500">
          {isEnrollFlow
            ? needsReenroll
              ? hasRecovery
                ? "Senza codice verrà generata una nuova coppia di chiavi: gli elementi condivisi te li rimanda un amministratore, quelli nascosti andranno persi."
                : "La password è stata reimpostata: verrà generata una nuova coppia di chiavi."
              : "Verrà generata la tua coppia di chiavi di cifratura, protetta dalla password di login."
            : "Inserisci la password di login per decifrare la tua chiave."}
        </p>
        <form ref={formRef} onSubmit={submit} className="mt-5 space-y-4">
          {/* After "Non ho il codice" the login password is already known: asking
              for it again read as "choose yet another new password". */}
          {!(giveUp && resetPassword.current) && (
            <input
              type="password"
              className="input text-center"
              placeholder={needsReenroll ? "La password con cui hai appena effettuato l'accesso" : "Password di login"}
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          )}
          {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
          <button type="submit" className="btn-primary w-full" disabled={busy}>
            {busy ? "..." : isEnrollFlow ? (giveUp ? "Continua senza codice" : "Genera chiavi e apri") : "Sblocca"}
          </button>
        </form>
        {giveUp && (
          <button type="button" className="mt-4 text-xs text-slate-500 underline" onClick={() => setGiveUp(false)}>
            Ho il codice di recupero
          </button>
        )}
        {confirmGiveUp && (
          <ConfirmDialog
            title="Continuare senza codice?"
            message="Verrà generata una nuova coppia di chiavi e non si potrà tornare indietro. Gli elementi nascosti e quelli che solo tu potevi aprire andranno persi definitivamente; gli elementi condivisi te li dovrà rimandare un amministratore o chi li aveva condivisi. Il codice di recupero attuale smetterà di funzionare."
            confirmLabel="Continua senza codice"
            danger
            onConfirm={() => {
              giveUpConfirmed.current = true;
              formRef.current?.requestSubmit();
            }}
            onClose={() => setConfirmGiveUp(false)}
          />
        )}
      </div>
    </div>
  );
}
