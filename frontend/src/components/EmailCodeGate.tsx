import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { MailCheck } from "lucide-react";
import { Modal } from "./ui";
import { api, ApiError } from "../api/client";
import { cancelledError, isEmailCodeError, useEmailCodeStore } from "../store/emailCodeStore";

/** Seconds before "send a new code" is offered again. */
const RESEND_AFTER = 30;

/**
 * Mounted once globally (Layout). Opens when a sensitive action asked for an
 * email code: sends it on open, takes the six digits and runs the action.
 */
export default function EmailCodeGate() {
  const request = useEmailCodeStore((s) => s.request);
  const settle = useEmailCodeStore((s) => s.settle);
  const [code, setCode] = useState("");
  const [sentTo, setSentTo] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [cooldown, setCooldown] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  // Synchronous guards: a double click (or StrictMode's double effect) runs
  // before `sending` re-renders, and every extra call mails a new code that
  // voids the previous one.
  const inFlight = useRef(false);
  const sentFor = useRef<typeof request>(null);

  const send = useCallback(async () => {
    if (!request || inFlight.current) return;
    inFlight.current = true;
    const { purpose, targetUserId, targetEmail } = request.options;
    setSending(true);
    setError("");
    try {
      const r = await api.post<{ email: string }>("/api/auth/verification-code", {
        purpose,
        ...(targetUserId !== undefined ? { target_user_id: targetUserId } : {}),
        ...(targetEmail !== undefined ? { target_email: targetEmail } : {}),
      });
      setSentTo(r.email);
      setCooldown(RESEND_AFTER);
      inputRef.current?.focus();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Invio del codice non riuscito: riprova.");
    } finally {
      inFlight.current = false;
      setSending(false);
    }
  }, [request]);

  // A new request: reset the dialog and send its code once.
  useEffect(() => {
    setCode("");
    setSentTo(null);
    setError("");
    setCooldown(0);
    if (request && sentFor.current !== request) {
      sentFor.current = request;
      void send();
    }
  }, [request, send]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = setTimeout(() => setCooldown((c) => c - 1), 1000);
    return () => clearTimeout(t);
  }, [cooldown]);

  if (!request) return null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const digits = code.replace(/\D/g, "");
    if (digits.length !== 6) {
      setError("Il codice è di 6 cifre.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const value = await request.options.run(digits);
      settle({ value });
    } catch (err) {
      if (isEmailCodeError(err)) {
        setError((err as ApiError).message);
        setCode("");
        inputRef.current?.focus();
      } else {
        settle({ error: err });
      }
    } finally {
      setBusy(false);
    }
  };

  const close = () => settle({ error: cancelledError() });

  return (
    <Modal title="Conferma via email" onClose={close} busy={busy} closeOnlyWithX>
      <div className="mb-4 flex items-start gap-3">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-600/10 text-accent-600">
          <MailCheck size={20} />
        </span>
        <p className="pt-1 text-sm text-slate-600 dark:text-slate-300">
          Per confermare {request.options.action} inserisci il codice di 6 cifre che ti abbiamo
          inviato {sentTo ? <>a <strong>{sentTo}</strong></> : "via email"}.
          <span className="mt-1 block text-xs text-slate-400">
            {sending ? "Invio del codice…" : "Il codice scade dopo 10 minuti e vale una sola volta."}
          </span>
        </p>
      </div>
      <form onSubmit={submit} className="space-y-4">
        <input
          ref={inputRef}
          className="input text-center font-mono text-2xl tracking-[0.5em]"
          inputMode="numeric"
          autoComplete="one-time-code"
          aria-label="Codice di verifica"
          placeholder="000000"
          maxLength={7}
          autoFocus
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/[^\d ]/g, ""))}
        />
        {error && (
          <p role="alert" className="text-sm text-red-600">
            {error}
          </p>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            className="text-sm text-accent-600 hover:underline disabled:text-slate-400 disabled:no-underline"
            disabled={sending || busy || cooldown > 0}
            onClick={() => void send()}
          >
            {cooldown > 0 ? `Invia un nuovo codice (${cooldown}s)` : "Invia un nuovo codice"}
          </button>
          <div className="flex gap-2">
            <button type="button" className="btn-secondary" onClick={close} disabled={busy}>
              Annulla
            </button>
            <button type="submit" className="btn-primary" disabled={busy || sending}>
              {busy ? "Verifica…" : "Conferma"}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
