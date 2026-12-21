import { FormEvent, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { Modal } from "../ui";
import { useReauthStore } from "../../store/reauthStore";
import { useVaultStore } from "../../store/vaultStore";

const REASON_TEXT: Record<string, string> = {
  copy: "Conferma la password principale per copiare la password.",
  reveal: "Conferma la password principale per visualizzare la password.",
  export: "Conferma la password principale per esportare i dati.",
  delete: "Conferma la password principale per questa eliminazione.",
  rdp: "Conferma la password principale per avviare la connessione remota: la password della credenziale verrà copiata negli appunti.",
  generic: "Conferma la password principale per continuare.",
};

/**
 * Mounted once globally. Renders only when a sensitive operation requested
 * re-authorization and the 5-minute window is not active. On success it grants
 * the window and resolves the pending request.
 */
export default function ReauthGate() {
  const request = useReauthStore((s) => s.request);
  const complete = useReauthStore((s) => s.complete);
  const cancel = useReauthStore((s) => s.cancel);
  const verifyPassword = useVaultStore((s) => s.verifyPassword);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  if (!request) return null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const ok = await verifyPassword(password);
      if (ok) {
        setPassword("");
        complete();
      } else {
        setError("Password errata.");
      }
    } finally {
      setBusy(false);
    }
  };

  const close = () => {
    setPassword("");
    setError("");
    cancel();
  };

  return (
    <Modal title="Verifica di sicurezza" onClose={close}>
      <div className="mb-4 flex items-start gap-3">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-600/10 text-accent-600">
          <ShieldCheck size={20} />
        </span>
        <p className="pt-1 text-sm text-slate-600 dark:text-slate-300">
          {REASON_TEXT[request.reason] ?? REASON_TEXT.generic}
          <span className="mt-1 block text-xs text-slate-400">
            {/* Forced requests (exports, recovery code, MFA…) bypass the window on purpose: they always ask. */}
            {request.reason === "export"
              ? "Per gli export la password è richiesta ogni volta."
              : request.force
                ? "Per questa operazione la password è richiesta ogni volta."
                : "Dopo la conferma non verrà richiesta di nuovo per 15 minuti."}
          </span>
        </p>
      </div>
      <form onSubmit={submit} className="space-y-4">
        <input
          type="password"
          className="input"
          placeholder="Password principale"
          autoComplete="current-password"
          autoFocus
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {error && (
          <p role="alert" className="text-sm text-red-600">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={close}>
            Annulla
          </button>
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "Verifica..." : "Conferma"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
