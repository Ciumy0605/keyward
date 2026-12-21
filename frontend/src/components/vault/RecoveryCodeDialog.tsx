import { useEffect, useState } from "react";
import { Copy, Download, LifeBuoy } from "lucide-react";
import { Modal } from "../ui";
import { useVaultStore } from "../../store/vaultStore";
import { useAuthStore } from "../../store/authStore";
import { downloadBytes } from "../../utils/files";
import { toast } from "../../store/toastStore";
import { isEmailCodeError } from "../../store/emailCodeStore";

/** Shows a recovery code the store just made, once. The server only holds the
 * private key encrypted under it: the code itself exists nowhere else. "Fatto"
 * needs the "saved" tick; closing any other way (X, Esc, backdrop) without it
 * asks once more instead of doing nothing, so the X never looks broken.
 * A first code reaches the server only when this dialog is closed (see
 * dismissRecoveryCode): a tab closed earlier means it is offered again. */
export default function RecoveryCodeDialog() {
  const code = useVaultStore((s) => s.recoveryCodeToShow);
  const dismiss = useVaultStore((s) => s.dismissRecoveryCode);
  const email = useAuthStore((s) => s.user?.email ?? "");
  const [saved, setSaved] = useState(false);
  const [confirmClose, setConfirmClose] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  // F5 or closing the tab now would lose the code: let the browser ask first.
  useEffect(() => {
    if (!code) return;
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [code]);

  if (!code) return null;

  const reset = () => {
    setSaved(false);
    setConfirmClose(false);
    setError("");
  };
  const finish = async (anyway = false) => {
    setBusy(true);
    setError("");
    try {
      await dismiss();
      reset();
    } catch (e) {
      if (isEmailCodeError(e) || anyway) {
        // Another session stored a code first (replacing needs the email
        // check), or the user is leaving anyway: drop this one. With no copy
        // stored, the next unlock offers a new code.
        if (isEmailCodeError(e)) {
          useVaultStore.setState({ hasRecovery: true });
          toast.error("Esiste già un codice di recupero: per sostituirlo usa Impostazioni.");
        }
        useVaultStore.setState({ recoveryCodeToShow: null, recoveryBlobToSave: null });
        reset();
      } else {
        setError("Codice non salvato sul server: controlla la connessione e premi di nuovo Fatto.");
      }
    } finally {
      setBusy(false);
    }
  };
  const requestClose = () => (saved ? finish() : setConfirmClose(true));
  const copy = async () => {
    await navigator.clipboard.writeText(code);
    toast.success("Codice copiato.");
  };
  const download = () => {
    const text =
      `Codice di recupero KeyWard per ${email}\n\n${code}\n\n` +
      "Serve solo se dimentichi la password: dopo il reset, inseriscilo per ritrovare tutto il vault,\n" +
      "comprese le cartelle e gli elementi nascosti. Conservalo in un posto sicuro, separato dal PC.\n";
    downloadBytes(new TextEncoder().encode(text), "keyward-codice-recupero.txt", "text/plain");
  };

  return (
    <Modal title="Codice di recupero" onClose={requestClose} busy={busy}>
      {confirmClose ? (
        <div className="space-y-4 text-sm">
          <p>
            Chiudere senza aver salvato il codice? <strong>Non verrà più mostrato.</strong> Se poi
            dimentichi la password, senza codice gli elementi che solo tu puoi aprire andranno persi.
          </p>
          <p className="text-slate-500">
            Potrai comunque generarne uno nuovo da Impostazioni, con la password e un codice inviato via
            email.
          </p>
          <div className="flex flex-col gap-2 sm:flex-row-reverse">
            <button type="button" className="btn-primary flex-1" onClick={() => setConfirmClose(false)}>
              Torna al codice
            </button>
            <button type="button" className="btn-secondary flex-1" disabled={busy} onClick={() => finish(true)}>
              Chiudi comunque
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-4 text-sm">
          <p className="flex items-start gap-2">
            <LifeBuoy size={18} className="mt-0.5 shrink-0 text-accent-600" />
            <span>
              Se dimentichi la password, dopo il reset questo codice ti fa ritrovare <strong>tutto</strong> il
              vault, comprese le cartelle e gli elementi nascosti. Nessun altro lo conosce, nemmeno gli
              amministratori: salvalo ora.
            </span>
          </p>
          <p className="select-all rounded-lg bg-slate-100 p-3 text-center font-mono text-base tracking-wider dark:bg-slate-800">
            {code}
          </p>
          <div className="flex gap-2">
            <button type="button" className="btn-secondary flex-1" onClick={copy}>
              <Copy size={16} /> Copia
            </button>
            <button type="button" className="btn-secondary flex-1" onClick={download}>
              <Download size={16} /> Scarica .txt
            </button>
          </div>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
            L'ho salvato in un posto sicuro
          </label>
          {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
          <button type="button" className="btn-primary w-full" disabled={!saved || busy} onClick={() => finish()}>
            {busy ? "Salvataggio…" : "Fatto"}
          </button>
          <p className="text-xs text-slate-400">
            Puoi generarne uno nuovo in qualsiasi momento da Impostazioni: quello vecchio smette di funzionare.
          </p>
        </div>
      )}
    </Modal>
  );
}
