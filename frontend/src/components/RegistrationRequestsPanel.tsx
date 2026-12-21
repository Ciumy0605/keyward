import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { RegistrationRequest } from "../api/types";
import { toast } from "../store/toastStore";
import { ConfirmDialog } from "./ui";

const messageOf = (error: unknown) => error instanceof ApiError ? error.message : "Errore di connessione. Riprova.";

export default function RegistrationRequestsPanel({ onApproved }: { onApproved: () => Promise<unknown> }) {
  const [requests, setRequests] = useState<RegistrationRequest[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<number | null>(null);
  const [confirm, setConfirm] = useState<{ candidate: RegistrationRequest; decision: "approve" | "reject" } | null>(null);
  const panel = useRef<HTMLElement>(null);
  const reload = useCallback(async () => {
    setLoading(true);
    setError("");
    try { setRequests(await api.get<RegistrationRequest[]>("/api/registrations")); }
    catch (err) { setError(messageOf(err)); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    void reload();
    if (window.location.hash === "#registrazioni") panel.current?.scrollIntoView({ block: "start" });
  }, [reload]);

  const decide = async () => {
    if (!confirm) return;
    const { candidate, decision } = confirm;
    setBusy(candidate.id);
    try {
      const result = await api.post<RegistrationRequest>(`/api/registrations/${candidate.id}/decision`, { decision });
      if (result.decision_notified_at) toast.success(decision === "approve" ? "Registrazione approvata. Email inviata all'utente." : "Registrazione rifiutata. Email inviata all'utente.");
      else toast.error("Decisione salvata, ma email non inviata. Usa Riprova email.");
      if (decision === "approve") await onApproved();
    } catch (err) { toast.error(messageOf(err)); }
    finally { setBusy(null); await reload(); }
  };

  const retry = async (candidate: RegistrationRequest) => {
    setBusy(candidate.id);
    try {
      const result = await api.post<RegistrationRequest>(`/api/registrations/${candidate.id}/notify`);
      const sent = result.status === "pending" ? result.notified_at : result.decision_notified_at;
      if (sent) toast.success("Email inviata.");
      else toast.error("Email non inviata. Controlla la configurazione Microsoft Graph e riprova.");
    } catch (err) { toast.error(messageOf(err)); }
    finally { setBusy(null); await reload(); }
  };

  return (
    <section id="registrazioni" ref={panel} className="card mb-4 scroll-mt-6 p-4" aria-labelledby="registrations-title">
      <div className="flex items-center justify-between gap-3">
        <h2 id="registrations-title" className="font-semibold">Richieste di registrazione</h2>
        <button type="button" className="btn-secondary" onClick={() => void reload()} disabled={loading || busy !== null} aria-label="Aggiorna richieste">
          <RefreshCw size={15} /> Aggiorna
        </button>
      </div>
      <p className="mt-1 text-xs text-slate-500">Gli amministratori possono approvare o rifiutare. La notifica della richiesta arriva solo al super-admin. L'utente riceve l'esito via email. Le richieste scadono dopo 30 giorni.</p>
      {error && <p role="alert" className="mt-3 text-sm text-red-600">{error}</p>}
      {loading && <p role="status" className="mt-3 text-sm text-slate-500">Caricamento richieste...</p>}
      {!loading && !error && requests.length === 0 && <p className="mt-3 text-sm text-slate-500">Nessuna richiesta da esaminare.</p>}
      <div className="mt-3 space-y-2">
        {requests.map((candidate) => (
          <article key={candidate.id} className="flex flex-col gap-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <p className="break-all text-sm font-medium">{candidate.email}</p>
              <p className="mt-1 text-xs text-slate-500">{candidate.status === "pending" ? "In attesa" : candidate.status === "approved" ? "Approvata" : "Rifiutata"} · {new Date(candidate.created_at + "Z").toLocaleString("it-IT")}</p>
              {!(candidate.status === "pending" ? candidate.notified_at : candidate.decision_notified_at) && (
                <p className="mt-1 text-xs text-amber-600 dark:text-amber-400">{candidate.status === "pending" ? "Notifica al super-admin non inviata o in corso." : "Email di esito all'utente non inviata."}</p>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              {candidate.status === "pending" && <>
                <button type="button" className="btn-primary" disabled={busy !== null} onClick={() => setConfirm({ candidate, decision: "approve" })}>Approva</button>
                <button type="button" className="btn-danger" disabled={busy !== null} onClick={() => setConfirm({ candidate, decision: "reject" })}>Rifiuta</button>
              </>}
              {!(candidate.status === "pending" ? candidate.notified_at : candidate.decision_notified_at) && (
                <button type="button" className="btn-secondary" disabled={busy !== null} onClick={() => void retry(candidate)}>Riprova email</button>
              )}
            </div>
          </article>
        ))}
      </div>
      {confirm && <ConfirmDialog
        title={confirm.decision === "approve" ? "Approva registrazione" : "Rifiuta registrazione"}
        message={confirm.decision === "approve" ? `Creare un account User per ${confirm.candidate.email}? L'utente potrà accedere con la password scelta e riceverà un'email di conferma.` : `Rifiutare la richiesta di ${confirm.candidate.email}? Nessun account sarà creato. L'utente riceverà un'email di rifiuto.`}
        confirmLabel={confirm.decision === "approve" ? "Approva" : "Rifiuta"}
        busyLabel="Salvataggio..." danger={confirm.decision === "reject"}
        onConfirm={decide} onClose={() => setConfirm(null)} />}
    </section>
  );
}
