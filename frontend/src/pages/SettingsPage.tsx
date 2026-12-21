import { FormEvent, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import QRCode from "qrcode";
import { CloudOff, Download, FileArchive, KeyRound, LifeBuoy, Lock, LogOut, MonitorUp, Moon, ShieldCheck, Sun, UserCog } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { User } from "../api/types";
import { SNAPSHOT_TTL_MS, isKeepOnLogout, setKeepOnLogout } from "../offline/db";
import { totalContentBytes } from "../offline/selection";
import { useAuthStore } from "../store/authStore";
import { useOfflineStore } from "../store/offlineStore";
import { useThemeStore } from "../store/themeStore";
import { useVaultStore } from "../store/vaultStore";
import { toast } from "../store/toastStore";
import { useReauthStore } from "../store/reauthStore";
import { isEmailCodeCancel, isEmailCodeError, withEmailCode } from "../store/emailCodeStore";
import { ConfirmDialog, Modal } from "../components/ui";
import OfflineFoldersDialog from "../components/vault/OfflineFoldersDialog";
import { useLogout } from "../components/LogoutDialog";
import { formatBytes } from "../utils/files";
import { PASSWORD_RULE, weakPasswordReason } from "../utils/passwordRule";
import { runExportCsv, runExportZip } from "../utils/exportRun";
import * as vc from "../crypto/vaultCrypto";
import { currentSecretFields, deriveAuthKey } from "../crypto/authKey";

export default function SettingsPage() {
  const user = useAuthStore((s) => s.user)!;
  const setUser = useAuthStore((s) => s.setUser);
  const { lock, locked } = useVaultStore();
  const hasRecovery = useVaultStore((s) => s.hasRecovery);
  const offlineVault = useVaultStore((s) => s.offline);
  const [exporting, setExporting] = useState<"" | "csv" | "zip">("");
  const { theme, toggle } = useThemeStore();
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaDisableOpen, setMfaDisableOpen] = useState(false);
  const [mfaPasswordOpen, setMfaPasswordOpen] = useState(false);
  const [pwOpen, setPwOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  // Same flow as the sidebar: with an offline copy on this device the user is
  // asked whether to keep it (see LogoutDialog).
  const { request: requestLogout, dialog: logoutDialog } = useLogout();

  /** Whole-vault export. Gating, download and audit live in exportRun. */
  const runExport = async (kind: "csv" | "zip") => {
    setExporting(kind);
    try {
      if (kind === "csv") await runExportCsv();
      else await runExportZip();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : "Errore durante l'export.");
    } finally {
      setExporting("");
    }
  };

  // Attivare l'MFA chiede la password come disattivarla: con la sola sessione,
  // chi ne rubasse una potrebbe legare l'MFA al proprio authenticator e chiudere
  // fuori il titolare.
  const startMfa = async (password: string) => {
    const data = await api.post<{ secret: string; otpauth_uri: string }>(
      "/api/auth/mfa/setup",
      await currentSecretFields(user, password)
    );
    // The server moved the account to the derived key if it wasn't already.
    if (user.auth_scheme !== 2) setUser({ ...user, auth_scheme: 2 });
    setMfaSetup(data);
    setMfaPasswordOpen(false);
  };

  const enableMfa = async (e: FormEvent) => {
    e.preventDefault();
    try {
      // A code from the mailbox too: see verification.py on the backend.
      await withEmailCode({
        purpose: "mfa_enable",
        action: "l'attivazione dell'autenticazione a due fattori (MFA)",
        run: (emailCode) => api.post("/api/auth/mfa/enable", { code: mfaCode, email_code: emailCode }),
      });
      toast.success("MFA attivata.");
      setUser({ ...user, mfa_enabled: true });
      setMfaSetup(null);
    } catch (err) {
      if (!isEmailCodeCancel(err)) toast.error(err instanceof ApiError ? err.message : "Codice non valido.");
    }
  };

  return (
    <div className="mx-auto max-w-lg space-y-4">
      <h1 className="text-xl font-bold">Impostazioni</h1>

      <div className="card p-4">
        <p className="text-sm font-semibold">{user.display_name || user.email}</p>
        <p className="text-xs text-slate-400">
          {user.email} · {user.role === "admin" ? "Admin" : "User"}
          {user.is_superadmin && " · super-admin"}
        </p>
      </div>

      {/* The cleanup deletes crypto material across other people's items: the
          super-admin is the only one who gets to see it, let alone run it. */}
      {user.is_superadmin && <HiddenSharesCard />}

      <div className="card divide-y divide-slate-100 dark:divide-slate-800">
        <button className="flex min-h-[52px] w-full items-center gap-3 px-4 text-left text-sm" onClick={toggle}>
          {theme === "dark" ? <Sun size={19} /> : <Moon size={19} />}
          Tema: {theme === "dark" ? "scuro" : "chiaro"} (tocca per cambiare)
        </button>
        <button className="flex min-h-[52px] w-full items-center gap-3 px-4 text-left text-sm" onClick={() => setProfileOpen(true)}>
          <UserCog size={19} />
          Modifica informazioni personali
        </button>
        <button className="flex min-h-[52px] w-full items-center gap-3 px-4 text-left text-sm" onClick={() => setPwOpen(true)}>
          <KeyRound size={19} />
          Cambia password
        </button>
        <button
          className="flex min-h-[52px] w-full items-center gap-3 px-4 text-left text-sm disabled:opacity-50"
          disabled={locked || offlineVault}
          onClick={async () => {
            try {
              // A new code replaces the old one: always the password, never the
              // window a password copy opened a few minutes ago.
              await useReauthStore.getState().require("generic", true);
            } catch {
              return;
            }
            const vault = useVaultStore.getState();
            // Replacing an existing code needs a code from the mailbox too: with the
            // password alone, a thief could swap in a recovery code only they know.
            const replace = () =>
              withEmailCode({
                purpose: "recovery_code",
                action: "la creazione di un nuovo codice di recupero",
                run: (code) => vault.createRecoveryCode(code),
              });
            // hasRecovery can lag behind the server: if it asks for a code, ask for it.
            const create = vault.hasRecovery
              ? replace()
              : vault.createRecoveryCode().catch((e) => {
                  if (isEmailCodeError(e)) return replace();
                  throw e;
                });
            await create.catch((e) => {
              if (!isEmailCodeCancel(e))
                toast.error(e instanceof ApiError ? e.message : "Codice non generato: riprova.");
            });
          }}
        >
          <LifeBuoy size={19} />
          {hasRecovery ? "Genera un nuovo codice di recupero" : "Crea il codice di recupero"}
        </button>
        <button
          className="flex min-h-[52px] w-full items-center gap-3 px-4 text-left text-sm"
          onClick={() => (user.mfa_enabled ? setMfaDisableOpen(true) : setMfaPasswordOpen(true))}
        >
          <ShieldCheck size={19} className={user.mfa_enabled ? "text-accent-600" : ""} />
          {user.mfa_enabled ? "MFA attiva (TOTP) — tocca per disattivare" : "Attiva MFA (TOTP)"}
        </button>
      </div>

      <div className="card mb-4 p-4">
        <p className="mb-1 flex items-center gap-2 text-sm font-semibold">
          <Download size={17} /> Esporta vault
        </p>
        {locked ? (
          <p className="text-xs text-slate-400">Sblocca il vault per poter esportare.</p>
        ) : (
          <>
            <p className="mb-3 text-xs text-slate-400">
              Formati importabili in KeePass, Bitwarden e simili. Include solo gli elementi a cui
              hai accesso.
            </p>
            <p className="mb-3 rounded-lg bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
              Il file esportato è <strong>in chiaro</strong>: conservalo in modo sicuro ed eliminalo
              dopo l'uso. L'esportazione viene registrata nell'audit log.
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                className="btn-secondary"
                disabled={!!exporting}
                onClick={() => runExport("csv")}
              >
                <Download size={16} />
                {exporting === "csv" ? "Esporto..." : "CSV credenziali"}
              </button>
              <button
                className="btn-secondary"
                disabled={!!exporting}
                onClick={() => runExport("zip")}
              >
                <FileArchive size={16} />
                {exporting === "zip" ? "Esporto..." : "ZIP completo (con file e note)"}
              </button>
            </div>
          </>
        )}
      </div>

      <div className="card p-4">
        <p className="mb-1 flex items-center gap-2 text-sm font-semibold">
          <MonitorUp size={17} /> Connessioni RDP
        </p>
        <p className="text-xs text-slate-400">
          Le credenziali con URL <code className="font-mono">rdp://</code> possono avviare
          direttamente Connessione Desktop remoto. Perché funzioni, Windows deve sapere gestire lo
          schema <code className="font-mono">rdp://</code>: si registra una volta per utente con
          <strong> tools/rdp-protocol-handler/Install-KeyWardRdp.ps1</strong>, senza diritti di
          amministratore. Senza handler, il pulsante scarica un file <code className="font-mono">.rdp</code>{" "}
          da aprire manualmente.
        </p>
      </div>

      <OfflineCard />

      <div className="card divide-y divide-slate-100 dark:divide-slate-800">
        {!locked && (
          <button className="flex min-h-[52px] w-full items-center gap-3 px-4 text-left text-sm" onClick={lock}>
            <Lock size={19} /> Blocca vault
          </button>
        )}
        <button
          className="flex min-h-[52px] w-full items-center gap-3 px-4 text-left text-sm text-red-600"
          onClick={requestLogout}
        >
          <LogOut size={19} /> Esci
        </button>
      </div>

      {logoutDialog}

      <div className="pt-6 text-center">
        <Link to="/privacy" className="text-[11px] text-slate-300 hover:text-slate-500 dark:text-slate-600 dark:hover:text-slate-400">
          Privacy &amp; conformità
        </Link>
      </div>

      {mfaSetup && (
        <Modal title="Attiva MFA" onClose={() => setMfaSetup(null)}>
          <form onSubmit={enableMfa} className="space-y-4">
            <p className="text-sm text-slate-500">
              Inquadra il codice QR con un'app di autenticazione, poi conferma con il codice
              generato.
            </p>
            <MfaQr uri={mfaSetup.otpauth_uri} />
            <details className="text-center">
              <summary className="cursor-pointer text-xs text-slate-400">
                Non puoi scansionare? Inserisci il codice manuale
              </summary>
              <p className="mt-2 break-all rounded-lg bg-slate-100 p-2 font-mono text-xs font-semibold dark:bg-slate-800">
                {mfaSetup.secret}
              </p>
            </details>
            <input
              className="input text-center"
              placeholder="Codice a 6 cifre"
              inputMode="numeric"
              autoComplete="one-time-code"
              required
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
            />
            <button type="submit" className="btn-primary w-full">Conferma e attiva</button>
          </form>
        </Modal>
      )}

      {mfaPasswordOpen && (
        <MfaPasswordDialog onConfirm={startMfa} onClose={() => setMfaPasswordOpen(false)} />
      )}

      {mfaDisableOpen && (
        <MfaDisableDialog
          onDone={() => {
            setUser({ ...user, mfa_enabled: false });
            setMfaDisableOpen(false);
          }}
          onClose={() => setMfaDisableOpen(false)}
        />
      )}
      {profileOpen && (
        <ProfileDialog
          user={user}
          onSaved={(u) => {
            setUser(u);
            setProfileOpen(false);
          }}
          onClose={() => setProfileOpen(false)}
        />
      )}
      {pwOpen && <ChangePasswordDialog onClose={() => setPwOpen(false)} />}
    </div>
  );
}

/**
 * Offline access, per device. Turning it on starts mirroring the vault locally;
 * turning it off wipes the copy immediately.
 *
 * The warning is not decoration: the tradeoff it names (a stolen device becomes
 * an offline guessing target, with no lockout to slow it down) is the whole
 * reason this is opt-in rather than always on.
 */
const OFFLINE_TTL_DAYS = Math.round(SNAPSHOT_TTL_MS / (24 * 60 * 60 * 1000));

function OfflineCard() {
  const { enabled, savedAt, itemCount, contentCount, contentBytes, budgetBytes, syncing, progress } =
    useOfflineStore();
  const enable = useOfflineStore((s) => s.enable);
  const disable = useOfflineStore((s) => s.disable);
  const syncContent = useOfflineStore((s) => s.syncContent);
  const refreshStats = useOfflineStore((s) => s.refreshStats);
  const folders = useOfflineStore((s) => s.folders);
  const excludedCount = useOfflineStore((s) => s.excludedCount);
  const excludedBytes = useOfflineStore((s) => s.excludedBytes);
  const items = useVaultStore((s) => s.items);
  const loadAll = useVaultStore((s) => s.loadAll);
  const locked = useVaultStore((s) => s.locked);
  const offline = useVaultStore((s) => s.offline);
  const [busy, setBusy] = useState(false);
  const [confirmOff, setConfirmOff] = useState(false);
  const [pickFolders, setPickFolders] = useState(false);
  // Chosen here, once, instead of at every logout. Off by default.
  const [keepOnLogout, setKeep] = useState(isKeepOnLogout);
  const changeKeep = async (on: boolean) => {
    // Keeping the copy past logout leaves the vault on the device: ask every time.
    if (on) {
      try {
        await useReauthStore.getState().require("generic", true);
      } catch {
        return;
      }
    }
    setKeepOnLogout(on);
    setKeep(on);
  };
  const keepToggle = (
    <label className="mb-3 flex cursor-pointer items-start gap-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
      <input
        type="checkbox"
        className="mt-0.5 h-4 w-4 accent-accent-600"
        checked={keepOnLogout}
        disabled={busy}
        onChange={(e) => changeKeep(e.target.checked)}
      />
      <span className="text-xs">
        <span className="block text-sm font-medium text-slate-800 dark:text-slate-100">
          Mantieni la copia anche dopo l&apos;uscita
        </span>
        <span className="mt-1 block text-slate-500 dark:text-slate-400">
          Uscendo (logout) la copia resta su questo dispositivo, cifrata, e si apre dalla pagina di
          accesso senza rete con la password principale. Viene comunque eliminata dopo{" "}
          {OFFLINE_TTL_DAYS} giorni senza aggiornamenti o al primo accesso di un altro account. Non
          attivare su un computer condiviso.
        </span>
      </span>
    </label>
  );

  useEffect(() => {
    refreshStats().catch(() => undefined);
  }, [refreshStats]);

  const turnOn = async () => {
    // A copy of the whole vault on this device: the password every time.
    try {
      await useReauthStore.getState().require("generic", true);
    } catch {
      return;
    }
    setBusy(true);
    try {
      await enable();
      // Write the snapshot straight away, then pull the bodies: switching this
      // on and walking out of signal should leave a usable vault behind.
      await loadAll();
      await syncContent(useVaultStore.getState().items, true);
      await refreshStats();
      // Confirm the copy actually exists. This used to fail silently and the
      // failure only showed up later, offline, as a login page that could not
      // be got past.
      if (useOfflineStore.getState().savedAt == null) {
        toast.error("Copia locale non creata. Riprova o ricarica la pagina.");
      } else {
        toast.success("Accesso offline attivo.");
      }
    } catch {
      toast.error("Attivazione non riuscita.");
    } finally {
      setBusy(false);
    }
  };

  const turnOff = async () => {
    setBusy(true);
    try {
      await disable();
      setKeep(false); // disable() resets the preference too
      toast.success("Copia offline eliminata.");
    } finally {
      setBusy(false);
      setConfirmOff(false);
    }
  };

  // Shared formatter: a small vault must not report itself as "0.0 MB".
  const used = formatBytes(contentBytes);
  const budgetLabel = formatBytes(budgetBytes);
  // What the whole vault would need, against what this device can hold. The
  // budget is 0 until refreshStats has run, which is not "everything fits".
  const vaultBytes = totalContentBytes(items);
  // Only worth predicting before a sync has produced the real figure below.
  const exceedsBudget = budgetBytes > 0 && vaultBytes > budgetBytes;
  const syncNow = async () => {
    await syncContent(useVaultStore.getState().items, true);
    await refreshStats();
  };

  return (
    <div className="card p-4">
      <p className="mb-1 flex items-center gap-2 text-sm font-semibold">
        <CloudOff size={17} /> Accesso offline
      </p>
      {!enabled ? (
        <>
          <p className="mb-3 text-xs text-slate-400">
            Mantiene una copia locale cifrata del vault, aggiornata a ogni sincronizzazione, per la
            consultazione in sola lettura senza rete. L'apertura richiede la password principale,
            richiesta di nuovo per visualizzare o copiare una password.
          </p>
          <p className="mb-3 rounded-lg bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
            La copia resta su questo dispositivo. In caso di furto, l'unica protezione è la password
            principale: senza server non si applicano blocchi dopo tentativi ripetuti. Da attivare
            solo su dispositivi affidabili e da disattivare prima di cederli. La copia scade dopo{" "}
            {OFFLINE_TTL_DAYS} giorni senza sincronizzazione.
          </p>
          {keepToggle}
          <button className="btn-secondary" disabled={busy || locked} onClick={turnOn}>
            {busy ? "Attivazione..." : "Attiva accesso offline"}
          </button>
          {locked && (
            <p className="mt-2 text-xs text-slate-400">Sblocca il vault per attivare l'opzione.</p>
          )}
        </>
      ) : (
        <>
          <p className="mb-2 text-xs text-slate-400">
            Attivo su questo dispositivo. La copia si aggiorna a ogni sincronizzazione e scade dopo{" "}
            {OFFLINE_TTL_DAYS} giorni senza aggiornamenti.
          </p>
          {savedAt == null && (
            <p className="mb-3 rounded-lg bg-red-50 p-2 text-xs text-red-700 dark:bg-red-900/30 dark:text-red-200">
              <strong>Copia locale assente.</strong> L'opzione è attiva ma non è stato salvato
              nulla: senza rete l'accesso non sarebbe possibile. Usa «Aggiorna adesso» con la
              connessione attiva.
            </p>
          )}
          {keepToggle}
          <dl className="mb-3 grid grid-cols-2 gap-y-1 text-xs">
            <dt className="text-slate-400">Ultimo aggiornamento</dt>
            <dd>{savedAt ? new Date(savedAt).toLocaleString("it-IT") : "mai"}</dd>
            <dt className="text-slate-400">Elementi</dt>
            <dd>{itemCount}</dd>
            <dt className="text-slate-400">Contenuti scaricati</dt>
            <dd>
              {contentCount} · {used} di {budgetLabel}
            </dd>
          </dl>
          {exceedsBudget && !folders && excludedCount === 0 && (
            <p className="mb-3 rounded-lg bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
              <strong>Il vault non ci sta per intero.</strong> I contenuti occupano{" "}
              {formatBytes(vaultBytes)}, questo dispositivo può tenerne {budgetLabel}. Senza una
              scelta vengono tenuti i più recenti e il resto viene scartato: scegli tu quali
              cartelle conservare.
            </p>
          )}
          {excludedCount > 0 && (
            <p className="mb-3 rounded-lg bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
              <strong>
                Spazio esaurito: {excludedCount}{" "}
                {excludedCount === 1 ? "contenuto non è stato tenuto" : "contenuti non sono stati tenuti"}
              </strong>{" "}
              ({formatBytes(excludedBytes)}). Gli elementi restano nell&apos;elenco, ma senza rete
              non si aprono. Scegli le cartelle da conservare per decidere tu cosa tenere.
            </p>
          )}
          {folders && (
            <p className="mb-3 text-xs text-slate-400">
              Offline sono tenute {folders.length}{" "}
              {folders.length === 1 ? "posizione selezionata" : "posizioni selezionate"}. Il resto
              del vault resta consultabile nell&apos;elenco, senza i contenuti.
            </p>
          )}
          {syncing && (
            <p className="mb-3 text-xs text-slate-400">
              Scaricamento contenuti… {progress ? `${progress.done}/${progress.total}` : ""}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <button
              className="btn-secondary"
              disabled={busy || syncing || offline}
              onClick={async () => {
                setBusy(true);
                try {
                  // loadAll rewrites the snapshot; syncContent only fetches the
                  // bodies. Both, or "refresh" would leave the copy without the
                  // part that lets it open at all.
                  await loadAll();
                  await syncContent(useVaultStore.getState().items, true);
                  await refreshStats();
                  toast.success(
                    useOfflineStore.getState().savedAt == null
                      ? "Copia locale non creata."
                      : "Copia offline aggiornata."
                  );
                } finally {
                  setBusy(false);
                }
              }}
            >
              Aggiorna adesso
            </button>
            <button
              className={exceedsBudget && !folders ? "btn-primary" : "btn-secondary"}
              disabled={busy || syncing || locked}
              onClick={() => setPickFolders(true)}
              title={locked ? "Sblocca il vault per vedere i nomi delle cartelle" : undefined}
            >
              {folders ? "Modifica cartelle offline" : "Scegli cartelle offline"}
            </button>
            <button className="btn-secondary" disabled={busy} onClick={() => setConfirmOff(true)}>
              Disattiva ed elimina copia
            </button>
          </div>
          {locked && (
            <p className="mt-2 text-xs text-slate-400">
              Sblocca il vault per scegliere le cartelle: i nomi sono cifrati.
            </p>
          )}
          {offline && (
            <p className="mt-2 text-xs text-slate-400">
              Nessuna connessione: l'aggiornamento riprende al ripristino della rete.
            </p>
          )}
        </>
      )}
      {pickFolders && (
        <OfflineFoldersDialog
          onClose={() => setPickFolders(false)}
          onSaved={() => {
            // A narrower selection has to drop what it excluded, a wider one has
            // to fetch what it added: either way the cache is stale until a sync.
            setBusy(true);
            syncNow()
              .then(() => toast.success("Selezione salvata."))
              .catch(() => toast.error("Selezione salvata, sincronizzazione non riuscita."))
              .finally(() => setBusy(false));
          }}
        />
      )}
      {confirmOff && (
        <ConfirmDialog
          title="Disattivare l'accesso offline?"
          message="La copia locale verrà eliminata immediatamente. Senza rete il vault non sarà più consultabile da questo dispositivo."
          confirmLabel="Disattiva ed elimina"
          danger
          onConfirm={turnOff}
          onClose={() => setConfirmOff(false)}
        />
      )}
    </div>
  );
}

interface HiddenShareEntry {
  item_id: number;
  item_type: string;
  owner: string;
  user_keys: number;
  group_keys: number;
  pending: number;
}

/**
 * Hiding revokes every share now, but items hidden before that rule existed kept
 * theirs: hidden, and still readable by whoever they had been shared with. This
 * finds them and closes them. One-off by nature — once it reports zero it stays
 * zero, because hiding revokes and a hidden item cannot be shared.
 */
function HiddenSharesCard() {
  const [report, setReport] = useState<{ fixable: HiddenShareEntry[]; group_owned: HiddenShareEntry[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const offline = useVaultStore((s) => s.offline);

  const load = async () => {
    setBusy(true);
    try {
      setReport(await api.get("/api/vault/admin/hidden-shares"));
    } catch (e) {
      // Only a real answer from the server is worth repeating; anything else
      // would put a raw browser string ("Failed to fetch") in front of the user.
      toast.error(e instanceof ApiError ? e.message : "Controllo non riuscito.");
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    // Server-only check: offline there is nothing to ask, and running it anyway
    // just greeted the settings page with a failed request.
    if (offline) return;
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [offline]);

  const purge = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ purged_items: number; revoked: number }>(
        "/api/vault/admin/hidden-shares/purge",
        {}
      );
      toast.success(`${r.purged_items} elementi ripuliti, ${r.revoked} accessi revocati.`);
      setConfirmOpen(false);
      await load();
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : "Bonifica non riuscita.");
    } finally {
      setBusy(false);
    }
  };

  const n = report?.fixable.length ?? 0;
  const blocked = report?.group_owned.length ?? 0;
  // A clean report renders nothing: this card is an alarm, and an alarm that
  // stays on screen to say "all fine" teaches people to stop reading it.
  if (!report || (n === 0 && blocked === 0)) return null;

  return (
    <div className="card p-4">
      <h2 className="mb-1 flex items-center gap-2 text-sm font-semibold">
        <ShieldCheck size={16} /> Condivisioni su elementi nascosti
      </h2>
      <>
        {n > 0 && (
            <>
              <p className="text-sm text-slate-600 dark:text-slate-300">
                {n === 1
                  ? "1 elemento nascosto è ancora accessibile ad altri"
                  : `${n} elementi nascosti sono ancora accessibili ad altri`}
                : sono stati nascosti prima che nascondere revocasse le condivisioni. Il proprietario
                mantiene il suo accesso; tutti gli altri lo perdono.
              </p>
              <ul className="mt-2 max-h-40 space-y-1 overflow-y-auto text-xs text-slate-400">
                {report.fixable.map((e) => (
                  <li key={e.item_id}>
                    #{e.item_id} · {e.item_type} · di {e.owner} · {e.user_keys} utenti,{" "}
                    {e.group_keys} gruppi, {e.pending} in attesa
                  </li>
                ))}
              </ul>
              <button className="btn-danger mt-3" onClick={() => setConfirmOpen(true)} disabled={busy}>
                Revoca tutti gli accessi
              </button>
            </>
          )}
        {blocked > 0 && (
          <p className="mt-3 text-xs text-amber-600 dark:text-amber-400">
            {blocked === 1 ? "1 elemento nascosto è" : `${blocked} elementi nascosti sono`} di
            proprietà di un gruppo: la chiave del gruppo è quella del proprietario, revocarla li
            renderebbe illeggibili. Vanno gestiti a mano trasferendo prima la proprietà.
          </p>
        )}
      </>
      {confirmOpen && (
        <ConfirmDialog
          title="Revocare gli accessi agli elementi nascosti?"
          message={`Verranno cancellate le chiavi di ${n} ${
            n === 1 ? "elemento" : "elementi"
          } per tutti tranne il proprietario. L'operazione non è reversibile: per ridare accesso servirà una nuova condivisione.`}
          confirmLabel="Revoca"
          danger
          onConfirm={purge}
          onClose={() => setConfirmOpen(false)}
        />
      )}
    </div>
  );
}

/** Enable MFA, step one: confirm the account password before the secret is
 * generated. Mirrors the dialog that disables it — creating the second factor
 * must not be easier than removing it. */
function MfaPasswordDialog({
  onConfirm,
  onClose,
}: {
  onConfirm: (password: string) => Promise<void>;
  onClose: () => void;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await onConfirm(password);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Errore.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="Attiva MFA" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-slate-500">
          Conferma con la password dell'account: da qui in poi servirà anche un codice
          dell'app authenticator per entrare.
        </p>
        <input
          type="password"
          className="input"
          placeholder="Password account"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost" onClick={onClose}>
            Annulla
          </button>
          <button type="submit" className="btn-primary" disabled={busy || !password}>
            {busy ? "Verifica..." : "Continua"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Disable MFA: requires the account password + a current TOTP code. */
function MfaDisableDialog({ onDone, onClose }: { onDone: () => void; onClose: () => void }) {
  const user = useAuthStore((s) => s.user)!;
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const secret = await currentSecretFields(user, password);
      await withEmailCode({
        purpose: "mfa_disable",
        action: "la disattivazione dell'autenticazione a due fattori (MFA)",
        run: (emailCode) => api.post("/api/auth/mfa/disable", { ...secret, code, email_code: emailCode }),
      });
      toast.success("MFA disattivata.");
      onDone();
    } catch (err) {
      if (!isEmailCodeCancel(err)) toast.error(err instanceof ApiError ? err.message : "Errore.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="Disattiva MFA" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-slate-500">
          Conferma con la password dell'account e un codice attuale dell'app authenticator; poi
          ti chiederemo anche il codice che ti inviamo via email.
        </p>
        <input
          type="password"
          className="input"
          placeholder="Password account"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <input
          className="input text-center"
          placeholder="Codice a 6 cifre"
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>Annulla</button>
          <button type="submit" className="btn-danger" disabled={busy}>
            {busy ? "..." : "Disattiva"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Edit own personal info (display name). */
function ProfileDialog({
  user,
  onSaved,
  onClose,
}: {
  user: User;
  onSaved: (u: User) => void;
  onClose: () => void;
}) {
  const [displayName, setDisplayName] = useState(user.display_name ?? "");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const updated = await api.patch<User>("/api/users/me", { display_name: displayName });
      toast.success("Informazioni aggiornate.");
      onSaved(updated);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Errore.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="Informazioni personali" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <div>
          <label className="label">Nome visualizzato</label>
          <input className="input" required value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </div>
        <div>
          <label className="label">Email</label>
          <input className="input" value={user.email} disabled />
          <p className="mt-1 text-xs text-slate-400">L'email è l'identificativo di accesso e non è modificabile.</p>
        </div>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>Annulla</button>
          <button type="submit" className="btn-primary" disabled={busy}>{busy ? "..." : "Salva"}</button>
        </div>
      </form>
    </Modal>
  );
}

function MfaQr({ uri }: { uri: string }) {
  const [src, setSrc] = useState<string | null>(null);
  useEffect(() => {
    QRCode.toDataURL(uri, { margin: 1, width: 220 })
      .then(setSrc)
      .catch(() => setSrc(null));
  }, [uri]);
  return (
    <div className="flex justify-center">
      {src ? (
        <img src={src} alt="QR code MFA" className="rounded-lg border border-slate-200 dark:border-slate-700" />
      ) : (
        <div className="skeleton h-[220px] w-[220px]" />
      )}
    </div>
  );
}

/** Voluntary password change: re-wraps the private key client-side with the
 * new password — no re-enroll, no data loss. */
function ChangePasswordDialog({ onClose }: { onClose: () => void }) {
  const { privateKey, locked } = useVaultStore();
  const user = useAuthStore((s) => s.user)!;
  const setUser = useAuthStore((s) => s.setUser);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  // A double click submits twice before `busy` re-renders: run once.
  const running = useRef(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (running.current) return;
    setError("");
    if (next !== confirm) return setError("Le password non coincidono.");
    const weak = weakPasswordReason(next, user.email);
    if (weak) return setError(weak);
    // Checked here too, so the mistake doesn't cost an email code first.
    if (next === current) return setError("La nuova password deve essere diversa da quella attuale.");
    if (locked || !privateKey) return setError("Sblocca prima il vault (serve per ri-cifrare la chiave).");
    running.current = true;
    setBusy(true);
    try {
      const encrypted = await vc.encryptPrivateKey(privateKey, next);
      // Both secrets travel the same way: derived keys, or (only against a
      // backend that predates them) the passwords themselves.
      const cur = await currentSecretFields(user, current);
      const newSecret = cur.scheme === 2 ? await deriveAuthKey(user.email, next) : next;
      // The password alone doesn't confirm the change: a code from the mailbox
      // does too (whoever stole the password could otherwise lock you out).
      await withEmailCode({
        purpose: "password_change",
        action: "il cambio della password",
        run: (code) =>
          api.post("/api/auth/change-password", {
            current_password: cur.password,
            new_password: newSecret,
            scheme: cur.scheme,
            ...(cur.legacy_password ? { legacy_password: cur.legacy_password } : {}),
            encrypted_private_key: encrypted,
            kdf_iterations: vc.KDF_ITERATIONS,
            email_code: code,
          }),
      });
      if (cur.scheme === 2 && user.auth_scheme !== 2) setUser({ ...user, auth_scheme: 2 });
      toast.success("Password aggiornata: le altre sessioni aperte sono state chiuse.");
      onClose();
    } catch (err) {
      if (!isEmailCodeCancel(err)) setError(err instanceof ApiError ? err.message : "Errore.");
    } finally {
      running.current = false;
      setBusy(false);
    }
  };

  return (
    <Modal title="Cambia password" onClose={onClose} busy={busy}>
      <form onSubmit={submit} className="space-y-4">
        <div>
          <label className="label">Password attuale</label>
          <input type="password" className="input" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        </div>
        <div>
          <label className="label">Nuova password (min 10)</label>
          <input type="password" className="input" autoComplete="new-password" required value={next} onChange={(e) => setNext(e.target.value)} />
          <p className="mt-1 text-xs text-slate-400">{PASSWORD_RULE}</p>
        </div>
        <div>
          <label className="label">Conferma nuova password</label>
          <input type="password" className="input" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </div>
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <button type="submit" className="btn-primary w-full" disabled={busy}>
          {busy ? "..." : "Aggiorna password"}
        </button>
      </form>
    </Modal>
  );
}
