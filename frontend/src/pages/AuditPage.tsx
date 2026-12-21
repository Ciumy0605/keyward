import { useEffect, useMemo, useState } from "react";
import { Download, LogIn, Pencil, ScrollText, Search, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { AuditLog, AuditStats } from "../api/types";
import { useAuthStore } from "../store/authStore";
import { useVaultStore } from "../store/vaultStore";
import { useEmailLookup, useNameLookup } from "../utils/people";
import MultiSelect from "../components/MultiSelect";
import { toast } from "../store/toastStore";
import { csvField } from "../utils/export";

/** Action -> Italian label. Anything not listed falls back to the raw slug, so
 * a new event type still renders (just untranslated) instead of breaking. */
const ACTIONS: { value: string; label: string }[] = [
  { value: "login", label: "Accesso" },
  { value: "login_denied_inactive", label: "Accesso negato (inattivo)" },
  { value: "login_lockout", label: "Blocco accessi" },
  { value: "login_mfa_failed", label: "MFA fallita" },
  { value: "password_changed", label: "Password cambiata" },
  { value: "password_reset_requested", label: "Reset password richiesto" },
  { value: "password_reset_completed", label: "Reset password completato" },
  { value: "password_reset_forced", label: "Reset password forzato" },
  { value: "mfa_enabled", label: "MFA attivata" },
  { value: "mfa_disabled", label: "MFA disattivata" },
  { value: "account_activated", label: "Account attivato" },
  { value: "vault_enrolled", label: "Vault enrollato" },
  { value: "vault_reenrolled", label: "Vault re-enrollato" },
  { value: "vault_recovery_set", label: "Codice di recupero creato" },
  { value: "vault_recovered", label: "Vault recuperato col codice" },
  { value: "vault_exported", label: "Vault esportato" },
  { value: "item_created", label: "Elemento creato" },
  { value: "item_updated", label: "Elemento modificato" },
  { value: "item_moved", label: "Elemento spostato" },
  { value: "item_deleted", label: "Elemento eliminato" },
  { value: "items_deleted_batch", label: "Eliminazione multipla" },
  { value: "folder_deleted_keep_children", label: "Cartella eliminata" },
  { value: "item_shared_user", label: "Condiviso con utente" },
  { value: "item_shared_group", label: "Condiviso con gruppo" },
  { value: "share_revoked_user", label: "Condivisione revocata (utente)" },
  { value: "share_revoked_group", label: "Condivisione revocata (gruppo)" },
  { value: "item_shares_revoked_by_hiding", label: "Condivisioni revocate (nascondi)" },
  { value: "pending_fulfilled", label: "Chiave consegnata" },
  { value: "admin_reconciled", label: "Riconciliazione admin" },
  { value: "association_created", label: "Associazione creata" },
  { value: "group_created", label: "Gruppo creato" },
  { value: "group_deleted", label: "Gruppo eliminato" },
  { value: "group_member_added", label: "Membro aggiunto" },
  { value: "group_members_added", label: "Membri aggiunti" },
  { value: "group_member_removed", label: "Membro rimosso" },
  { value: "group_ownership_transferred", label: "Proprietà gruppo trasferita" },
  { value: "user_invited", label: "Utente invitato" },
  { value: "registration_requested", label: "Registrazione richiesta" },
  { value: "registration_approved", label: "Registrazione approvata" },
  { value: "registration_rejected", label: "Registrazione rifiutata" },
  { value: "profile_updated", label: "Profilo aggiornato" },
  { value: "role_changed", label: "Ruolo cambiato" },
  { value: "admin_access_revoked", label: "Accesso admin revocato" },
  { value: "user_active_changed", label: "Stato utente cambiato" },
  { value: "superadmin_transferred", label: "Super-admin trasferito" },
  { value: "user_deleted", label: "Utente eliminato" },
];
const ACTION_LABEL = new Map(ACTIONS.map((a) => [a.value, a.label]));
const actionLabel = (a: string) => ACTION_LABEL.get(a) ?? a;
/** The actions whose label contains the search text: the server only knows the
 * codes, and these labels are what the admin reads and types. */
const actionsLabelled = (q: string) => {
  const needle = q.trim().toLocaleLowerCase("it");
  return needle ? ACTIONS.filter((a) => a.label.toLocaleLowerCase("it").includes(needle)).map((a) => a.value) : [];
};

/** `target_label` is the server's name for the target (user, group,
 * registration); items have none, their titles being encrypted. */
type AuditRow = AuditLog & { target_label?: string | null };
const TARGET_KIND: Record<string, string> = {
  user: "Utente",
  group: "Gruppo",
  item: "Elemento",
  registration: "Registrazione",
};
const targetText = (l: AuditRow) =>
  l.target_label ?? (l.target_id != null ? `${TARGET_KIND[l.target_type] ?? l.target_type} #${l.target_id}` : "");

type Cat = "auth" | "delete" | "export" | "change";
/** Group an action into a colour category. Prefix/keyword based so new events
 * land in a sensible bucket without editing a list. */
function categorize(a: string): Cat {
  if (a === "vault_exported") return "export";
  if (/(deleted|revoked|removed)/.test(a)) return "delete";
  if (/^login|(denied|failed|lockout|mfa|password|enroll|recover|account_activated)/.test(a)) return "auth";
  return "change";
}
const CAT_STYLE: Record<Cat, string> = {
  auth: "bg-blue-500/15 text-blue-600 dark:text-blue-400",
  delete: "bg-red-500/15 text-red-600 dark:text-red-400",
  export: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  change: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
};
const CAT_ICON: Record<Cat, typeof LogIn> = {
  auth: LogIn,
  delete: Trash2,
  export: Download,
  change: Pencil,
};

function withZ(iso: string): Date {
  return new Date(iso.endsWith("Z") ? iso : iso + "Z");
}
/** "ora" / "5 min fa" / "3 h fa" / "2 g fa", then an absolute date past a week. */
function viewKey(offset: number, actions: string[], userIds: string[], range: string, q: string): string {
  return JSON.stringify([offset, actions, userIds, range, q.trim()]);
}

function relTime(iso: string): string {
  const s = (Date.now() - withZ(iso).getTime()) / 1000;
  if (s < 60) return "ora";
  if (s < 3600) return `${Math.floor(s / 60)} min fa`;
  if (s < 86400) return `${Math.floor(s / 3600)} h fa`;
  if (s < 604800) return `${Math.floor(s / 86400)} g fa`;
  return withZ(iso).toLocaleDateString("it-IT", { day: "numeric", month: "short", year: "numeric" });
}
const absTime = (iso: string) => withZ(iso).toLocaleString("it-IT");

const RANGES: { value: string; label: string; hours: number | null }[] = [
  { value: "24h", label: "Ultime 24 ore", hours: 24 },
  { value: "7d", label: "Ultimi 7 giorni", hours: 24 * 7 },
  { value: "30d", label: "Ultimi 30 giorni", hours: 24 * 30 },
  { value: "all", label: "Sempre", hours: null },
];

// Stessa funzione dell'export del vault: `details` porta nomi ed email scritti
// dagli utenti, quindi anche questo file può arrivare in Excel con una formula
// dentro. Vedi il commento su csvField.
const csvCell = (v: string) => csvField(v);

function ActionBadge({ action }: { action: string }) {
  const cat = categorize(action);
  const Icon = CAT_ICON[cat];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-1 font-mono text-xs ${CAT_STYLE[cat]}`}
      title={action}
    >
      <Icon size={13} className="shrink-0" />
      <span className="truncate">{actionLabel(action)}</span>
    </span>
  );
}

function StatTile({ label, value, tone }: { label: string; value: number; tone?: "emerald" | "amber" }) {
  const color =
    tone === "emerald"
      ? "text-emerald-600 dark:text-emerald-400"
      : tone === "amber"
        ? "text-amber-600 dark:text-amber-400"
        : "text-slate-900 dark:text-slate-100";
  return (
    <div className="card p-3">
      <div className="text-xs text-slate-400">{label}</div>
      <div className={`mt-1 text-2xl font-semibold ${color}`}>{value}</div>
    </div>
  );
}

/** The last page shown, per user and filters: coming back to the tab shows it
 * at once and refreshes it in the background, instead of an empty table until
 * the request returns. Memory only, and keyed by user so another account
 * signing in on this tab never sees it. */
let lastView: { userId: number; key: string; logs: AuditRow[]; stats: AuditStats | null } | null = null;

export default function AuditPage() {
  const user = useAuthStore((s) => s.user)!;
  const emailOf = useEmailLookup();
  const nameOf = useNameLookup();
  const directory = useVaultStore((s) => s.users);

  const cached = lastView?.userId === user.id ? lastView : null;
  const [logs, setLogs] = useState<AuditRow[]>(() =>
    cached?.key === viewKey(0, [], [], "7d", "") ? cached.logs : []
  );
  const [stats, setStats] = useState<AuditStats | null>(cached?.stats ?? null);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);

  const [query, setQuery] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [actions, setActions] = useState<string[]>([]);
  const [userIds, setUserIds] = useState<string[]>([]);
  const [range, setRange] = useState("7d");
  const [exporting, setExporting] = useState(false);
  const limit = 100;

  // Debounce the free-text box so we don't fire a request per keystroke; reset
  // to the first page whenever the search term settles.
  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedQ(query);
      setOffset(0);
    }, 300);
    return () => clearTimeout(t);
  }, [query]);

  useEffect(() => {
    api
      .get<AuditStats>("/api/audit/stats?window_hours=24")
      .then((st) => {
        setStats(st);
        if (lastView?.userId === user.id) lastView.stats = st;
      })
      .catch(() => undefined);
  }, [user.id]);

  // Shared by the list fetch and the CSV export so both honour the same filters.
  const buildParams = (pageOffset: number) => {
    const params = new URLSearchParams({ limit: String(limit), offset: String(pageOffset) });
    actions.forEach((a) => params.append("action", a));
    userIds.forEach((u) => params.append("user_id", u));
    if (debouncedQ.trim()) params.set("q", debouncedQ.trim());
    actionsLabelled(debouncedQ).forEach((a) => params.append("q_action", a));
    const hrs = RANGES.find((r) => r.value === range)?.hours;
    if (hrs != null) params.set("since", new Date(Date.now() - hrs * 3600_000).toISOString());
    return params;
  };

  useEffect(() => {
    // A slower answer to an older filter must not overwrite the current one.
    let current = true;
    const key = viewKey(offset, actions, userIds, range, debouncedQ);
    setLoading(true);
    api
      .get<AuditRow[]>(`/api/audit?${buildParams(offset)}`)
      .then((page) => {
        if (!current) return;
        setLogs(page);
        lastView = { userId: user.id, key, logs: page, stats: lastView?.userId === user.id ? lastView.stats : null };
      })
      .catch(() => undefined)
      .finally(() => current && setLoading(false));
    return () => {
      current = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [offset, actions, userIds, range, debouncedQ]);

  const sortedDirectory = useMemo(
    () => [...directory].sort((a, b) => (a.display_name || a.email).localeCompare(b.display_name || b.email, "it")),
    [directory],
  );

  const filtersActive =
    debouncedQ.trim() !== "" || actions.length > 0 || userIds.length > 0 || range !== "all";

  const resetFilters = () => {
    setQuery("");
    setDebouncedQ("");
    setActions([]);
    setUserIds([]);
    setRange("all");
    setOffset(0);
  };

  const toRow = (l: AuditRow) =>
    [
      absTime(l.created_at),
      actionLabel(l.action),
      (l.user_id != null && nameOf(l.user_id)) || "",
      (l.user_id != null && emailOf(l.user_id)) || "",
      targetText(l),
      l.details ?? "",
      l.ip ?? "",
    ]
      .map((c) => csvCell(String(c)))
      .join(",");

  // Export EVERY row that matches the current filters, not just the page on
  // screen: page through the API (capped) and assemble the CSV from all of it.
  const exportCsv = async () => {
    setExporting(true);
    try {
      const CAP = 10000;
      const all: AuditRow[] = [];
      for (let off = 0; off < CAP; off += limit) {
        const page = await api.get<AuditRow[]>(`/api/audit?${buildParams(off)}`);
        all.push(...page);
        if (page.length < limit) break;
      }
      const header = ["Quando", "Azione", "Utente", "Email", "Destinatario", "Dettagli", "IP"];
      const csv = [header.map(csvCell).join(","), ...all.map(toRow)].join("\r\n");
      // BOM so Excel reads UTF-8; the file is built entirely in the browser.
      const blob = new Blob(["﻿" + csv], { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `audit-${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Esportati ${all.length} eventi.`);
    } catch {
      toast.error("Errore durante l'export.");
    } finally {
      setExporting(false);
    }
  };

  if (user.role !== "admin") {
    return <p className="py-10 text-center text-sm text-slate-400">Sezione riservata agli amministratori.</p>;
  }

  const userCell = (uid: number | null) => {
    if (uid == null) return <span className="text-slate-400">-</span>;
    const nm = nameOf(uid) ?? `#${uid}`;
    const em = emailOf(uid);
    return (
      <>
        <span className="block">{nm}</span>
        {em && em !== nm && <span className="block text-slate-400">{em}</span>}
      </>
    );
  };

  return (
    <div>
      <div className="mb-4 flex items-center justify-between gap-2">
        <h1 className="text-xl font-bold">Audit log</h1>
        <button
          className="btn-secondary !min-h-[40px]"
          onClick={exportCsv}
          disabled={logs.length === 0 || exporting}
          title="Esporta in CSV tutti gli eventi filtrati"
        >
          <Download size={17} />{" "}
          <span className="hidden sm:inline">{exporting ? "Esporto…" : "Esporta CSV"}</span>
        </button>
      </div>

      {/* Rolling 24h counts, computed server-side over the whole history. */}
      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatTile label="Eventi (24h)" value={stats?.total ?? 0} />
        <StatTile label="Accessi (24h)" value={stats?.logins ?? 0} tone="emerald" />
        <StatTile label="Modifiche vault (24h)" value={stats?.vault_changes ?? 0} />
        <StatTile label="Export (24h)" value={stats?.exports ?? 0} tone="amber" />
      </div>

      {/* Search + filters. Each control resets paging to the first page. */}
      <div className="mb-3 flex flex-col gap-2 lg:flex-row lg:items-center">
        <div className="relative flex-1">
          <Search size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            className="input !min-h-[40px] !pl-9"
            placeholder="Cerca azione, utente, dettagli o IP…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <MultiSelect
            label="Azione"
            options={ACTIONS.map((a) => ({ value: a.value, label: a.label, sublabel: a.value }))}
            selected={actions}
            onChange={(v) => {
              setActions(v);
              setOffset(0);
            }}
          />
          <MultiSelect
            label="Utente"
            options={sortedDirectory.map((u) => ({
              value: String(u.id),
              label: u.display_name || u.email,
              sublabel: u.email,
            }))}
            selected={userIds}
            onChange={(v) => {
              setUserIds(v);
              setOffset(0);
            }}
          />
          <select
            className="input !min-h-[40px]"
            value={range}
            onChange={(e) => {
              setRange(e.target.value);
              setOffset(0);
            }}
            aria-label="Intervallo temporale"
          >
            {RANGES.map((r) => (
              <option key={r.value} value={r.value}>
                {r.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Desktop: table. Mobile: stacked cards (below). */}
      <div className="card hidden overflow-x-auto sm:block">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 text-xs uppercase text-slate-400 dark:border-slate-700">
            <tr>
              <th className="px-3 py-2.5">Quando</th>
              <th className="px-3 py-2.5">Azione</th>
              <th className="px-3 py-2.5">Utente</th>
              <th className="px-3 py-2.5">Destinatario</th>
              <th className="hidden px-3 py-2.5 md:table-cell">Dettagli</th>
              <th className="hidden px-3 py-2.5 lg:table-cell">IP</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {logs.map((l) => (
              <tr key={l.id}>
                <td className="whitespace-nowrap px-3 py-2 text-xs text-slate-400" title={absTime(l.created_at)}>
                  {relTime(l.created_at)}
                </td>
                <td className="px-3 py-2">
                  <ActionBadge action={l.action} />
                </td>
                <td className="px-3 py-2 text-xs">{userCell(l.user_id)}</td>
                <td className="max-w-[220px] break-words px-3 py-2 text-xs">
                  {targetText(l) || <span className="text-slate-400">-</span>}
                </td>
                <td className="hidden max-w-[320px] truncate px-3 py-2 text-xs text-slate-400 md:table-cell">
                  {l.details}
                </td>
                <td className="hidden px-3 py-2 text-xs text-slate-400 lg:table-cell">{l.ip}</td>
              </tr>
            ))}
            {!loading && logs.length === 0 && (
              <tr>
                <td colSpan={6} className="px-3 py-10 text-center text-sm text-slate-400">
                  {filtersActive ? "Nessun evento per questi filtri." : "Nessun evento."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Mobile: one card per event. */}
      <div className="space-y-2 sm:hidden">
        {logs.map((l) => (
          <div key={l.id} className="card p-3">
            <div className="flex items-center justify-between gap-2">
              <ActionBadge action={l.action} />
              <span className="shrink-0 text-xs text-slate-400" title={absTime(l.created_at)}>
                {relTime(l.created_at)}
              </span>
            </div>
            <div className="mt-2 text-sm">{userCell(l.user_id)}</div>
            {targetText(l) && <p className="mt-1 break-words text-xs">Su: {targetText(l)}</p>}
            {l.details && <p className="mt-1 break-words text-xs text-slate-400">{l.details}</p>}
            {l.ip && <p className="mt-0.5 text-xs text-slate-400/70">IP {l.ip}</p>}
          </div>
        ))}
        {!loading && logs.length === 0 && (
          <div className="card px-3 py-10 text-center text-sm text-slate-400">
            {filtersActive ? "Nessun evento per questi filtri." : "Nessun evento."}
          </div>
        )}
      </div>

      {filtersActive && logs.length === 0 && !loading && (
        <div className="mt-3 text-center">
          <button className="btn-ghost mx-auto" onClick={resetFilters}>
            <ScrollText size={16} /> Azzera filtri
          </button>
        </div>
      )}

      <div className="mt-3 flex justify-between">
        <button
          className="btn-secondary"
          disabled={offset === 0}
          onClick={() => setOffset(Math.max(0, offset - limit))}
        >
          ← Più recenti
        </button>
        <button
          className="btn-secondary"
          disabled={logs.length < limit}
          onClick={() => setOffset(offset + limit)}
        >
          Più vecchi →
        </button>
      </div>
    </div>
  );
}
