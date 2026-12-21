import { FormEvent, useEffect, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  CalendarDays,
  ChevronRight,
  KeyRound,
  Pencil,
  Plus,
  Search,
  ShieldCheck,
  Smartphone,
  Trash2,
  UserCheck,
  Users,
  UserX,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import type { User } from "../api/types";
import { useAuthStore } from "../store/authStore";
import { useVaultStore } from "../store/vaultStore";
import { isEmailCodeCancel, withEmailCode, type EmailCodePurpose } from "../store/emailCodeStore";
import { toast } from "../store/toastStore";
import { ConfirmDialog, Modal } from "../components/ui";
import RegistrationRequestsPanel from "../components/RegistrationRequestsPanel";
import UserAccessPanel from "../components/UserAccessPanel";

/** Role labels shown in the UI. The stored value stays "technician"; only the
 * word the user reads is "User". */
const roleLabel = (role: string) => (role === "admin" ? "Admin" : "User");

type Confirm = {
  title: string;
  message: string;
  confirmLabel?: string;
  busyLabel?: string;
  danger?: boolean;
  action: () => Promise<void>;
};

/** Short join date, e.g. "12 mar 2025". Server sends UTC without a zone. */
function fmtJoined(iso: string): string {
  const d = new Date(iso.endsWith("Z") ? iso : iso + "Z");
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleDateString("it-IT", { day: "numeric", month: "short", year: "numeric" });
}

function initials(u: User): string {
  const base = (u.display_name || u.email || "?").trim();
  const parts = base.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return base.slice(0, 2).toUpperCase();
}

function StatTile({
  icon: Icon,
  label,
  value,
  tone,
}: {
  icon: typeof Users;
  label: string;
  value: number | string;
  tone?: "emerald" | "amber";
}) {
  const valueColor =
    tone === "emerald"
      ? "text-emerald-600 dark:text-emerald-400"
      : tone === "amber"
        ? "text-amber-600 dark:text-amber-400"
        : "text-slate-900 dark:text-slate-100";
  return (
    <div className="card p-3">
      <div className="flex items-center gap-1.5 text-xs text-slate-400">
        <Icon size={14} className="shrink-0" /> {label}
      </div>
      <div className={`mt-1 text-2xl font-semibold ${valueColor}`}>{value}</div>
    </div>
  );
}

function Badge({ tone, children }: { tone: "admin" | "user" | "amber" | "red"; children: React.ReactNode }) {
  const cls = {
    admin: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
    user: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
    amber: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
    red: "bg-red-500/15 text-red-600 dark:text-red-400",
  }[tone];
  return <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${cls}`}>{children}</span>;
}

/** The role / state badges, shared by the list row and the detail header. */
function UserBadges({ u }: { u: User }) {
  return (
    <>
      {u.mfa_enabled && (
        <span title="MFA attiva" className="text-slate-400">
          <Smartphone size={14} />
        </span>
      )}
      <Badge tone={u.role === "admin" ? "admin" : "user"}>{roleLabel(u.role)}</Badge>
      {!u.is_active && <Badge tone="red">disattivato</Badge>}
      {u.is_active && !u.enrolled && <Badge tone="amber">non enrollato</Badge>}
      {u.needs_reenroll && <Badge tone="amber">re-enroll</Badge>}
    </>
  );
}

function Avatar({ u, size = "md" }: { u: User; size?: "md" | "lg" }) {
  return (
    <span
      className={`flex shrink-0 items-center justify-center rounded-full bg-slate-100 font-medium text-slate-500 dark:bg-slate-800 dark:text-slate-300 ${
        size === "lg" ? "h-12 w-12 text-base" : "h-10 w-10 text-sm"
      }`}
      aria-hidden
    >
      {initials(u)}
    </span>
  );
}

/** The whole row is the button: it opens the user's detail, where the actions
 * and the folder access live. */
function UserRow({ u, onOpen }: { u: User; onOpen: (u: User) => void }) {
  const name = u.display_name || u.email;
  return (
    <button
      type="button"
      onClick={() => onOpen(u)}
      className="flex w-full items-center gap-3 p-4 text-left transition-colors hover:bg-slate-50 focus-visible:bg-slate-50 dark:hover:bg-slate-800/50 dark:focus-visible:bg-slate-800/50"
      aria-label={`Apri ${name}`}
    >
      <Avatar u={u} />

      <div className="min-w-0 flex-1">
        <p className="flex items-center gap-1.5 truncate text-sm font-medium">
          {name}
          {u.is_superadmin && (
            <span title="Super-admin (protetto)">
              <ShieldCheck size={15} className="text-emerald-500" />
            </span>
          )}
        </p>
        <p className="truncate text-xs text-slate-400">{u.email}</p>
        <p className="mt-0.5 flex items-center gap-1 text-[11px] text-slate-400/80">
          <CalendarDays size={11} className="shrink-0" /> iscritto {fmtJoined(u.created_at)}
        </p>
        {/* Mobile: badges sit UNDER the email, never over it. */}
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5 sm:hidden">
          <UserBadges u={u} />
        </div>
      </div>

      {/* Desktop: badges on the right, vertically centred. */}
      <div className="hidden items-center gap-1.5 sm:flex">
        <UserBadges u={u} />
      </div>

      <ChevronRight size={18} className="shrink-0 text-slate-400" />
    </button>
  );
}

/** One action in the detail dialog: icon + label, two per row on a phone. */
function ActionButton({
  icon: Icon,
  label,
  danger,
  onClick,
}: {
  icon: typeof Pencil;
  label: string;
  danger?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`btn-secondary w-full justify-start !px-3 sm:w-auto sm:!px-4 ${danger ? "!text-red-600 dark:!text-red-400" : ""}`}
    >
      <Icon size={16} className="shrink-0" />
      {label}
    </button>
  );
}

/**
 * A user at a glance: who they are, what can be done to them, and which
 * folders they can open. Picking an action closes this dialog first, so the
 * confirmation that follows is the only dialog on screen.
 */
function UserDetailDialog({
  u,
  onClose,
  onEdit,
  onRole,
  onReset,
  onSuper,
  onToggleActive,
  onDelete,
}: {
  u: User;
  onClose: () => void;
  onEdit: (u: User) => void;
  onRole: (u: User) => void;
  onReset: (u: User) => void;
  onSuper: (u: User) => void;
  onToggleActive: (u: User) => void;
  onDelete: (u: User) => void;
}) {
  const name = u.display_name || u.email;
  const canManage = !u.is_superadmin;
  const run = (fn: (u: User) => void) => () => {
    onClose();
    fn(u);
  };

  return (
    <Modal title={name} onClose={onClose} wide>
      <div className="space-y-5">
        <div className="flex items-center gap-3">
          <Avatar u={u} size="lg" />
          <div className="min-w-0 flex-1">
            <p className="flex items-center gap-1.5 truncate text-sm font-medium">
              {u.email}
              {u.is_superadmin && (
                <span title="Super-admin (protetto)">
                  <ShieldCheck size={15} className="text-emerald-500" />
                </span>
              )}
            </p>
            <p className="mt-0.5 flex items-center gap-1 text-xs text-slate-400">
              <CalendarDays size={12} className="shrink-0" /> iscritto {fmtJoined(u.created_at)}
            </p>
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              <UserBadges u={u} />
            </div>
          </div>
        </div>

        <section>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">Azioni</h3>
          <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap">
            <ActionButton icon={Pencil} label="Modifica info" onClick={run(onEdit)} />
            <ActionButton icon={KeyRound} label="Reset password" onClick={run(onReset)} />
            {canManage && (
              <ActionButton
                icon={u.role === "admin" ? ArrowDown : ArrowUp}
                label={u.role === "admin" ? "Rendi User" : "Rendi Admin"}
                onClick={run(onRole)}
              />
            )}
            {canManage && u.role === "admin" && u.is_active && (
              <ActionButton icon={ShieldCheck} label="Rendi super-admin" onClick={run(onSuper)} />
            )}
            {canManage && (
              <ActionButton
                icon={u.is_active ? UserX : UserCheck}
                label={u.is_active ? "Disattiva account" : "Riattiva account"}
                onClick={run(onToggleActive)}
              />
            )}
            {canManage && <ActionButton icon={Trash2} label="Elimina utente" danger onClick={run(onDelete)} />}
          </div>
          {!canManage && (
            <p className="mt-2 text-xs text-slate-400">
              Il super-admin è protetto: non si può declassare, disattivare o eliminare.
            </p>
          )}
        </section>

        <section>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">Cartelle</h3>
          <UserAccessPanel user={u} />
        </section>
      </div>
    </Modal>
  );
}

export default function UsersPage() {
  const me = useAuthStore((s) => s.user)!;
  // The vault load already fetched this very list for the sharing picker, so
  // start from it: the page paints its real numbers on the first frame and the
  // request below only has to catch up on anything changed since.
  const [users, setUsers] = useState<User[]>(() => useVaultStore.getState().users);
  const [loaded, setLoaded] = useState(() => useVaultStore.getState().users.length > 0);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [confirm, setConfirm] = useState<Confirm | null>(null);
  const [editUser, setEditUser] = useState<User | null>(null);
  // By id, not by object: the list reloads after every action, and the dialog
  // must show the fresh row rather than the one captured when it was opened.
  const [detailId, setDetailId] = useState<number | null>(null);
  const detailUser = users.find((u) => u.id === detailId) ?? null;
  const loadAll = useVaultStore((s) => s.loadAll);

  const [query, setQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState<"all" | "admin" | "technician">("all");
  const [statusFilter, setStatusFilter] = useState<"all" | "active" | "inactive" | "pending">("all");
  const [sortField, setSortField] = useState<"name" | "recent">("name");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

  const reload = () =>
    api
      .get<User[]>("/api/users")
      .then((list) => {
        setUsers(list);
        setLoaded(true);
      })
      .catch(() => setLoaded(true));
  useEffect(() => {
    reload();
  }, []);

  const stats = useMemo(
    () => ({
      total: users.length,
      admins: users.filter((u) => u.role === "admin").length,
      pending: users.filter((u) => u.is_active && !u.enrolled).length,
      mfa: users.filter((u) => u.mfa_enabled).length,
    }),
    [users],
  );

  // Search, role/status filters and sort all run in memory over the loaded list:
  // the user set is small and already fetched, so no extra round-trips.
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const r = users.filter((u) => {
      if (q && !(u.display_name || "").toLowerCase().includes(q) && !u.email.toLowerCase().includes(q))
        return false;
      if (roleFilter !== "all" && u.role !== roleFilter) return false;
      if (statusFilter === "active" && !u.is_active) return false;
      if (statusFilter === "inactive" && u.is_active) return false;
      if (statusFilter === "pending" && !(u.is_active && !u.enrolled)) return false;
      return true;
    });
    // Compare ascending by the chosen field, then flip for descending. For
    // "recent" ascending means oldest-first; descending, newest-first.
    return [...r].sort((a, b) => {
      const cmp =
        sortField === "recent"
          ? new Date(a.created_at).getTime() - new Date(b.created_at).getTime()
          : (a.display_name || a.email).localeCompare(b.display_name || b.email, "it");
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [users, query, roleFilter, statusFilter, sortField, sortDir]);

  const filtersActive = query.trim() !== "" || roleFilter !== "all" || statusFilter !== "all";

  if (me.role !== "admin") {
    return <p className="py-10 text-center text-sm text-slate-400">Sezione riservata agli amministratori.</p>;
  }

  const patch = async (u: User, body: Record<string, unknown>, okMsg: string) => {
    try {
      await api.patch(`/api/users/${u.id}`, body);
      toast.success(okMsg);
      reload();
      // Promoting to admin: share everything to them now. This client holds the
      // keys, so its reconcile + fulfill (run by loadAll) covers the new admin.
      if (body.role === "admin") loadAll().catch(() => undefined);
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : "Errore.");
    }
  };

  const name = (u: User) => u.display_name || u.email;

  // Actions the server confirms with a code from the acting admin's own
  // mailbox (backend verification.py): a stolen admin password is not enough.
  // Cancelling the code closes quietly; any other failure becomes a toast.
  const confirmed = async (
    purpose: EmailCodePurpose,
    u: User,
    action: string,
    run: (code: string) => Promise<void>
  ) => {
    try {
      await withEmailCode({ purpose, targetUserId: u.id, action, run });
    } catch (e) {
      if (!isEmailCodeCancel(e)) toast.error(e instanceof ApiError ? e.message : "Errore.");
    }
  };

  // Every action is confirmed before it runs. Titles are short (the email lives
  // in the message) so they never wrap into three lines on a phone.
  const askRole = (u: User) => {
    const toAdmin = u.role !== "admin";
    setConfirm({
      title: toAdmin ? "Promuovere ad Admin?" : "Rendere User?",
      message: toAdmin
        ? `${name(u)} (${u.email}) avrà accesso in lettura e scrittura a TUTTO il vault.`
        : `${name(u)} (${u.email}) perderà l'accesso da amministratore.`,
      confirmLabel: toAdmin ? "Promuovi ad Admin" : "Rendi User",
      busyLabel: "Aggiorno…",
      action: () =>
        toAdmin
          ? confirmed("admin_role", u, `la promozione ad Admin di ${u.email}`, async (code) => {
              await api.patch(`/api/users/${u.id}`, { role: "admin", email_code: code });
              toast.success("Ruolo aggiornato.");
              reload();
              // Share everything to the new admin now: this client holds the keys.
              loadAll().catch(() => undefined);
            })
          : patch(u, { role: "technician" }, "Ruolo aggiornato."),
    });
  };

  const askReset = (u: User) =>
    setConfirm({
      title: "Reset password?",
      message: `A ${u.email} arriverà via email un link monouso per scegliere una nuova password; le sue sessioni aperte verranno chiuse. Al primo accesso l'utente ritrova il vault con il proprio codice di recupero; senza codice, gli elementi accessibili solo a lui andranno persi.`,
      confirmLabel: "Reset",
      busyLabel: "Invio l'email…",
      action: async () => {
        try {
          await api.post(`/api/users/${u.id}/reset-password`, {});
          toast.success(`Email di reset inviata a ${u.email}.`);
        } catch (e) {
          toast.error(e instanceof ApiError ? e.message : "Errore.");
        }
      },
    });

  const askSuper = (u: User) =>
    setConfirm({
      title: "Rendere super-admin?",
      message: `${name(u)} diventa super-admin; il super-admin attuale perde il ruolo (ce n'è sempre uno solo). Il super-admin è l'unico che può bonificare le condivisioni sugli elementi nascosti, ed è protetto da eliminazione, declassamento e disattivazione.`,
      confirmLabel: "Rendi super-admin",
      busyLabel: "Trasferimento…",
      action: () =>
        confirmed("superadmin", u, `il passaggio del ruolo di super-admin a ${u.email}`, async (code) => {
          await api.post(`/api/users/${u.id}/superadmin`, { email_code: code });
          toast.success("Super-admin trasferito.");
          reload();
        }),
    });

  const askToggleActive = (u: User) =>
    setConfirm({
      title: u.is_active ? "Disattivare l'account?" : "Riattivare l'account?",
      message: u.is_active
        ? `${name(u)} (${u.email}) non potrà più accedere finché non lo riattivi.`
        : `${name(u)} (${u.email}) potrà di nuovo accedere.`,
      confirmLabel: u.is_active ? "Disattiva" : "Riattiva",
      busyLabel: u.is_active ? "Disattivo…" : "Riattivo…",
      danger: u.is_active,
      action: () =>
        u.is_active
          ? patch(u, { is_active: false }, "Utente disattivato.")
          : patch(u, { is_active: true }, "Utente riattivato."),
    });

  const askDelete = (u: User) =>
    setConfirm({
      title: "Eliminare l'utente?",
      message: `${name(u)} (${u.email}) verrà eliminato e i suoi item passeranno in proprietà a te. L'operazione non è reversibile.`,
      confirmLabel: "Elimina",
      busyLabel: "Elimino…",
      danger: true,
      // This dialog is the whole confirmation: no email code for a deletion.
      action: async () => {
        try {
          await api.delete(`/api/users/${u.id}`);
          toast.success("Utente eliminato.");
          reload();
        } catch (e) {
          toast.error(e instanceof ApiError ? e.message : "Errore.");
        }
      },
    });

  return (
    <div>
      <div className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-bold">Utenti</h1>
        <button className="btn-primary" onClick={() => setInviteOpen(true)}>
          <Plus size={18} /> Invita
        </button>
      </div>

      {me.role === "admin" && <RegistrationRequestsPanel onApproved={reload} />}

      {/* At-a-glance counts, all derived from the loaded list. */}
      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatTile icon={Users} label="Totale utenti" value={stats.total} />
        <StatTile icon={ShieldCheck} label="Admin" value={stats.admins} tone="emerald" />
        <StatTile icon={UserX} label="Non enrollati" value={stats.pending} tone="amber" />
        <StatTile icon={Smartphone} label="MFA attiva" value={`${stats.mfa} / ${stats.total}`} />
      </div>

      {/* Search + filters + sort. */}
      <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            className="input !min-h-[40px] !pl-9"
            placeholder="Cerca nome o email…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <select
          className="input !min-h-[40px] w-full sm:w-auto"
          value={roleFilter}
          onChange={(e) => setRoleFilter(e.target.value as typeof roleFilter)}
          aria-label="Filtra per ruolo"
        >
          <option value="all">Ruolo: tutti</option>
          <option value="admin">Admin</option>
          <option value="technician">User</option>
        </select>
        <select
          className="input !min-h-[40px] w-full sm:w-auto"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}
          aria-label="Filtra per stato"
        >
          <option value="all">Stato: tutti</option>
          <option value="active">Attivi</option>
          <option value="inactive">Disattivati</option>
          <option value="pending">Non enrollati</option>
        </select>
        <div className="flex gap-2">
          <select
            className="input !min-h-[40px] w-full sm:w-auto"
            value={sortField}
            onChange={(e) => setSortField(e.target.value as typeof sortField)}
            aria-label="Ordina per"
          >
            <option value="name">Ordina: nome</option>
            <option value="recent">Ordina: data</option>
          </select>
          <button
            type="button"
            className="btn-secondary !min-h-[40px] !min-w-[40px] shrink-0 !px-0"
            onClick={() => setSortDir((d) => (d === "asc" ? "desc" : "asc"))}
            aria-label={sortDir === "asc" ? "Ordine crescente" : "Ordine decrescente"}
            title={
              sortField === "name"
                ? sortDir === "asc"
                  ? "A → Z"
                  : "Z → A"
                : sortDir === "asc"
                  ? "Meno recenti prima"
                  : "Più recenti prima"
            }
          >
            {sortDir === "asc" ? <ArrowUp size={17} /> : <ArrowDown size={17} />}
          </button>
        </div>
      </div>

      <div className="card divide-y divide-slate-100 dark:divide-slate-800">
        {filtered.map((u) => (
          <UserRow key={u.id} u={u} onOpen={(x) => setDetailId(x.id)} />
        ))}
        {filtered.length === 0 && !loaded && (
          <div className="flex justify-center px-4 py-12">
            <div className="h-6 w-6 animate-spin rounded-full border-2 border-slate-300 border-t-accent-600" />
          </div>
        )}
        {filtered.length === 0 && loaded && (
          <div className="px-4 py-12 text-center">
            <p className="text-sm text-slate-500 dark:text-slate-400">
              {filtersActive ? "Nessun utente corrisponde ai filtri." : "Nessun utente."}
            </p>
            {filtersActive && (
              <button
                className="btn-ghost mx-auto mt-2"
                onClick={() => {
                  setQuery("");
                  setRoleFilter("all");
                  setStatusFilter("all");
                }}
              >
                Azzera filtri
              </button>
            )}
          </div>
        )}
      </div>

      {detailUser && (
        <UserDetailDialog
          u={detailUser}
          onClose={() => setDetailId(null)}
          onEdit={setEditUser}
          onRole={askRole}
          onReset={askReset}
          onSuper={askSuper}
          onToggleActive={askToggleActive}
          onDelete={askDelete}
        />
      )}

      {inviteOpen && (
        <InviteDialog
          onClose={() => {
            setInviteOpen(false);
            reload();
          }}
        />
      )}

      {editUser && (
        <EditUserDialog
          user={editUser}
          onSaved={() => {
            setEditUser(null);
            reload();
          }}
          onClose={() => setEditUser(null)}
        />
      )}

      {confirm && (
        <ConfirmDialog
          title={confirm.title}
          message={confirm.message}
          confirmLabel={confirm.confirmLabel}
          busyLabel={confirm.busyLabel}
          danger={confirm.danger}
          onConfirm={confirm.action}
          onClose={() => setConfirm(null)}
        />
      )}

    </div>
  );
}

/** Admin edits another user's personal info (display name). */
function EditUserDialog({ user, onSaved, onClose }: { user: User; onSaved: () => void; onClose: () => void }) {
  const [displayName, setDisplayName] = useState(user.display_name ?? "");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.patch(`/api/users/${user.id}`, { display_name: displayName });
      toast.success("Informazioni aggiornate.");
      onSaved();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Errore.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={`Modifica: ${user.email}`} onClose={onClose} busy={busy}>
      <form onSubmit={submit} className="space-y-4">
        <div>
          <label className="label">Nome visualizzato</label>
          <input className="input" required value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </div>
        <div>
          <label className="label">Email</label>
          <input className="input" value={user.email} disabled />
        </div>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Annulla
          </button>
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "..." : "Salva"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function InviteDialog({ onClose }: { onClose: () => void }) {
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState<"technician" | "admin">("technician");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const invite = (code?: string) =>
        api.post("/api/users", {
          email,
          display_name: displayName,
          role,
          ...(code ? { email_code: code } : {}),
        });
      // Inviting straight to admin is confirmed like a promotion.
      if (role === "admin") {
        await withEmailCode({
          purpose: "admin_invite",
          targetEmail: email,
          action: `l'invito di ${email} come Admin`,
          run: invite,
        });
      } else {
        await invite();
      }
      toast.success("Invito inviato via email.");
      onClose();
    } catch (err) {
      if (!isEmailCodeCancel(err)) setError(err instanceof ApiError ? err.message : "Errore.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="Invita utente" onClose={onClose} busy={busy}>
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-slate-500">
          L'utente riceverà un'email con un link per impostare la propria password. Il link scade
          dopo 48 ore.
        </p>
        <div>
          <label className="label">Email *</label>
          <input type="email" className="input" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
        <div>
          <label className="label">Nome</label>
          <input className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </div>
        <div>
          <label className="label">Ruolo</label>
          <select className="input" value={role} onChange={(e) => setRole(e.target.value as "technician" | "admin")}>
            <option value="technician">User</option>
            <option value="admin">Admin (accesso a tutto il vault)</option>
          </select>
        </div>
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Annulla
          </button>
          <button type="submit" className="btn-primary" disabled={busy}>
            {busy ? "Invio..." : "Invita"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
