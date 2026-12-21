import { useEffect, useMemo, useState } from "react";
import { Folder, FolderLock, RefreshCw, Search, Users } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { User } from "../api/types";
import { useVaultStore } from "../store/vaultStore";

type FolderAccess = {
  item_id: number;
  permission: "read" | "write";
  owner: boolean;
  admin: boolean;
  direct: boolean;
  group_ids: number[];
};

type UserAccess = {
  user_id: number;
  role: string;
  groups: { id: number; name: string }[];
  folders: FolderAccess[];
};

type Filter = "with" | "without" | "all";

const fullPath = (r: { path: string; name: string }) => (r.path ? `${r.path} / ${r.name}` : r.name);

type Row = {
  id: number;
  name: string;
  path: string;
  access: FolderAccess | undefined;
};

/**
 * Every folder the admin can see, each marked with whether `user` can open it
 * and why. The server only says "folder #12: write, via group 3" — names are
 * ciphertext — so the titles come from the admin's own decrypted vault.
 * Hidden folders the admin can't open are never sent, so they can't show up
 * here as "no access" either.
 */
export default function UserAccessPanel({ user }: { user: User }) {
  const items = useVaultStore((s) => s.items);
  const metas = useVaultStore((s) => s.metas);
  const [data, setData] = useState<UserAccess | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Filter>("with");
  const [query, setQuery] = useState("");

  const load = () => {
    setError("");
    setData(null);
    api
      .get<UserAccess>(`/api/users/${user.id}/access`)
      .then(setData)
      .catch((e) => setError(e instanceof ApiError ? e.message : "Impossibile caricare gli accessi."));
  };
  useEffect(load, [user.id]);

  const rows = useMemo<Row[]>(() => {
    if (!data) return [];
    const byId = new Map(items.map((i) => [i.id, i]));
    const access = new Map(data.folders.map((f) => [f.item_id, f]));
    const title = (id: number) => metas[id]?.title?.trim() || "Cartella senza nome";
    // "Clienti / ACME" for a folder two levels down. The walk stops on a
    // parent we can't see, and on a cycle should the tree ever be corrupted.
    const pathOf = (id: number) => {
      const parts: string[] = [];
      const seen = new Set([id]);
      let parent = byId.get(id)?.parent_id ?? null;
      while (parent !== null && !seen.has(parent) && byId.has(parent)) {
        seen.add(parent);
        parts.unshift(title(parent));
        parent = byId.get(parent)!.parent_id;
      }
      return parts.join(" / ");
    };
    return items
      .filter((i) => i.item_type === "folder")
      .map((i) => ({ id: i.id, name: title(i.id), path: pathOf(i.id), access: access.get(i.id) }))
      // By full path, so a subfolder sits right under its parent.
      .sort((a, b) =>
        fullPath(a).localeCompare(fullPath(b), "it", { sensitivity: "base", numeric: true })
      );
  }, [data, items, metas]);

  const withCount = rows.filter((r) => r.access).length;
  const withoutCount = rows.length - withCount;

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter((r) => {
      if (filter === "with" && !r.access) return false;
      if (filter === "without" && r.access) return false;
      return !q || r.name.toLowerCase().includes(q) || r.path.toLowerCase().includes(q);
    });
  }, [rows, filter, query]);

  const groupName = (id: number) => data?.groups.find((g) => g.id === id)?.name ?? `#${id}`;

  if (error) {
    return (
      <div className="rounded-lg border border-red-200 p-4 text-sm dark:border-red-900/50">
        <p className="text-red-600 dark:text-red-400">{error}</p>
        <button type="button" className="btn-secondary mt-3" onClick={load}>
          <RefreshCw size={16} /> Riprova
        </button>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="flex justify-center py-10">
        <div className="h-6 w-6 animate-spin rounded-full border-2 border-slate-300 border-t-accent-600" />
      </div>
    );
  }

  const tabs: { key: Filter; label: string; count: number }[] = [
    { key: "with", label: "Con accesso", count: withCount },
    { key: "without", label: "Senza accesso", count: withoutCount },
    { key: "all", label: "Tutte", count: rows.length },
  ];

  return (
    <div className="space-y-3">
      <p className="text-sm text-slate-600 dark:text-slate-300">
        Accede a <strong>{withCount}</strong> {withCount === 1 ? "cartella" : "cartelle"} su {rows.length}.
      </p>

      {data.role === "admin" && (
        <p className="rounded-lg bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-400">
          È admin: legge e modifica tutte le cartelle, tranne quelle nascoste di altri utenti.
        </p>
      )}

      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <Users size={14} className="text-slate-400" />
        {data.groups.length === 0 ? (
          <span className="text-slate-400">Nessun gruppo</span>
        ) : (
          data.groups.map((g) => (
            <span key={g.id} className="rounded-full bg-slate-500/15 px-2 py-0.5 font-medium text-slate-600 dark:text-slate-300">
              {g.name}
            </span>
          ))
        )}
      </div>

      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="flex rounded-lg bg-slate-100 p-1 dark:bg-slate-800" role="tablist">
          {tabs.map((t) => (
            <button
              key={t.key}
              type="button"
              role="tab"
              aria-selected={filter === t.key}
              onClick={() => setFilter(t.key)}
              className={`flex-1 whitespace-nowrap rounded-md px-3 py-1.5 text-sm font-medium sm:flex-none ${
                filter === t.key ? "bg-white shadow dark:bg-slate-700" : "text-slate-500"
              }`}
            >
              {t.label} <span className="text-xs opacity-70">{t.count}</span>
            </button>
          ))}
        </div>
        <div className="relative flex-1">
          <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            className="input !min-h-[40px] !pl-9"
            placeholder="Cerca cartella…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Cerca cartella"
          />
        </div>
      </div>

      <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
        {visible.map((r) => (
          <li key={r.id} className="flex items-start gap-3 px-3 py-2.5">
            {r.access ? (
              <Folder size={18} className="mt-0.5 shrink-0 text-accent-600" />
            ) : (
              <FolderLock size={18} className="mt-0.5 shrink-0 text-slate-400" />
            )}
            <div className="min-w-0 flex-1">
              <p className={`truncate text-sm font-medium ${r.access ? "" : "text-slate-400"}`}>{r.name}</p>
              {r.path && <p className="truncate text-xs text-slate-400">{r.path}</p>}
              {r.access && (
                <div className="mt-1 flex flex-wrap gap-1">
                  {r.access.owner && <Reason>Proprietario</Reason>}
                  {r.access.admin && <Reason>Ruolo admin</Reason>}
                  {r.access.direct && <Reason>Condivisa direttamente</Reason>}
                  {r.access.group_ids.map((gid) => (
                    <Reason key={gid}>Gruppo {groupName(gid)}</Reason>
                  ))}
                </div>
              )}
            </div>
            <PermissionBadge access={r.access} />
          </li>
        ))}
        {visible.length === 0 && (
          <li className="px-3 py-8 text-center text-sm text-slate-400">
            {query.trim()
              ? "Nessuna cartella corrisponde alla ricerca."
              : filter === "with"
                ? "Non ha accesso a nessuna cartella."
                : filter === "without"
                  ? "Ha accesso a tutte le cartelle."
                  : "Non ci sono cartelle."}
          </li>
        )}
      </ul>
    </div>
  );
}

function Reason({ children }: { children: React.ReactNode }) {
  return (
    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-500 dark:bg-slate-800 dark:text-slate-400">
      {children}
    </span>
  );
}

function PermissionBadge({ access }: { access: FolderAccess | undefined }) {
  if (!access) {
    return <span className="shrink-0 rounded-full bg-slate-500/10 px-2 py-0.5 text-xs text-slate-400">Nessun accesso</span>;
  }
  return access.permission === "write" ? (
    <span className="shrink-0 rounded-full bg-emerald-500/15 px-2 py-0.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
      Scrittura
    </span>
  ) : (
    <span className="shrink-0 rounded-full bg-sky-500/15 px-2 py-0.5 text-xs font-medium text-sky-600 dark:text-sky-400">
      Lettura
    </span>
  );
}
