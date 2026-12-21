import { useMemo, useState } from "react";
import { ChevronRight, Folder, Home, Search } from "lucide-react";
import { Modal } from "../ui";
import { useFolderTree, type FolderNode } from "./FolderTree";
import { useVaultStore } from "../../store/vaultStore";
import { useOfflineStore } from "../../store/offlineStore";
import {
  ROOT_FOLDER_ID,
  contentByFolder,
  coveredByAncestor,
  selectedContentBytes,
  totalContentBytes,
} from "../../offline/selection";
import { formatBytes } from "../../utils/files";

/**
 * Pick the folders the offline copy keeps bodies for.
 *
 * Ticking a folder takes everything under it, so its children show as included
 * and locked rather than unticked — otherwise a subfolder reads as excluded
 * when it is not. Saving is blocked while the selection is over budget: the
 * point of choosing is to know what you get, and a selection the sync would
 * quietly trim halfway is the behaviour this dialog exists to replace.
 */
export default function OfflineFoldersDialog({
  onClose,
  onSaved,
}: {
  onClose: () => void;
  /** Fired only when the selection was actually saved, so the caller can
   * re-sync; dismissing the dialog leaves the cache alone. */
  onSaved?: () => void;
}) {
  const { items, metas } = useVaultStore();
  const folders = useOfflineStore((s) => s.folders);
  const budget = useOfflineStore((s) => s.budgetBytes);
  const setFolders = useOfflineStore((s) => s.setFolders);

  const { roots, flat } = useFolderTree(items, metas, undefined, { includeReadOnly: true });
  const sizes = useMemo(() => contentByFolder(items), [items]);
  const total = useMemo(() => totalContentBytes(items), [items]);

  // No selection yet means everything is currently eligible, so open with
  // everything ticked and let the user take things away.
  const [picked, setPicked] = useState<Set<number>>(() => {
    if (folders) return new Set(folders);
    return new Set([ROOT_FOLDER_ID, ...roots.map((r) => r.id)]);
  });
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState<Set<number>>(new Set());

  const selection = useMemo(() => [...picked], [picked]);
  const covered = useMemo(() => coveredByAncestor(items, selection), [items, selection]);
  const selectedBytes = useMemo(() => selectedContentBytes(items, selection), [items, selection]);

  const overBudget = selectedBytes > budget;
  const nothingPicked = picked.size === 0;
  const everything = useMemo(() => {
    const all = new Set([ROOT_FOLDER_ID, ...roots.map((r) => r.id)]);
    return all.size === picked.size && [...all].every((id) => picked.has(id));
  }, [roots, picked]);

  const toggleIn = (setter: typeof setPicked) => (id: number) =>
    setter((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });
  const toggle = toggleIn(setPicked);
  const toggleOpen = toggleIn(setExpanded);

  const save = () => {
    // Everything ticked is the same as no restriction — and storing it as such
    // means a folder added later is included instead of quietly left out.
    setFolders(everything ? null : selection);
    onSaved?.();
    onClose();
  };

  const q = query.trim().toLowerCase();
  const matches = q ? flat.filter((n) => n.path.toLowerCase().includes(q)) : [];

  const checkbox = (id: number, isCovered: boolean) => (
    <input
      type="checkbox"
      className="h-4 w-4 shrink-0 accent-accent-600"
      checked={isCovered || picked.has(id)}
      disabled={isCovered}
      onChange={() => toggle(id)}
      title={isCovered ? "Incluso dalla cartella superiore" : undefined}
    />
  );

  const sizeLabel = (id: number) => {
    const bytes = sizes.get(id) ?? 0;
    return (
      <span className="shrink-0 text-xs tabular-nums text-slate-400">
        {bytes > 0 ? formatBytes(bytes) : "—"}
      </span>
    );
  };

  const renderRow = (n: FolderNode) => {
    const open = expanded.has(n.id);
    const hasKids = n.children.length > 0;
    const isCovered = covered.has(n.id);
    return (
      <li key={n.id}>
        <div className="flex items-center gap-2 pr-3 text-sm hover:bg-slate-50 dark:hover:bg-slate-800">
          {Array.from({ length: n.depth }).map((_, d) => (
            <span
              key={d}
              aria-hidden
              className="h-9 w-4 shrink-0 border-l border-slate-200 dark:border-slate-700"
            />
          ))}
          {hasKids ? (
            <button
              type="button"
              onClick={() => toggleOpen(n.id)}
              aria-expanded={open}
              aria-label={open ? `Comprimi ${n.name}` : `Espandi ${n.name}`}
              className="flex w-7 shrink-0 items-center justify-center text-slate-400 hover:text-accent-600"
            >
              <ChevronRight
                size={15}
                className={`transition-transform duration-150 ${open ? "rotate-90" : ""}`}
              />
            </button>
          ) : (
            <span aria-hidden className="w-7 shrink-0" />
          )}
          <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 py-2">
            {checkbox(n.id, isCovered)}
            <Folder size={15} className="shrink-0 text-amber-500" />
            <span className={`truncate ${n.depth === 0 ? "font-semibold" : ""}`}>{n.name}</span>
          </label>
          {sizeLabel(n.id)}
        </div>
        {hasKids && open && <ul>{n.children.map(renderRow)}</ul>}
      </li>
    );
  };

  return (
    <Modal title="Cartelle da tenere offline" onClose={onClose} wide>
      <p className="text-sm text-slate-600 dark:text-slate-300">
        L&apos;elenco completo del vault resta consultabile offline. La scelta riguarda solo i{" "}
        <strong>contenuti</strong> — testo delle note e file allegati — che occupano spazio sul
        dispositivo.
      </p>
      <p className="mt-1 text-xs text-slate-400">
        Il vault contiene {formatBytes(total)} di contenuti; questo dispositivo può tenerne {formatBytes(budget)}. Selezionando una cartella si include tutto ciò che contiene.
      </p>

      <div
        className={`mt-3 flex items-center justify-between rounded-lg px-3 py-2 text-sm ${
          overBudget
            ? "bg-red-50 text-red-700 dark:bg-red-900/30 dark:text-red-200"
            : "bg-emerald-50 text-emerald-800 dark:bg-emerald-900/25 dark:text-emerald-200"
        }`}
      >
        <span>Selezionati</span>
        <span className="font-medium tabular-nums">
          {formatBytes(selectedBytes)} di {formatBytes(budget)}
        </span>
      </div>
      {overBudget && (
        <p className="mt-1 text-xs text-red-600 dark:text-red-300">
          La selezione supera lo spazio disponibile. Deseleziona qualche cartella per salvare.
        </p>
      )}
      {nothingPicked && (
        <p className="mt-1 text-xs text-slate-400">
          Seleziona almeno una cartella. Per non tenere alcun contenuto sul dispositivo, disattiva
          l&apos;accesso offline.
        </p>
      )}

      <div className="relative mt-3">
        <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
        <input
          className="input pl-9"
          placeholder="Cerca cartella"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      <div className="mt-2 max-h-[45vh] overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800">
        {q ? (
          <ul>
            {matches.map((n) => {
              const isCovered = covered.has(n.id);
              return (
                <li key={n.id}>
                  <div className="flex items-center gap-2 px-3 text-sm hover:bg-slate-50 dark:hover:bg-slate-800">
                    <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 py-2">
                      {checkbox(n.id, isCovered)}
                      <Folder size={15} className="shrink-0 text-amber-500" />
                      <span className="truncate" title={n.path}>
                        {n.path}
                      </span>
                    </label>
                    {sizeLabel(n.id)}
                  </div>
                </li>
              );
            })}
            {matches.length === 0 && (
              <li className="px-3 py-2 text-sm text-slate-400">Nessuna cartella trovata.</li>
            )}
          </ul>
        ) : (
          <ul>
            <li>
              <div className="flex items-center gap-2 pr-3 text-sm hover:bg-slate-50 dark:hover:bg-slate-800">
                <span aria-hidden className="w-7 shrink-0" />
                <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 py-2">
                  {checkbox(ROOT_FOLDER_ID, false)}
                  <Home size={15} className="shrink-0 text-slate-400" />
                  <span className="truncate">Elementi fuori da ogni cartella</span>
                </label>
                {sizeLabel(ROOT_FOLDER_ID)}
              </div>
            </li>
            {roots.map(renderRow)}
            {roots.length === 0 && (
              <li className="px-3 py-2 text-sm text-slate-400">Nessuna cartella nel vault.</li>
            )}
          </ul>
        )}
      </div>

      <div className="mt-4 flex flex-wrap justify-between gap-2">
        <button
          className="btn-secondary"
          onClick={() =>
            setPicked(everything ? new Set() : new Set([ROOT_FOLDER_ID, ...roots.map((r) => r.id)]))
          }
        >
          {everything ? "Deseleziona tutto" : "Seleziona tutto"}
        </button>
        <div className="flex gap-2">
          <button className="btn-secondary" onClick={onClose}>
            Annulla
          </button>
          <button className="btn-primary" disabled={overBudget || nothingPicked} onClick={save}>
            Salva selezione
          </button>
        </div>
      </div>
    </Modal>
  );
}
