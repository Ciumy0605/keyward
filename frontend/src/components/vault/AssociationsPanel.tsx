import { useEffect, useMemo, useRef, useState } from "react";
import { KeyRound, Link2, Paperclip, Plus, Search, X } from "lucide-react";
import { api } from "../../api/client";
import type { AssociationOut, VaultItem } from "../../api/types";
import { useVaultStore } from "../../store/vaultStore";
import { toast } from "../../store/toastStore";
import { ConfirmDialog } from "../ui";

/**
 * File <-> credential links, usable from either side: open a file and attach
 * credentials, or open a credential and attach files. The backend row always
 * stores (file_item_id, credential_item_id) — `side` says which of the two the
 * current item is.
 */
export default function AssociationsPanel({
  item,
  side,
  onOpenItem,
  readOnly = false,
}: {
  item: VaultItem;
  side: "file" | "credential";
  onOpenItem?: (item: VaultItem) => void;
  readOnly?: boolean;
}) {
  const { metas, items } = useVaultStore();
  const [links, setLinks] = useState<AssociationOut[]>([]);
  const [query, setQuery] = useState("");
  const [pickerOpen, setPickerOpen] = useState(false);
  const [confirming, setConfirming] = useState<VaultItem | null>(null);
  const [unlinking, setUnlinking] = useState<AssociationOut | null>(null);
  const boxRef = useRef<HTMLDivElement>(null);

  // The other end of the link: from a file we attach credentials, and vice versa.
  const otherType = side === "file" ? "credential" : "file";
  const label = otherType === "credential" ? "Credenziali associate" : "File associati";
  const OtherIcon = otherType === "credential" ? KeyRound : Paperclip;
  const iconClass = otherType === "credential" ? "text-accent-600" : "text-violet-500";

  const load = () => {
    api
      .get<AssociationOut[]>("/api/vault/associations")
      .then((all) =>
        setLinks(
          all.filter((a) =>
            side === "file" ? a.file_item_id === item.id : a.credential_item_id === item.id
          )
        )
      )
      .catch(() => undefined);
  };
  useEffect(load, [item.id, side]);

  // Close the picker when clicking outside, so the list only shows while in use.
  useEffect(() => {
    if (!pickerOpen) return;
    const onDoc = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setPickerOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [pickerOpen]);

  const linkedIds = new Set(
    links.map((a) => (side === "file" ? a.credential_item_id : a.file_item_id))
  );
  const available = items.filter((i) => i.item_type === otherType && !linkedIds.has(i.id));

  const myTitle = (metas[item.id]?.title ?? "").toLowerCase();
  const suggestion = available.find((c) => {
    const t = (metas[c.id]?.title ?? "").toLowerCase();
    return t && myTitle && (myTitle.includes(t) || t.includes(myTitle.split(".")[0]));
  });

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return available;
    return available.filter((c) => {
      const m = metas[c.id];
      return [m?.title, m?.username, m?.filename]
        .filter(Boolean)
        .some((f) => f!.toLowerCase().includes(q));
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [available, metas, query]);

  const link = async (other: VaultItem, manual: boolean) => {
    try {
      await api.post("/api/vault/associations", {
        file_item_id: side === "file" ? item.id : other.id,
        credential_item_id: side === "file" ? other.id : item.id,
        status: manual ? "confirmed" : "to_verify",
        source: manual ? "manual" : "heuristic",
      });
      setQuery("");
      setPickerOpen(false);
      load();
      toast.success("Associazione salvata.");
    } catch (e: any) {
      toast.error(e?.message ?? "Errore");
    }
  };

  const unlink = async (a: AssociationOut) => {
    try {
      await api.delete(`/api/vault/associations/${a.id}`);
      load();
      toast.success("Associazione rimossa.");
    } catch (e: any) {
      toast.error(e?.message ?? "Errore");
    }
  };

  // No meta = not readable by this user: never leak the bare id.
  const nameOf = (id: number) => metas[id]?.title ?? metas[id]?.filename ?? "Elemento non accessibile";

  return (
    <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
      <p className="mb-2 flex items-center gap-1.5 text-sm font-medium">
        <Link2 size={15} /> {label}
      </p>

      {links.length > 0 ? (
        <ul className="mb-3 space-y-1">
          {links.map((a) => {
            const otherId = side === "file" ? a.credential_item_id : a.file_item_id;
            const other = items.find((i) => i.id === otherId);
            return (
              <li
                key={a.id}
                className="flex items-center gap-2 rounded-lg bg-slate-100 px-2.5 py-1.5 text-sm dark:bg-slate-800"
              >
                <button
                  type="button"
                  disabled={!other || !onOpenItem}
                  onClick={() => other && onOpenItem?.(other)}
                  className="flex min-w-0 flex-1 items-center gap-2 text-left disabled:cursor-default"
                >
                  <OtherIcon size={14} className={`shrink-0 ${iconClass}`} />
                  <span className="truncate">{nameOf(otherId)}</span>
                  {a.status === "to_verify" && (
                    <span className="shrink-0 text-[10px] uppercase text-amber-500">da verificare</span>
                  )}
                </button>
                {!readOnly && (
                  <button
                    type="button"
                    onClick={() => setUnlinking(a)}
                    className="shrink-0 text-slate-400 hover:text-red-500"
                    aria-label="Rimuovi associazione"
                  >
                    <X size={15} />
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="mb-3 text-xs text-slate-400">
          {otherType === "credential" ? "Nessuna credenziale associata." : "Nessun file associato."}
        </p>
      )}

      {!readOnly && available.length > 0 && (
        <div ref={boxRef} className="space-y-2">
          <div className="relative">
            <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              className="input !pl-9"
              placeholder={
                otherType === "credential"
                  ? "Cerca credenziale da collegare..."
                  : "Cerca file da collegare..."
              }
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onFocus={() => setPickerOpen(true)}
              aria-label="Cerca elemento da collegare"
            />
          </div>

          {/* The list only appears once the search box is in use. */}
          {pickerOpen && (
            <>
              {suggestion && !query && (
                <button
                  type="button"
                  className="flex w-full items-center gap-2 rounded-lg bg-accent-600/10 px-2.5 py-2 text-left text-sm text-accent-700 hover:bg-accent-600/20 dark:text-accent-400"
                  onClick={() => setConfirming(suggestion)}
                >
                  <OtherIcon size={14} className="shrink-0" />
                  <span className="truncate">Suggerito: {nameOf(suggestion.id)}</span>
                  <Plus size={14} className="ml-auto shrink-0" />
                </button>
              )}
              <div className="max-h-44 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-700">
                {matches.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    className="flex w-full items-center gap-2 px-2.5 py-2 text-left text-sm hover:bg-slate-100 dark:hover:bg-slate-800"
                    onClick={() => setConfirming(c)}
                  >
                    <OtherIcon size={14} className={`shrink-0 ${iconClass}`} />
                    <span className="min-w-0 flex-1 truncate">{nameOf(c.id)}</span>
                    {metas[c.id]?.username && (
                      <span className="shrink-0 truncate text-xs text-slate-400">
                        {metas[c.id]?.username}
                      </span>
                    )}
                    <Plus size={14} className="ml-1 shrink-0 text-slate-400" />
                  </button>
                ))}
                {matches.length === 0 && (
                  <p className="px-3 py-3 text-sm text-slate-400">Nessun elemento trovato.</p>
                )}
              </div>
            </>
          )}
        </div>
      )}

      {confirming && (
        <ConfirmDialog
          title="Collegare questo elemento?"
          message={`"${nameOf(confirming.id)}" verrà associato a "${nameOf(item.id)}".`}
          confirmLabel="Collega"
          onConfirm={() => link(confirming, confirming.id !== suggestion?.id)}
          onClose={() => setConfirming(null)}
        />
      )}

      {unlinking && (
        <ConfirmDialog
          title="Rimuovere l'associazione?"
          message={`"${nameOf(
            side === "file" ? unlinking.credential_item_id : unlinking.file_item_id
          )}" non sarà più associato a "${nameOf(item.id)}". Gli elementi non vengono eliminati.`}
          confirmLabel="Rimuovi"
          busyLabel="Rimozione…"
          danger
          onConfirm={() => unlink(unlinking)}
          onClose={() => setUnlinking(null)}
        />
      )}
    </div>
  );
}
