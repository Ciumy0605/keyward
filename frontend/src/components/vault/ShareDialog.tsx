import { useEffect, useState } from "react";
import { Trash2, Users as UsersIcon, User as UserIcon, Clock, Lock } from "lucide-react";
import { Modal, Spinner } from "../ui";
import { RecipientPicker, type PickerOption } from "./RecipientPicker";
import { api } from "../../api/client";
import type { ItemShare, VaultItem } from "../../api/types";
import { useAuthStore } from "../../store/authStore";
import { useVaultStore } from "../../store/vaultStore";
import { useEmailLookup } from "../../utils/people";
import { toast } from "../../store/toastStore";

export default function ShareDialog({ item, onClose }: { item: VaultItem; onClose: () => void }) {
  const me = useAuthStore((s) => s.user)!;
  const { groups, users, shareWithUser, shareWithGroup, shareWithMany, revokeShare, metas } =
    useVaultStore();
  // null = not loaded yet (render nothing), [] = loaded and genuinely empty.
  const [shares, setShares] = useState<ItemShare[] | null>(null);
  const [targets, setTargets] = useState<string[]>([]);
  const [permission, setPermission] = useState<"read" | "write">("read");
  const [busy, setBusy] = useState(false);
  const emailOf = useEmailLookup();
  // is_owner already accounts for group-owned items (the group's owner is the
  // owner); owner_id alone would be wrong for those.
  const canManage = me.role === "admin" || item.is_owner;

  const reload = () =>
    api.get<ItemShare[]>(`/api/vault/items/${item.id}/shares`).then(setShares).catch(() => undefined);

  useEffect(() => {
    reload();
  }, [item.id]);

  const submit = async () => {
    if (targets.length === 0) return;
    setBusy(true);
    try {
      const parsed = targets.map((t) => {
        const [kind, idStr] = t.split(":");
        const id = Number(idStr);
        return kind === "u" ? { user_id: id } : { group_id: id };
      });
      await shareWithMany(item, parsed, permission);
      toast.success(
        targets.length === 1
          ? "Condivisione aggiornata (include le sottocartelle)."
          : `Condiviso con ${targets.length} destinatari (incluse le sottocartelle).`
      );
      setTargets([]);
      await reload();
    } catch (e: any) {
      toast.error(e?.message ?? "Errore condivisione.");
    } finally {
      setBusy(false);
    }
  };

  // Change an existing share's permission by re-sharing with the new level.
  // The backend upserts the permission in place (no need to revoke first).
  const changePermission = async (share: ItemShare, newPerm: "read" | "write") => {
    if (newPerm === share.permission) return;
    setBusy(true);
    try {
      if (share.user_id) await shareWithUser(item, share.user_id, newPerm);
      else await shareWithGroup(item, share.group_id!, newPerm);
      toast.success("Permesso aggiornato.");
      await reload();
    } catch (e: any) {
      toast.error(e?.message ?? "Errore aggiornamento permesso.");
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (share: ItemShare) => {
    setBusy(true);
    try {
      await revokeShare(item, share.user_id ? { user_id: share.user_id } : { group_id: share.group_id! });
      toast.success("Accesso revocato.");
      await reload();
    } catch (e: any) {
      toast.error(e?.message ?? "Errore revoca.");
    } finally {
      setBusy(false);
    }
  };

  const shareList = shares ?? [];
  const sharedUserIds = new Set(shareList.filter((s) => s.user_id).map((s) => s.user_id));
  const sharedGroupIds = new Set(shareList.filter((s) => s.group_id).map((s) => s.group_id));
  // Admins always have full read+write access (backend grants it via auto
  // reconcile regardless of any share row), so their access must not be
  // editable or revocable here.
  const adminIds = new Set(users.filter((u) => u.role === "admin").map((u) => u.id));
  const isAdminShare = (s: ItemShare) => s.user_id != null && adminIds.has(s.user_id) && !s.is_owner;

  const options: PickerOption[] = [
    ...users
      .filter((u) => u.id !== me.id && u.is_active && !sharedUserIds.has(u.id) && !adminIds.has(u.id))
      .map((u) => ({
        value: `u:${u.id}`,
        label: u.display_name || u.email,
        kind: "user" as const,
        // Only when the label isn't already the email, to avoid repeating it.
        sub: u.display_name ? u.email : undefined,
        hint: !u.enrolled ? "non enrollato → pending" : undefined,
      })),
    ...groups
      .filter((g) => !sharedGroupIds.has(g.id))
      .map((g) => ({ value: `g:${g.id}`, label: g.name, kind: "group" as const })),
  ];

  return (
    <Modal title={`Condividi: ${metas[item.id]?.title ?? ""}`} onClose={onClose} busy={busy}>
      {canManage ? (
        <div className="mb-5 space-y-2">
          <label className="label">Aggiungi utenti o gruppi</label>
          <RecipientPicker
            options={options}
            selected={targets}
            onChange={setTargets}
            multi
            emptyText="Nessun destinatario disponibile."
          />
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <select
              className="input sm:w-44"
              value={permission}
              onChange={(e) => setPermission(e.target.value as "read" | "write")}
            >
              <option value="read">Lettura</option>
              <option value="write">Lettura+Scrittura</option>
            </select>
            <button
              className="btn-primary sm:ml-auto"
              onClick={submit}
              disabled={busy || targets.length === 0}
            >
              {busy ? (
                <>
                  <Spinner /> Condivisione…
                </>
              ) : targets.length > 1 ? (
                `Condividi (${targets.length})`
              ) : (
                "Condividi"
              )}
            </button>
          </div>
          {item.item_type === "folder" && (
            <p className="text-xs text-slate-400">
              La condivisione di una cartella si propaga a tutto il contenuto.
            </p>
          )}
        </div>
      ) : (
        <p className="mb-4 text-sm text-slate-500">
          Solo il proprietario o un admin possono modificare le condivisioni.
        </p>
      )}

      <h3 className="mb-2 text-sm font-semibold text-slate-500">Condiviso con</h3>
      <ul className="divide-y divide-slate-100 dark:divide-slate-800">
        {shareList.map((s, i) => (
          <li key={i} className="flex items-center gap-3 py-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-full bg-slate-100 text-slate-500 dark:bg-slate-800">
              {s.group_id ? <UsersIcon size={16} /> : <UserIcon size={16} />}
            </span>
            <div className="min-w-0 flex-1">
              <p className="truncate text-sm font-medium">{s.name}</p>
              {/* Namesakes are possible: say which account this actually is. */}
              {emailOf(s.user_id) && emailOf(s.user_id) !== s.name && (
                <p className="truncate text-xs text-slate-400">{emailOf(s.user_id)}</p>
              )}
              <p className="flex items-center gap-1 text-xs text-slate-400">
                {s.is_owner
                  ? "Proprietario"
                  : isAdminShare(s)
                    ? "Admin — Lettura+Scrittura"
                    : s.permission === "write"
                      ? "Lettura+Scrittura"
                      : "Lettura"}
                {s.pending && (
                  <span className="flex items-center gap-0.5 text-amber-500">
                    <Clock size={12} /> pending
                  </span>
                )}
              </p>
            </div>
            {isAdminShare(s) ? (
              // Admin access is full and system-managed: not editable here.
              <span
                title="Accesso amministratore gestito automaticamente"
                className="text-slate-400"
                aria-label="Accesso amministratore"
              >
                <Lock size={15} />
              </span>
            ) : (
              canManage &&
              !s.is_owner && (
                <>
                  <select
                    className="input !min-h-[38px] !w-auto !py-1 !text-xs"
                    value={s.permission}
                    disabled={busy}
                    onChange={(e) => changePermission(s, e.target.value as "read" | "write")}
                    aria-label={`Permesso di ${s.name}`}
                  >
                    <option value="read">Lettura</option>
                    <option value="write">Lettura+Scrittura</option>
                  </select>
                  <button
                    className="btn-ghost !min-h-[38px] !px-2 text-red-500"
                    onClick={() => revoke(s)}
                    disabled={busy}
                    aria-label={`Revoca accesso a ${s.name}`}
                  >
                    <Trash2 size={17} />
                  </button>
                </>
              )
            )}
          </li>
        ))}
        {/* Only after the fetch resolves — never flash "empty" while loading. */}
        {shares !== null && shares.length === 0 && (
          <li className="py-3 text-sm text-slate-400">Nessuna condivisione.</li>
        )}
      </ul>
    </Modal>
  );
}
