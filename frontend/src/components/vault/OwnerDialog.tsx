import { useState } from "react";
import { Users as UsersIcon, User as UserIcon } from "lucide-react";
import { Modal, Spinner } from "../ui";
import { RecipientPicker, type PickerOption } from "./RecipientPicker";
import type { VaultItem } from "../../api/types";
import { useVaultStore } from "../../store/vaultStore";
import { useEmailLookup } from "../../utils/people";
import { toast } from "../../store/toastStore";

/**
 * Hand an item over to another user or to a group. Ownership is what lets you
 * share, move, hide and delete, so an item whose owner left is stuck: this is
 * the way out, for the owner themselves and for any admin.
 *
 * Giving it to a GROUP is the durable answer: the rights then follow whoever
 * owns the group at the time, so the next hand-over needs no touch here.
 */
export default function OwnerDialog({ item, onClose }: { item: VaultItem; onClose: () => void }) {
  const { groups, users, metas, transferOwnership, descendantsOf } = useVaultStore();
  const [target, setTarget] = useState("");
  const [keepOldAccess, setKeepOldAccess] = useState(false);
  const [busy, setBusy] = useState(false);

  const ownerEmail = useEmailLookup()(item.owner_id);
  const childCount = item.item_type === "folder" ? descendantsOf(item.id).length : 0;
  const targetGroup = target.startsWith("g:") ? groups.find((g) => g.id === Number(target.slice(2))) : null;

  const options: PickerOption[] = [
    ...users
      .filter((u) => u.is_active && u.enrolled)
      .map((u) => ({
        value: `u:${u.id}`,
        label: u.display_name || u.email,
        kind: "user" as const,
        sub: u.display_name ? u.email : undefined,
      })),
    ...groups.map((g) => ({ value: `g:${g.id}`, label: g.name, kind: "group" as const })),
  ];

  const submit = async () => {
    if (!target) return;
    setBusy(true);
    try {
      const [kind, idStr] = target.split(":");
      const id = Number(idStr);
      await transferOwnership(
        item,
        kind === "u" ? { user_id: id } : { group_id: id },
        keepOldAccess
      );
      toast.success("Proprietario aggiornato.");
      onClose();
    } catch (e: any) {
      toast.error(e?.message ?? "Errore nel cambio di proprietario.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Cambia proprietario: ${metas[item.id]?.title ?? ""}`} onClose={onClose} busy={busy}>
      <div className="space-y-4">
        <div className="flex items-center gap-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
          <span className="flex h-8 w-8 items-center justify-center rounded-full bg-slate-100 text-slate-500 dark:bg-slate-800">
            {item.owner_group_id != null ? <UsersIcon size={16} /> : <UserIcon size={16} />}
          </span>
          <div className="min-w-0">
            <p className="text-xs text-slate-400">Proprietario attuale</p>
            <p className="truncate text-sm font-medium">{item.owner_label ?? "—"}</p>
            {/* Only for a person — a group's name is already unique. */}
            {item.owner_group_id == null && ownerEmail && ownerEmail !== item.owner_label && (
              <p className="truncate text-xs text-slate-400">{ownerEmail}</p>
            )}
          </div>
        </div>

        <div>
          <label className="label">Nuovo proprietario</label>
          <RecipientPicker
            options={options}
            selected={target ? [target] : []}
            onChange={(next) => setTarget(next[0] ?? "")}
            multi={false}
            emptyText="Nessun utente o gruppo disponibile."
          />
        </div>

        {targetGroup && (
          <p className="rounded-lg bg-sky-500/10 p-3 text-xs text-sky-700 dark:text-sky-400">
            La proprietà segue chi possiede il gruppo <strong>{targetGroup.name}</strong>: se un
            domani il gruppo passa a un'altra persona, la proprietà si sposta con lei, senza rifare
            questo passaggio. Gli altri membri hanno accesso, ma non la proprietà.
          </p>
        )}

        <label className="flex cursor-pointer items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4 accent-accent-600"
            checked={keepOldAccess}
            onChange={(e) => setKeepOldAccess(e.target.checked)}
          />
          <span>
            Lascia l'accesso ai proprietari attuali
            <span className="block text-xs text-slate-400">
              Senza questa opzione perdono la chiave e non vedranno più l'elemento (gli admin
              mantengono comunque l'accesso per policy).
            </span>
          </span>
        </label>

        <p className="text-xs text-slate-400">
          {childCount > 0
            ? `Il passaggio riguarda la cartella e tutto ciò che contiene (${childCount === 1 ? "1 elemento" : `${childCount} elementi`}), anche se appartiene ad altri. Gli elementi nascosti restano ai loro proprietari.`
            : "Il nuovo proprietario riceve l'accesso in scrittura."}
        </p>

        <div className="flex justify-end gap-2">
          <button className="btn-secondary" onClick={onClose} disabled={busy}>
            Annulla
          </button>
          <button className="btn-primary" onClick={submit} disabled={busy || !target}>
            {busy ? (
              <>
                <Spinner /> Trasferimento…
              </>
            ) : (
              "Trasferisci"
            )}
          </button>
        </div>
      </div>
    </Modal>
  );
}
