import { FormEvent, useEffect, useState } from "react";
import { Crown, ListChecks, Pencil, Plus, RefreshCw, Trash2, UserMinus, UserPlus, Clock, X } from "lucide-react";
import { api } from "../api/client";
import type { Group, User } from "../api/types";
import { useAuthStore } from "../store/authStore";
import { useVaultStore } from "../store/vaultStore";
import { toast } from "../store/toastStore";
import { ConfirmDialog, Modal } from "../components/ui";

export default function GroupsPage() {
  // The vault gate lives in App's Protected wrapper now: it guards every page.
  return <GroupsContent />;
}

function GroupsContent() {
  const me = useAuthStore((s) => s.user)!;
  const { groups, createGroup, addGroupMembers, removeGroupMembers, renameGroup, transferGroupOwnership, deleteGroup, loadAll } =
    useVaultStore();
  const groupPrivates = useVaultStore((s) => s.groupPrivates);
  const isAdmin = me.role === "admin";
  const [refreshing, setRefreshing] = useState(false);
  const [users, setUsers] = useState<User[]>([]);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  // Which group is being renamed, and the text being typed for it.
  const [renaming, setRenaming] = useState<Group | null>(null);
  const [renameText, setRenameText] = useState("");
  const [renameBusy, setRenameBusy] = useState(false);
  const [addFor, setAddFor] = useState<Group | null>(null);
  /** Users ticked to add, while the add dialog is open. */
  const [addPick, setAddPick] = useState<number[]>([]);
  const [removeReq, setRemoveReq] = useState<{ group: Group; userIds: number[]; names: string } | null>(null);
  /** Members ticked for removal, per group. Removing several is one rotation. */
  const [picked, setPicked] = useState<Record<number, number[]>>({});
  /** Selection is opt-in, per group: a row of checkboxes on a page nobody came
      to select on reads as a bulk action waiting to happen. */
  const [selecting, setSelecting] = useState<Record<number, boolean>>({});
  const [transferReq, setTransferReq] = useState<{ group: Group; userId: number; name: string } | null>(null);
  const [deleteReq, setDeleteReq] = useState<Group | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.get<User[]>("/api/users").then(setUsers).catch(() => undefined);
  }, []);

  /** Leaving selection drops the ticks too: coming back to a group still
      holding a stale selection is how you remove someone you forgot about. */
  const exitSelect = (groupId: number) => {
    setSelecting((s) => ({ ...s, [groupId]: false }));
    setPicked((p) => ({ ...p, [groupId]: [] }));
  };

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await createGroup(name.trim());
      toast.success("Gruppo creato.");
      setName("");
      setCreating(false);
    } catch (err: any) {
      toast.error(err?.message ?? "Errore creazione gruppo.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-bold">Gruppi</h1>
        <div className="flex items-center gap-2">
          <button
            className="btn-secondary !px-3"
            onClick={async () => {
              setRefreshing(true);
              try {
                await loadAll();
              } finally {
                setRefreshing(false);
              }
            }}
            disabled={refreshing}
            aria-label="Aggiorna"
            title="Aggiorna i gruppi"
          >
            <RefreshCw size={18} className={refreshing ? "animate-spin" : ""} />
          </button>
          {isAdmin && (
            <button className="btn-primary" onClick={() => setCreating(true)}>
              <Plus size={18} /> Nuovo gruppo
            </button>
          )}
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {groups.map((g) => {
          const canManage = g.am_manager || me.role === "admin";
          const isSelecting = selecting[g.id] ?? false;
          // Nothing to select in a group that is only its owner.
          const hasRemovable = g.members.some((m) => g.created_by_id !== m.user_id);
          return (
            <div key={g.id} className="card p-4">
              <div className="mb-3 flex items-center justify-between">
                <div>
                  <h2 className="font-semibold">{g.name}</h2>
                  {/* The key version is bookkeeping the vault does for itself:
                      it says nothing anyone can act on. */}
                  <p className="text-xs text-slate-400">
                    {g.members.length} {g.members.length === 1 ? "membro" : "membri"}
                  </p>
                </div>
                {canManage && (
                  <div className="flex gap-1">
                    {hasRemovable && (
                      <button
                        className={`btn-ghost !min-h-[40px] !px-2 ${isSelecting ? "text-accent-600" : ""}`}
                        onClick={() => (isSelecting ? exitSelect(g.id) : setSelecting((s) => ({ ...s, [g.id]: true })))}
                        aria-label={isSelecting ? "Esci dalla selezione" : "Seleziona membri"}
                        aria-pressed={isSelecting}
                        title={isSelecting ? "Esci dalla selezione" : "Seleziona membri"}
                      >
                        {isSelecting ? <X size={18} /> : <ListChecks size={18} />}
                      </button>
                    )}
                    <button
                      className="btn-ghost !min-h-[40px] !px-2"
                      onClick={() => {
                        setRenaming(g);
                        setRenameText(g.name);
                      }}
                      aria-label="Rinomina gruppo"
                      title="Rinomina gruppo"
                    >
                      <Pencil size={18} />
                    </button>
                    <button className="btn-ghost !min-h-[40px] !px-2" onClick={() => setAddFor(g)} aria-label="Aggiungi membro">
                      <UserPlus size={18} />
                    </button>
                    <button className="btn-ghost !min-h-[40px] !px-2 text-red-500" onClick={() => setDeleteReq(g)} aria-label="Elimina gruppo">
                      <Trash2 size={18} />
                    </button>
                  </div>
                )}
              </div>
              <ul className="thin-scroll max-h-64 space-y-1.5 overflow-y-auto pr-1">
                {g.members.map((m) => {
                  const isOwner = g.created_by_id === m.user_id;
                  const sel = picked[g.id] ?? [];
                  return (
                    <li key={m.user_id} className="flex items-center gap-2 text-sm">
                      {/* The owner is the only rank there is, so it is the only
                          one with a mark. Everyone else is just a member. */}
                      {canManage && isSelecting && !isOwner ? (
                        <input
                          type="checkbox"
                          className="h-4 w-4 shrink-0 accent-accent-600"
                          checked={sel.includes(m.user_id)}
                          onChange={() =>
                            setPicked((p) => ({
                              ...p,
                              [g.id]: sel.includes(m.user_id)
                                ? sel.filter((id) => id !== m.user_id)
                                : [...sel, m.user_id],
                            }))
                          }
                          aria-label={`Seleziona ${m.display_name}`}
                        />
                      ) : isOwner ? (
                        <Crown size={15} className="shrink-0 text-amber-500" aria-label="Proprietario" />
                      ) : (
                        <span className="w-4" />
                      )}
                      <span className="min-w-0 flex-1">
                        <span className="block truncate">{m.display_name}</span>
                        {/* Two members can share a display name; the email says
                            which account is actually in the group. */}
                        {m.email !== m.display_name && (
                          <span className="block truncate text-xs text-slate-400">{m.email}</span>
                        )}
                        {m.pending && (
                          // A membership stays pending for one of two reasons, and
                          // "pending" alone left the user with no idea what to do.
                          // Sits under the name so it never squeezes it off-screen.
                          <span
                            className="mt-0.5 flex items-center gap-0.5 text-xs text-amber-500"
                            title={
                              users.find((u) => u.id === m.user_id)?.enrolled
                                ? "Un membro del gruppo che possiede la chiave deve collegarsi perché venga condivisa con questo utente."
                                : "L'utente deve accedere al vault almeno una volta per generare le proprie chiavi."
                            }
                          >
                            <Clock size={12} className="shrink-0" />
                            <span className="truncate">
                              {users.find((u) => u.id === m.user_id)?.enrolled
                                ? "attende un membro"
                                : "attende 1° accesso"}
                            </span>
                          </span>
                        )}
                      </span>
                      {isOwner && (
                        <span className="shrink-0 rounded bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400">
                          proprietario
                        </span>
                      )}
                      {canManage && !isOwner && !m.pending && (
                        <button
                          className="text-slate-400 hover:text-amber-500"
                          onClick={() => setTransferReq({ group: g, userId: m.user_id, name: m.display_name })}
                          aria-label={`Trasferisci proprietà a ${m.display_name}`}
                          title="Trasferisci proprietà"
                        >
                          <Crown size={16} />
                        </button>
                      )}
                      {canManage && !isOwner && (
                        <button
                          className="text-slate-400 hover:text-red-500"
                          onClick={() =>
                            setRemoveReq({
                              group: g,
                              userIds: [m.user_id],
                              names: m.display_name,
                            })
                          }
                          aria-label={`Rimuovi ${m.display_name}`}
                        >
                          <UserMinus size={16} />
                        </button>
                      )}
                    </li>
                  );
                })}
              </ul>
              {canManage && (picked[g.id]?.length ?? 0) > 0 && (
                <div className="mt-3 flex items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
                  <span className="text-xs text-slate-500">
                    {picked[g.id].length} selezionati
                  </span>
                  <div className="flex gap-2">
                    <button
                      className="btn-secondary !min-h-[34px] !py-1 !text-xs"
                      onClick={() => exitSelect(g.id)}
                    >
                      Annulla
                    </button>
                    <button
                      className="btn-danger !min-h-[34px] !py-1 !text-xs"
                      onClick={() =>
                        setRemoveReq({
                          group: g,
                          userIds: picked[g.id],
                          names: g.members
                            .filter((m) => picked[g.id].includes(m.user_id))
                            .map((m) => m.display_name)
                            .join(", "),
                        })
                      }
                    >
                      <UserMinus size={14} /> Rimuovi selezionati
                    </button>
                  </div>
                </div>
              )}
            </div>
          );
        })}
        {groups.length === 0 && (
          <p className="col-span-full py-10 text-center text-sm text-slate-400">
            Nessun gruppo. Creane uno per condividere item con più persone insieme.
          </p>
        )}
      </div>

      {creating && (
        <Modal title="Nuovo gruppo" onClose={() => setCreating(false)}>
          <form onSubmit={create} className="space-y-4">
            <p className="text-sm text-slate-500">
              Al gruppo viene assegnata una coppia di chiavi dedicata, distribuita cifrata a ogni
              membro.
            </p>
            <input
              className="input"
              placeholder="Nome gruppo (es. Team Rete)"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-secondary" onClick={() => setCreating(false)}>Annulla</button>
              <button type="submit" className="btn-primary" disabled={busy}>{busy ? "..." : "Crea"}</button>
            </div>
          </form>
        </Modal>
      )}

      {renaming && (
        <Modal title={`Rinomina: ${renaming.name}`} onClose={() => setRenaming(null)} busy={renameBusy}>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const next = renameText.trim();
              if (!next || next === renaming.name) {
                setRenaming(null);
                return;
              }
              setRenameBusy(true);
              try {
                await renameGroup(renaming.id, next);
                toast.success("Gruppo rinominato.");
                setRenaming(null);
              } catch (e: any) {
                toast.error(e?.message ?? "Rinomina non riuscita.");
              } finally {
                setRenameBusy(false);
              }
            }}
            className="space-y-4"
          >
            <p className="text-sm text-slate-500">
              Il nome è solo un'etichetta: chiavi, membri e condivisioni restano invariati.
            </p>
            <input
              className="input"
              placeholder="Nome gruppo"
              required
              autoFocus
              value={renameText}
              onChange={(e) => setRenameText(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-secondary" onClick={() => setRenaming(null)}>
                Annulla
              </button>
              <button type="submit" className="btn-primary" disabled={renameBusy}>
                {renameBusy ? "..." : "Salva"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {addFor && (
        <Modal
          title={`Aggiungi a ${addFor.name}`}
          onClose={() => {
            setAddFor(null);
            setAddPick([]);
          }}
        >
          {/* Without the group key this client can't wrap it for the new member,
              so the membership will sit pending until a member connects. Say so
              up front instead of letting it look instant. */}
          {!groupPrivates[addFor.id] && (
            <p className="mb-3 rounded-lg bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
              Non possiedi la chiave di questo gruppo: chi aggiungi resterà in attesa finché un
              membro che la possiede non accede al vault. Il proprietario riceverà un'email.
            </p>
          )}
          {(() => {
            const addable = users.filter(
              (u) => u.is_active && !addFor.members.some((m) => m.user_id === u.id)
            );
            if (addable.length === 0)
              return (
                <p className="py-4 text-sm text-slate-500">
                  Tutti gli utenti attivi sono già in questo gruppo.
                </p>
              );
            return (
              <>
                <ul className="thin-scroll max-h-72 divide-y divide-slate-100 overflow-y-auto dark:divide-slate-800">
                  {addable.map((u) => {
                    const on = addPick.includes(u.id);
                    return (
                      <li key={u.id}>
                        <label className="flex cursor-pointer items-center gap-3 py-2.5">
                          <input
                            type="checkbox"
                            className="h-4 w-4 shrink-0 accent-accent-600"
                            checked={on}
                            onChange={() =>
                              setAddPick((p) => (on ? p.filter((id) => id !== u.id) : [...p, u.id]))
                            }
                          />
                          <div className="min-w-0 flex-1">
                            <p className="truncate text-sm font-medium">{u.display_name || u.email}</p>
                            {/* Namesakes exist: the email says which account
                                you're letting into the group. */}
                            {u.display_name && (
                              <p className="truncate text-xs text-slate-400">{u.email}</p>
                            )}
                            {!u.enrolled && (
                              <p className="text-xs text-amber-500">non enrollato → membership pending</p>
                            )}
                          </div>
                        </label>
                      </li>
                    );
                  })}
                </ul>
                <div className="mt-4 flex items-center justify-between gap-2">
                  <button
                    className="text-xs text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                    onClick={() =>
                      setAddPick(addPick.length === addable.length ? [] : addable.map((u) => u.id))
                    }
                  >
                    {addPick.length === addable.length ? "Deseleziona tutti" : "Seleziona tutti"}
                  </button>
                  <button
                    className="btn-primary !min-h-[38px]"
                    disabled={busy || addPick.length === 0}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const n = addPick.length;
                        const pending = await addGroupMembers(addFor, addPick);
                        if (pending > 0) {
                          toast.info(
                            `${n} ${n === 1 ? "aggiunto" : "aggiunti"}, ${pending} in attesa: un membro con la chiave deve accedere al vault.`
                          );
                        } else {
                          toast.success(`${n} ${n === 1 ? "membro aggiunto" : "membri aggiunti"}.`);
                        }
                        setAddFor(null);
                        setAddPick([]);
                      } catch (e: any) {
                        toast.error(e?.message ?? "Errore.");
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {addPick.length > 0 ? `Aggiungi (${addPick.length})` : "Aggiungi"}
                  </button>
                </div>
              </>
            );
          })()}
        </Modal>
      )}

      {removeReq && (
        <ConfirmDialog
          title={
            removeReq.userIds.length === 1
              ? `Rimuovere ${removeReq.names}?`
              : `Rimuovere ${removeReq.userIds.length} membri?`
          }
          message={`${
            removeReq.userIds.length > 1 ? `${removeReq.names}. ` : ""
          }La chiave del gruppo verrà ruotata una volta sola: nuova coppia di chiavi e ri-cifratura di tutte le item-key condivise. Chi esce perde davvero l'accesso crittografico.`}
          confirmLabel="Rimuovi e ruota chiave"
          danger
          onConfirm={async () => {
            try {
              await removeGroupMembers(removeReq.group, removeReq.userIds);
              exitSelect(removeReq.group.id);
              toast.success(
                removeReq.userIds.length === 1
                  ? "Membro rimosso, chiave ruotata."
                  : `${removeReq.userIds.length} membri rimossi, chiave ruotata.`
              );
            } catch (e: any) {
              toast.error(e?.message ?? "Errore rotazione.");
            }
          }}
          onClose={() => setRemoveReq(null)}
        />
      )}

      {transferReq && (
        <ConfirmDialog
          title={`Trasferire la proprietà a ${transferReq.name}?`}
          message="Il nuovo proprietario diventa amministratore del gruppo e non potrà più essere rimosso senza un ulteriore trasferimento. Tu resti un membro normale."
          confirmLabel="Trasferisci proprietà"
          onConfirm={async () => {
            try {
              await transferGroupOwnership(transferReq.group.id, transferReq.userId);
              toast.success("Proprietà trasferita.");
            } catch (e: any) {
              toast.error(e?.message ?? "Errore trasferimento.");
            }
          }}
          onClose={() => setTransferReq(null)}
        />
      )}

      {deleteReq && (
        <ConfirmDialog
          title={`Eliminare il gruppo ${deleteReq.name}?`}
          message="Le condivisioni via gruppo verranno revocate per tutti i membri."
          confirmLabel="Elimina gruppo"
          danger
          onConfirm={async () => {
            await deleteGroup(deleteReq.id);
            toast.success("Gruppo eliminato.");
          }}
          onClose={() => setDeleteReq(null)}
        />
      )}
    </div>
  );
}
