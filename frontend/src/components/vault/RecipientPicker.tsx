import { useMemo, useState } from "react";
import { Users as UsersIcon, User as UserIcon, Search } from "lucide-react";

export interface PickerOption {
  /** "u:<id>" for a user, "g:<id>" for a group — the same encoding the dialogs
      already split on. */
  value: string;
  label: string;
  kind: "user" | "group";
  /** The person's email, shown small under the name: display names are not
      unique, and picking the wrong namesake shares the wrong data. */
  sub?: string;
  /** Optional note shown under the label, e.g. "non enrollato → pending". */
  hint?: string;
}

/**
 * Searchable list of users and groups. `multi` renders checkboxes and lets the
 * caller collect several; otherwise it is single-choice (radio), for a slot
 * that holds one thing — like the new owner of an item.
 */
export function RecipientPicker({
  options,
  selected,
  onChange,
  multi,
  emptyText = "Nessun risultato.",
}: {
  options: PickerOption[];
  selected: string[];
  onChange: (next: string[]) => void;
  multi: boolean;
  emptyText?: string;
}) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const filtered = useMemo(() => {
    const t = q.trim().toLowerCase();
    if (!t) return options;
    return options.filter((o) => o.label.toLowerCase().includes(t) || !!o.sub?.toLowerCase().includes(t));
  }, [q, options]);

  // Closed until the field is used — an always-open roster of every user and
  // group is noise on open. Once opened it STAYS open for the life of the
  // dialog: nothing auto-closes it. Earlier attempts (blur, outside-click)
  // collapsed the list the moment you touched a sibling control — a row's
  // checkbox, or the permission dropdown next to it — which is exactly the
  // annoyance. It disappears with the dialog.

  // Selecting never closes the list — the user may want to change their mind.
  const toggle = (value: string) => {
    if (multi) {
      onChange(
        selected.includes(value) ? selected.filter((v) => v !== value) : [...selected, value]
      );
    } else {
      onChange(selected[0] === value ? [] : [value]);
    }
  };

  return (
    <div>
      <div className="relative">
        <Search
          size={15}
          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400"
        />
        <input
          className="input !pl-9"
          placeholder="Cerca utente o gruppo..."
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setOpen(true);
          }}
          onFocus={() => setOpen(true)}
          aria-label="Cerca utente o gruppo"
        />
      </div>
      {selected.length > 0 && (
        <p className="mt-1.5 truncate text-xs text-slate-500">
          Selezionati:{" "}
          {selected
            .map((v) => options.find((o) => o.value === v)?.label ?? v)
            .join(", ")}
        </p>
      )}
      {!open ? null : (
      <ul className="mt-2 max-h-56 divide-y divide-slate-100 overflow-y-auto rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
        {filtered.map((o) => {
          const on = selected.includes(o.value);
          return (
            <li key={o.value}>
              <label className="flex cursor-pointer items-center gap-3 px-3 py-2.5">
                <input
                  type={multi ? "checkbox" : "radio"}
                  className="h-4 w-4 shrink-0 accent-accent-600"
                  checked={on}
                  onChange={() => toggle(o.value)}
                />
                <span className="flex h-7 w-7 items-center justify-center rounded-full bg-slate-100 text-slate-500 dark:bg-slate-800">
                  {o.kind === "group" ? <UsersIcon size={14} /> : <UserIcon size={14} />}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">{o.label}</span>
                  {o.sub && <span className="block truncate text-xs text-slate-400">{o.sub}</span>}
                  {o.hint && <span className="block text-xs text-amber-500">{o.hint}</span>}
                </span>
              </label>
            </li>
          );
        })}
        {filtered.length === 0 && (
          <li className="px-3 py-3 text-sm text-slate-400">{emptyText}</li>
        )}
      </ul>
      )}
    </div>
  );
}
