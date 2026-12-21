import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown, Search, X } from "lucide-react";

export interface MultiOption {
  value: string;
  label: string;
  /** Secondary line, e.g. the email under a name. */
  sublabel?: string;
}

/**
 * A filter control that lets the user pick several values at once. The trigger
 * shows only a count (never a growing list of chips, which would eat the page).
 * On desktop the panel is a small popover anchored under the button; on phones
 * it becomes a bottom sheet — fixed, non-repositioning and thumb-sized — so it
 * no longer jumps around and swallows taps.
 */
export default function MultiSelect({
  label,
  options,
  selected,
  onChange,
  searchable = true,
  allLabel = "Seleziona tutto",
}: {
  label: string;
  options: MultiOption[];
  selected: string[];
  onChange: (values: string[]) => void;
  searchable?: boolean;
  allLabel?: string;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [mobile, setMobile] = useState(false);
  const btnRef = useRef<HTMLButtonElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number; width: number } | null>(null);

  const selectedSet = useMemo(() => new Set(selected), [selected]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (o) => o.label.toLowerCase().includes(q) || (o.sublabel ?? "").toLowerCase().includes(q),
    );
  }, [options, query]);

  const allVisibleSelected = filtered.length > 0 && filtered.every((o) => selectedSet.has(o.value));

  const toggle = (value: string) => {
    const next = new Set(selectedSet);
    if (next.has(value)) next.delete(value);
    else next.add(value);
    onChange([...next]);
  };

  const toggleAll = () => {
    if (allVisibleSelected) {
      const remove = new Set(filtered.map((o) => o.value));
      onChange(selected.filter((v) => !remove.has(v)));
    } else {
      const next = new Set(selectedSet);
      filtered.forEach((o) => next.add(o.value));
      onChange([...next]);
    }
  };

  // Desktop: anchor a popover under the button and keep it there on scroll.
  // Mobile: no anchoring at all — the sheet is fixed to the bottom.
  useLayoutEffect(() => {
    if (!open) return;
    const update = () => {
      const m = window.innerWidth < 640;
      setMobile(m);
      if (m) {
        setPos(null);
        return;
      }
      const el = btnRef.current;
      if (!el) return;
      const r = el.getBoundingClientRect();
      const margin = 8;
      const width = Math.max(r.width, 260);
      let left = Math.min(r.left, window.innerWidth - width - margin);
      left = Math.max(margin, left);
      const top = Math.min(r.bottom + 4, window.innerHeight - 80);
      setPos({ top, left, width });
    };
    update();
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    return () => {
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
    };
  }, [open]);

  // Lock background scroll while the sheet is open so tapping options can't
  // drag the page underneath.
  useEffect(() => {
    if (!open || !mobile) return;
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = prev;
    };
  }, [open, mobile]);

  const triggerText = selected.length === 0 ? `${label}: tutti` : `${label}: ${selected.length}`;

  const list = (
    <>
      {searchable && (
        <div className="flex items-center gap-2 border-b border-slate-100 px-3 py-2.5 dark:border-slate-700">
          <Search size={16} className="shrink-0 text-slate-400" />
          <input
            className="w-full bg-transparent text-sm outline-none placeholder:text-slate-400"
            placeholder={`Cerca ${label.toLowerCase()}…`}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      )}
      <div className="thin-scroll min-h-0 flex-1 overflow-y-auto py-1">
        {filtered.length > 0 && (
          <button
            type="button"
            className="flex w-full items-center gap-3 px-3 py-3 text-left text-sm font-medium hover:bg-slate-100 dark:hover:bg-slate-700/60 sm:py-2"
            onClick={toggleAll}
          >
            <Checkbox on={allVisibleSelected} />
            {allLabel}
          </button>
        )}
        {filtered.map((o) => (
          <button
            key={o.value}
            type="button"
            role="option"
            aria-selected={selectedSet.has(o.value)}
            className="flex w-full items-center gap-3 px-3 py-3 text-left text-sm hover:bg-slate-100 dark:hover:bg-slate-700/60 sm:py-2"
            onClick={() => toggle(o.value)}
          >
            <Checkbox on={selectedSet.has(o.value)} />
            <span className="min-w-0 flex-1">
              <span className="block truncate">{o.label}</span>
              {o.sublabel && o.sublabel !== o.label && (
                <span className="block truncate text-xs text-slate-400">{o.sublabel}</span>
              )}
            </span>
          </button>
        ))}
        {filtered.length === 0 && (
          <p className="px-3 py-4 text-center text-sm text-slate-400">Nessun risultato.</p>
        )}
      </div>
      {selected.length > 0 && (
        <div className="flex items-center justify-between border-t border-slate-100 px-3 py-2.5 text-xs dark:border-slate-700">
          <span className="text-slate-400">{selected.length} selezionati</span>
          <button
            type="button"
            className="font-medium text-accent-600 hover:underline dark:text-accent-400"
            onClick={() => onChange([])}
          >
            Azzera
          </button>
        </div>
      )}
    </>
  );

  return (
    <>
      <button
        ref={btnRef}
        type="button"
        className={`input !min-h-[40px] flex items-center justify-between gap-2 ${
          selected.length > 0 ? "!border-accent-500 text-accent-600 dark:text-accent-400" : ""
        }`}
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        <span className="truncate">{triggerText}</span>
        <ChevronDown size={16} className="shrink-0 text-slate-400" />
      </button>

      {open &&
        createPortal(
          <>
            <div
              className={`fixed inset-0 z-40 ${mobile ? "bg-slate-950/50" : ""}`}
              onClick={() => setOpen(false)}
            />
            {mobile ? (
              <div
                role="listbox"
                className="anim-modal fixed inset-x-0 bottom-0 z-50 flex max-h-[80vh] flex-col rounded-t-2xl border-t border-slate-200 bg-white pb-[env(safe-area-inset-bottom)] dark:border-slate-700 dark:bg-slate-800"
              >
                <div className="flex items-center justify-between border-b border-slate-100 px-4 py-3 dark:border-slate-700">
                  <span className="font-semibold">{label}</span>
                  <button
                    type="button"
                    className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-700"
                    onClick={() => setOpen(false)}
                    aria-label="Chiudi"
                  >
                    <X size={20} />
                  </button>
                </div>
                {list}
                <button
                  type="button"
                  className="btn-primary m-3 !min-h-[44px]"
                  onClick={() => setOpen(false)}
                >
                  Fatto
                </button>
              </div>
            ) : (
              <div
                role="listbox"
                className="anim-menu fixed z-50 flex max-h-[70vh] flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-lg dark:border-slate-700 dark:bg-slate-800"
                style={{ top: pos?.top ?? -9999, left: pos?.left ?? -9999, width: pos?.width ?? 260 }}
              >
                {list}
              </div>
            )}
          </>,
          document.body,
        )}
    </>
  );
}

function Checkbox({ on }: { on: boolean }) {
  return (
    <span
      className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] border ${
        on ? "border-accent-600 bg-accent-600 text-white" : "border-slate-300 dark:border-slate-600"
      }`}
      aria-hidden
    >
      {on && <Check size={13} />}
    </span>
  );
}
