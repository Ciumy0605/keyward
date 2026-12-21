import { ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { EyeOff, X } from "lucide-react";
import type { VaultItem } from "../api/types";
import { toast, useToastStore } from "../store/toastStore";
import { ApiError } from "../api/client";
import { useEmailLookup } from "../utils/people";

/** True below the `sm` breakpoint. One matchMedia listener per caller, so read
 * it once high up and pass the result down rather than calling it per row. */
export function useIsMobile(): boolean {
  const query = "(max-width: 639px)";
  const [mobile, setMobile] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const onChange = () => setMobile(mq.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);
  return mobile;
}

/**
 * Popup panel rendered in a portal so it is never clipped by an ancestor with
 * `overflow-hidden` (the item list card) or a scroll container. It anchors to
 * the trigger button and flips up / clamps horizontally to stay on screen.
 */
/**
 * Dismiss-on-backdrop that survives a text selection.
 *
 * A click is dispatched on the nearest common ancestor of where the press
 * started and where it ended. Selecting text in a field and releasing outside
 * the panel therefore fires `click` on the backdrop itself — which used to
 * close the dialog and throw away what the user was doing.
 *
 * So the press ORIGIN decides: the backdrop closes only when the gesture both
 * started and ended on it.
 */
function useBackdropDismiss(onDismiss: () => void, enabled = true) {
  const pressedOnBackdrop = useRef(false);
  return {
    onPointerDown: (e: React.PointerEvent) => {
      pressedOnBackdrop.current = e.target === e.currentTarget;
    },
    onClick: (e: React.MouseEvent) => {
      const startedOnBackdrop = pressedOnBackdrop.current;
      pressedOnBackdrop.current = false;
      if (!enabled) return;
      // Released over the panel, or the gesture began inside it: not a dismiss.
      if (e.target !== e.currentTarget || !startedOnBackdrop) return;
      onDismiss();
    },
  };
}

export function DropMenu({
  children,
  onClose,
  anchorRef,
  width = 208,
  // Default sized for a ~6-entry action menu; taller panels pass their own.
  estHeight = 44 * 6 + 8,
}: {
  children: ReactNode;
  onClose: () => void;
  anchorRef: React.RefObject<HTMLElement>;
  width?: number;
  estHeight?: number;
}) {
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const backdrop = useBackdropDismiss(onClose);

  useLayoutEffect(() => {
    const anchor = anchorRef.current;
    if (!anchor) return;
    const place = () => {
      const r = anchor.getBoundingClientRect();
      const margin = 8;
      // Measure the menu's REAL height (it is already in the DOM, parked
      // off-screen on the first pass) instead of guessing from an item count:
      // a menu with more entries than the guess used to overflow the bottom of
      // the screen, hiding its last action (Elimina). `estHeight` stays only as
      // the fallback for the very first paint before the ref is set.
      const capped = Math.min(estHeight, window.innerHeight * 0.7);
      const h = menuRef.current?.offsetHeight || capped;
      let top = r.bottom + 4;
      if (top + h > window.innerHeight - margin) {
        const above = r.top - h - 4;
        // Prefer flipping above the anchor; if it doesn't fit there either,
        // clamp so the whole panel stays on screen (it scrolls past 70vh).
        top = above >= margin ? above : Math.max(margin, window.innerHeight - margin - h);
      }
      let left = r.right - width;
      left = Math.min(Math.max(margin, left), window.innerWidth - width - margin);
      setPos({ top, left });
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [anchorRef, width, estHeight]);

  return createPortal(
    <>
      <div className="fixed inset-0 z-40" {...backdrop} />
      <div
        ref={menuRef}
        className="anim-menu fixed z-50 max-h-[70vh] overflow-y-auto rounded-xl border border-slate-200 bg-white py-1 shadow-lg dark:border-slate-700 dark:bg-slate-800"
        style={{ top: pos?.top ?? -9999, left: pos?.left ?? -9999, width }}
      >
        {children}
      </div>
    </>,
    document.body
  );
}

function formatDate(iso: string): string {
  return new Date(iso.endsWith("Z") ? iso : iso + "Z").toLocaleString("it-IT");
}

/** Traceability block shown on every item's detail dialog: who created it and
 * when, and who last modified it and when. Values come from the server. */
export function AuditInfo({ item }: { item: VaultItem }) {
  const emailOf = useEmailLookup();
  // The email goes on its own line under the name: display names repeat, and
  // "who touched this" is exactly where knowing which account matters.
  const line = (label: string, when: string, who: string | null, whoId: number | null) => {
    const email = emailOf(whoId);
    return (
      <div className="flex justify-between gap-2">
        <span>{label}</span>
        <span className="min-w-0 text-right">
          <span className="block">
            {formatDate(when)}
            {who ? ` · ${who}` : ""}
          </span>
          {who && email && email !== who && (
            <span className="block truncate text-slate-400">{email}</span>
          )}
        </span>
      </div>
    );
  };
  return (
    <div className="space-y-1 rounded-lg border border-slate-200 p-3 text-xs text-slate-500 dark:border-slate-700">
      {line("Creato", item.created_at, item.created_by, item.created_by_id)}
      {line("Ultima modifica", item.updated_at, item.updated_by, item.updated_by_id)}
    </div>
  );
}

/** Reusable "hidden item" checkbox — shown when creating folders, credentials
 * and notes. Hidden items stay invisible to admins (excluded from auto-share). */
export function HiddenToggle({
  checked,
  onChange,
  label = "Elemento nascosto",
  disabled = false,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label?: string;
  disabled?: boolean;
}) {
  return (
    <label
      className={`flex items-start gap-2.5 rounded-lg border border-slate-200 p-3 dark:border-slate-700 ${
        disabled ? "opacity-70" : "cursor-pointer"
      }`}
    >
      <input
        type="checkbox"
        className="mt-0.5 h-4 w-4 accent-accent-600"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className="text-sm">
        <span className="flex items-center gap-1.5 font-medium">
          <EyeOff size={14} /> {label}
        </span>
        <span className="mt-0.5 block text-xs text-slate-400">
          {disabled
            ? "Obbligatorio: gli elementi in una cartella nascosta sono sempre nascosti."
            : "Privato: visibile solo a te, nascosto agli amministratori e non condivisibile."}
        </span>
      </span>
    </label>
  );
}

// Open modals, innermost last: Esc closes only the topmost one, and the page
// stays scroll-locked until the last one closes.
const modalStack: object[] = [];

/** Modal: centered dialog on desktop, full-screen sheet on mobile. */
export function Modal({
  title,
  onClose,
  children,
  wide,
  busy,
  closeOnlyWithX,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
  /** While true a write is in flight: the dialog can't be dismissed (X,
      backdrop, Esc) so it never closes mid-mutation, and the header shows a
      spinner. */
  busy?: boolean;
  /** Only the X (or the dialog's own buttons) closes it: a stray click on
      the backdrop or Esc must not throw away a code being typed. */
  closeOnlyWithX?: boolean;
}) {
  const backdrop = useBackdropDismiss(onClose, !busy && !closeOnlyWithX);
  const self = useRef({}).current;

  useEffect(() => {
    modalStack.push(self);
    document.body.style.overflow = "hidden";
    return () => {
      modalStack.splice(modalStack.indexOf(self), 1);
      if (!modalStack.length) document.body.style.overflow = "";
    };
  }, [self]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // defaultPrevented: the dialog above already took this Esc and may have
      // unmounted (making this one topmost) before this listener runs.
      if (e.key !== "Escape" || e.defaultPrevented || modalStack[modalStack.length - 1] !== self) return;
      e.preventDefault();
      if (!busy && !closeOnlyWithX) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, busy, closeOnlyWithX, self]);

  return (
    <div
      className="anim-fade fixed inset-0 z-50 flex items-end justify-center bg-black/50 sm:items-center sm:p-4"
      {...backdrop}
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className={`anim-modal flex max-h-[100dvh] w-full flex-col bg-white shadow-xl dark:bg-slate-900 sm:max-h-[85vh] sm:rounded-xl ${
          wide ? "sm:max-w-3xl" : "sm:max-w-lg"
        } h-full sm:h-auto`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <h2 className="flex items-center gap-2 text-lg font-semibold">
            {busy && <Spinner />}
            {title}
          </h2>
          <button
            className="btn-ghost -mr-2 !min-h-[40px] !px-2 disabled:opacity-40"
            onClick={onClose}
            disabled={busy}
            aria-label="Chiudi"
          >
            <X size={20} />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-4">{children}</div>
      </div>
    </div>
  );
}

/** A save refused because someone else saved the item first (HTTP 409 from
 * the server: `data` is set, unlike the client's own "session changed" 409). */
export function isVersionConflict(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409 && e.data !== null;
}

/** Shown in an edit dialog after isVersionConflict: nothing was saved, and
 * retrying the same version would fail forever. */
export function ConflictNotice({ onReload }: { onReload: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollIntoView({ block: "nearest" });
  }, []);
  return (
    <div ref={ref} role="alert" className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-900/30 dark:text-amber-100">
      <p>
        Qualcun altro ha salvato questo elemento mentre lo modificavi: le tue modifiche <strong>non sono state salvate</strong>.
      </p>
      <button
        type="button"
        className="btn-secondary mt-2"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await onReload();
          } catch (e: any) {
            toast.error(e?.message ?? "Aggiornamento non riuscito.");
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy && <Spinner />} Carica la versione aggiornata
      </button>
    </div>
  );
}

/** Small inline spinner for in-flight actions. */
export function Spinner({ className = "" }: { className?: string }) {
  return (
    <span
      className={`inline-block h-4 w-4 shrink-0 animate-spin rounded-full border-2 border-current border-t-transparent ${className}`}
      role="status"
      aria-label="Attendi"
    />
  );
}

export function ConfirmDialog({
  title,
  message,
  confirmLabel = "Conferma",
  /** Label shown next to the spinner while the action runs — e.g. "Spostamento…".
      Defaults to the confirm label. */
  busyLabel,
  danger,
  onConfirm,
  onClose,
}: {
  title: string;
  message: string;
  confirmLabel?: string;
  busyLabel?: string;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <Modal title={title} onClose={onClose} busy={busy}>
      <p className="text-sm text-slate-600 dark:text-slate-300">{message}</p>
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn-secondary" onClick={onClose} disabled={busy}>
          Annulla
        </button>
        <button
          className={danger ? "btn-danger" : "btn-primary"}
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await onConfirm();
              onClose();
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy ? (
            <>
              <Spinner /> {busyLabel ?? confirmLabel}
            </>
          ) : (
            confirmLabel
          )}
        </button>
      </div>
    </Modal>
  );
}

export function Toasts() {
  const toasts = useToastStore((s) => s.toasts);
  const dismiss = useToastStore((s) => s.dismiss);
  const colors = {
    success: "bg-accent-600 text-white",
    error: "bg-red-600 text-white",
    info: "bg-slate-800 text-white dark:bg-slate-700",
  };
  return (
    <div aria-live="polite" className="pointer-events-none fixed bottom-20 left-1/2 z-[60] flex w-[92%] max-w-sm -translate-x-1/2 flex-col gap-2 sm:bottom-6">
      {toasts.map((t) => (
        <button
          key={t.id}
          onClick={() => dismiss(t.id)}
          className={`anim-toast pointer-events-auto rounded-lg px-4 py-3 text-sm shadow-lg ${colors[t.kind]}`}
        >
          {t.message}
        </button>
      ))}
    </div>
  );
}

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`skeleton ${className}`} />;
}

export function SkeletonList({ rows = 6 }: { rows?: number }) {
  return (
    <div className="space-y-2 p-2">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex items-center gap-3 p-2">
          <Skeleton className="h-9 w-9 rounded-lg" />
          <div className="flex-1 space-y-1.5">
            <Skeleton className="h-3.5 w-1/2" />
            <Skeleton className="h-3 w-1/3" />
          </div>
        </div>
      ))}
    </div>
  );
}

/** Lightweight windowed list: renders only visible rows for large folders. */
export function VirtualList<T>({
  items,
  rowHeight,
  render,
  threshold = 80,
}: {
  items: T[];
  rowHeight: number;
  render: (item: T, index: number) => ReactNode;
  threshold?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  // First paint guesses the window from the viewport (the list is capped at
  // 70vh) instead of mounting `threshold` rows only to throw most of them away
  // once measured: on a 2000-item folder that was the cost of every search and
  // every expand.
  const [range, setRange] = useState(() => ({
    start: 0,
    end: Math.min(threshold, Math.ceil((window.innerHeight * 0.7) / rowHeight) + 10),
  }));

  useLayoutEffect(() => {
    if (items.length <= threshold) return;
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const scrollTop = el.scrollTop;
      const height = el.clientHeight;
      const start = Math.max(0, Math.floor(scrollTop / rowHeight) - 10);
      const end = Math.min(items.length, Math.ceil((scrollTop + height) / rowHeight) + 10);
      // Most scroll events stay inside the rows already mounted: no re-render.
      setRange((r) => (r.start === start && r.end === end ? r : { start, end }));
    };
    update();
    el.addEventListener("scroll", update, { passive: true });
    return () => el.removeEventListener("scroll", update);
  }, [items.length, rowHeight, threshold]);

  if (items.length <= threshold) {
    return <div>{items.map((it, i) => render(it, i))}</div>;
  }
  return (
    <div ref={ref} className="max-h-[70vh] overflow-y-auto">
      <div style={{ height: items.length * rowHeight, position: "relative" }}>
        <div style={{ position: "absolute", top: range.start * rowHeight, left: 0, right: 0 }}>
          {items.slice(range.start, range.end).map((it, i) => render(it, range.start + i))}
        </div>
      </div>
    </div>
  );
}
