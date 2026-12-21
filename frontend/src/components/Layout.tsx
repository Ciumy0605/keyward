import { ReactNode, useState } from "react";
import { NavLink, Link } from "react-router-dom";
import {
  FolderLock,
  Users,
  Upload,
  Settings,
  UserCog,
  Moon,
  Sun,
  Lock,
  LogOut,
  ScrollText,
  CloudOff,
  ChevronLeft,
  ChevronRight,
} from "lucide-react";
import { useAuthStore } from "../store/authStore";
import { useThemeStore } from "../store/themeStore";
import { useVaultStore } from "../store/vaultStore";
import { Toasts } from "./ui";
import { useLogout } from "./LogoutDialog";
import { Wordmark, KeyGlyph } from "./Wordmark";
import ReauthGate from "./vault/ReauthGate";
import EmailCodeGate from "./EmailCodeGate";
import GlobalDropZone from "./GlobalDropZone";

// `offline: false` marks the sections that need the server. They stay visible
// but dimmed, so the sidebar shows what exists rather than rearranging itself
// when the network drops.
const navItems = [
  { to: "/", label: "Vault", icon: FolderLock, offline: true },
  { to: "/groups", label: "Gruppi", icon: Users, offline: false },
  { to: "/import", label: "Import", icon: Upload, offline: false },
  { to: "/users", label: "Utenti", icon: UserCog, adminOnly: true, offline: false },
  { to: "/settings", label: "Altro", icon: Settings, offline: true },
];

export default function Layout({ children }: { children: ReactNode }) {
  const user = useAuthStore((s) => s.user);
  const { theme, toggle } = useThemeStore();
  const lock = useVaultStore((s) => s.lock);
  const locked = useVaultStore((s) => s.locked);
  const offline = useVaultStore((s) => s.offline);
  const loggingOut = useAuthStore((s) => s.loggingOut);

  // Persist the rail state so a user who wants the compact sidebar keeps it
  // across reloads instead of re-collapsing it every visit.
  const [collapsed, setCollapsed] = useState(
    () => localStorage.getItem("sidebarCollapsed") === "1",
  );
  const toggleCollapsed = () =>
    setCollapsed((c) => {
      const next = !c;
      localStorage.setItem("sidebarCollapsed", next ? "1" : "0");
      return next;
    });

  // With an offline copy on this device, logging out asks whether to keep it
  // (see LogoutDialog). Offline that matters most: without the copy there is
  // no server to sign back in against. Never silently prevented, since wiping
  // a machine being handed over is a legitimate reason to log out.
  const { request: requestLogout, dialog: logoutDialog } = useLogout();

  const visible = navItems.filter((n) => !n.adminOnly || user?.role === "admin");

  // The mobile bottom bar has no room for a separate audit block like the
  // sidebar, so append it here for admins (short label to keep the row tidy).
  const mobileNav =
    user?.role === "admin"
      ? [...visible, { to: "/audit", label: "Audit", icon: ScrollText, offline: false }]
      : visible;

  const linkClass = ({ isActive }: { isActive: boolean }) =>
    `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
      isActive
        ? "bg-accent-600/10 text-accent-600 dark:text-accent-500"
        : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
    }`;

  // Labels stay mounted and fade/clip instead of unmounting, and the icons keep
  // a fixed left position — nothing reflows mid-transition, so the width tween
  // is the only thing moving and it reads as smooth rather than jumpy.
  const labelClass = (extra = "") =>
    `whitespace-nowrap transition-opacity duration-200 ${
      collapsed ? "opacity-0" : "opacity-100"
    } ${extra}`;

  return (
    <div className="flex min-h-dvh">
      {/* Desktop sidebar */}
      <aside
        className={`relative hidden shrink-0 flex-col border-r border-slate-200 bg-white p-4 transition-[width] duration-300 ease-in-out dark:border-slate-800 dark:bg-slate-900 md:sticky md:top-0 md:flex md:h-dvh ${
          collapsed ? "w-[4.5rem]" : "w-60"
        }`}
      >
        {/* Floating collapse chip — sits on the right border so it stays put
            while the sidebar width tweens. Lives outside the clipped content
            wrapper so it can overhang the edge. */}
        <button
          className="absolute -right-3 top-5 z-10 flex h-6 w-6 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-500 shadow-sm transition-colors hover:bg-slate-100 hover:text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
          onClick={toggleCollapsed}
          aria-label={collapsed ? "Espandi barra laterale" : "Comprimi barra laterale"}
          title={collapsed ? "Espandi" : "Comprimi"}
        >
          {collapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
        </button>

        <div className="flex min-h-0 flex-1 flex-col overflow-x-hidden">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-accent-600">
            <KeyGlyph className="h-[0.85rem] w-[0.95rem] text-white" />
          </div>
          <div className={labelClass("min-w-0 flex-1 overflow-hidden")}>
            <div className="truncate text-base font-bold lowercase leading-tight tracking-[-0.02em] text-slate-800 dark:text-slate-100">
              keyward
            </div>
            <div className="truncate text-xs text-slate-400">Password vault</div>
          </div>
        </div>
        <nav className="thin-scroll min-h-0 flex-1 space-y-1 overflow-y-auto overflow-x-hidden">
          {visible.map((n) => {
            const unavailable = offline && !n.offline;
            return (
              <NavLink
                key={n.to}
                to={n.to}
                className={linkClass}
                end={n.to === "/"}
                aria-disabled={unavailable}
                title={unavailable ? "Non disponibile offline" : collapsed ? n.label : undefined}
              >
                <n.icon size={19} className={`shrink-0 ${unavailable ? "opacity-40" : ""}`} />
                <span className={labelClass(unavailable ? "opacity-40" : "")}>{n.label}</span>
              </NavLink>
            );
          })}
          {user?.role === "admin" && (
            <NavLink
              to="/audit"
              className={linkClass}
              aria-disabled={offline}
              title={offline ? "Non disponibile offline" : collapsed ? "Audit log" : undefined}
            >
              <ScrollText size={19} className={`shrink-0 ${offline ? "opacity-40" : ""}`} />
              <span className={labelClass(offline ? "opacity-40" : "")}>Audit log</span>
            </NavLink>
          )}
        </nav>
        <div className="shrink-0 space-y-1 border-t border-slate-200 pt-3 dark:border-slate-800">
          <p className={`truncate px-3 text-xs text-slate-400 ${labelClass()}`}>{user?.email}</p>
          {!locked && (
            <button
              className="btn-ghost w-full !justify-start"
              onClick={lock}
              title={collapsed ? "Blocca vault" : undefined}
            >
              <Lock size={18} className="shrink-0" /> <span className={labelClass()}>Blocca vault</span>
            </button>
          )}
          <button
            className="btn-ghost w-full !justify-start"
            onClick={toggle}
            title={collapsed ? (theme === "dark" ? "Tema chiaro" : "Tema scuro") : undefined}
          >
            {theme === "dark" ? <Sun size={18} className="shrink-0" /> : <Moon size={18} className="shrink-0" />}
            <span className={labelClass()}>{theme === "dark" ? "Tema chiaro" : "Tema scuro"}</span>
          </button>
          <button
            className="btn-ghost w-full !justify-start"
            onClick={requestLogout}
            disabled={loggingOut}
            title={collapsed ? "Esci" : undefined}
          >
            <LogOut size={18} className="shrink-0" /> <span className={labelClass()}>Esci</span>
          </button>
          <Link
            to="/privacy"
            className={`block px-3 pt-1 text-[10px] text-slate-300 hover:text-slate-500 dark:text-slate-600 dark:hover:text-slate-400 ${labelClass()}`}
          >
            Privacy &amp; conformità
          </Link>
        </div>
        </div>
      </aside>

      {/* Main */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile top bar */}
        <header className="flex items-center justify-between border-b border-slate-200 bg-white px-4 py-2.5 dark:border-slate-800 dark:bg-slate-900 md:hidden">
          <div className="flex items-center">
            <Wordmark className="text-lg" />
          </div>
          <div className="flex items-center gap-1">
            {!locked && (
              <button className="btn-ghost !min-h-[40px] !px-2.5" onClick={lock} aria-label="Blocca vault">
                <Lock size={19} />
              </button>
            )}
            <button className="btn-ghost !min-h-[40px] !px-2.5" onClick={toggle} aria-label="Cambia tema">
              {theme === "dark" ? <Sun size={19} /> : <Moon size={19} />}
            </button>
          </div>
        </header>

        <OfflineBanner />

        {/* Percentuale dello spazio libero: margini che crescono con lo schermo, tetto per i monitor molto larghi. */}
        <main className="mx-auto w-full max-w-[1760px] flex-1 px-3 pb-24 pt-4 sm:px-6 md:pb-8 lg:w-[92%] 2xl:w-[85%]">
          {children}
        </main>

        {/* Mobile bottom nav */}
        <nav className="fixed bottom-0 left-0 right-0 z-40 flex border-t border-slate-200 bg-white pb-[env(safe-area-inset-bottom)] dark:border-slate-800 dark:bg-slate-900 md:hidden">
          {mobileNav.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.to === "/"}
              className={({ isActive }) =>
                `flex min-h-[56px] flex-1 flex-col items-center justify-center gap-0.5 text-[11px] font-medium ${
                  isActive ? "text-accent-600 dark:text-accent-500" : "text-slate-500 dark:text-slate-400"
                }`
              }
            >
              <n.icon size={21} />
              {n.label}
            </NavLink>
          ))}
        </nav>
      </div>
      <Toasts />
      <ReauthGate />
      <EmailCodeGate />
      <GlobalDropZone />
      {logoutDialog}
      {loggingOut && <LogoutOverlay />}
    </div>
  );
}

/** Says, without being dismissible, that what is on screen is a local copy and
 * that nothing can be changed. Read-only is enforced in the store either way —
 * this exists so a failed save is never a surprise. */
function OfflineBanner() {
  const offline = useVaultStore((s) => s.offline);
  const savedAt = useVaultStore((s) => s.offlineSavedAt);
  if (!offline) return null;
  const age = savedAt ? new Date(savedAt).toLocaleString("it-IT", { dateStyle: "short", timeStyle: "short" }) : null;
  return (
    <div className="flex items-start gap-2 border-b border-amber-200 bg-amber-50 px-4 py-2 text-xs text-amber-900 dark:border-amber-900/50 dark:bg-amber-950/40 dark:text-amber-200">
      <CloudOff size={15} className="mt-px shrink-0" />
      <p>
        <strong>Modalità offline — sola lettura.</strong> Copia locale
        {age ? ` aggiornata al ${age}` : ""}. Le modifiche saranno possibili al ripristino della
        connessione.
      </p>
    </div>
  );
}

/** Full-screen fade shown while the session is being torn down, so logout reads
 * as a deliberate transition instead of an instant jump to the login page. */
function LogoutOverlay() {
  return (
    <div className="anim-fade fixed inset-0 z-[60] flex flex-col items-center justify-center gap-4 bg-slate-950/70 backdrop-blur-sm">
      <div className="h-10 w-10 animate-spin rounded-full border-2 border-white/30 border-t-white" />
      <p className="text-sm font-medium text-white/90">Disconnessione in corso…</p>
    </div>
  );
}
