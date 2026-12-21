import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuthStore } from "../store/authStore";
import { useVaultStore } from "../store/vaultStore";
import * as offlineDb from "../offline/db";
import { ConfirmDialog } from "./ui";

/**
 * Logging out, shared by the sidebar and Settings.
 *
 * What happens to the offline copy is a setting (Settings → Accesso offline →
 * "Mantieni la copia anche dopo l'uscita", off by default), not a question at
 * every logout. Off: the copy goes with the session, which is what a shared PC
 * needs. On: it stays, still encrypted, opened only with the master password
 * from the login screen, gone after its 7-day TTL or at the next login of
 * another account.
 *
 * The one question left is the old warning for logging out WITHOUT a network
 * while the copy would be wiped: there is no server to sign back in against,
 * so that locks the user out until the network returns. Never silently
 * prevented, since wiping a machine being handed over is a legitimate reason.
 */
export function useLogout() {
  const logout = useAuthStore((s) => s.logout);
  const endSession = useVaultStore((s) => s.endSession);
  const offline = useVaultStore((s) => s.offline);
  const navigate = useNavigate();
  const [asking, setAsking] = useState(false);

  const keepOffline = () => offlineDb.isOfflineEnabled() && offlineDb.isKeepOnLogout();

  const run = async () => {
    endSession();
    await logout({ keepOffline: keepOffline() }); // sets loggingOut -> overlay fades in
    // Let the overlay play briefly before the route swap so logout never feels
    // like an abrupt cut.
    setTimeout(() => navigate("/login"), 450);
  };

  const request = async () => {
    if (offline && !keepOffline()) setAsking(true);
    else await run();
  };

  const dialog = asking ? (
    <ConfirmDialog
      title="Uscire senza connessione?"
      message="La copia locale verrà eliminata e, finché la rete non torna disponibile, non sarà possibile rientrare né consultare il vault da questo dispositivo. Per conservarla attiva «Mantieni la copia anche dopo l'uscita» in Impostazioni → Accesso offline."
      confirmLabel="Esci comunque"
      danger
      onConfirm={run}
      onClose={() => setAsking(false)}
    />
  ) : null;

  return { request, dialog };
}
