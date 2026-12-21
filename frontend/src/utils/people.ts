import { useMemo } from "react";
import { useVaultStore } from "../store/vaultStore";

/**
 * Resolve a user's email from their id, against the cached directory.
 *
 * Display names are not unique — two people can be "Mario Rossi" — so anywhere
 * the UI names a person it also shows their email. Returns a lookup rather than
 * a value so a list can resolve every row without a hook per row.
 */
export function useEmailLookup(): (userId: number | null | undefined) => string | undefined {
  const users = useVaultStore((s) => s.users);
  return useMemo(() => {
    const byId = new Map(users.map((u) => [u.id, u.email]));
    return (userId) => (userId == null ? undefined : byId.get(userId));
  }, [users]);
}

/** Display name for an id, falling back to the email when there is no name. */
export function useNameLookup(): (userId: number | null | undefined) => string | undefined {
  const users = useVaultStore((s) => s.users);
  return useMemo(() => {
    const byId = new Map(users.map((u) => [u.id, u.display_name || u.email]));
    return (userId) => (userId == null ? undefined : byId.get(userId));
  }, [users]);
}
