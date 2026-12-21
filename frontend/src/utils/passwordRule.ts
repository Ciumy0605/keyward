/**
 * Rule for a NEW account password (activation, registration, reset, change).
 * The password is derived client-side and also unlocks the vault, so the
 * server never sees it: this is the only place a weak one can be refused.
 * Never applied at login or unlock — an existing password is what it is.
 */

export const PASSWORD_RULE =
  "Almeno 10 caratteri e almeno 6 diversi. Non sono accettate password di sole cifre, sequenze (abcdef, 123456, qwerty) o che contengono il tuo indirizzo email.";

const ROWS = ["abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];

/** Why `pw` is refused as a new password, or null when it is acceptable. */
export function weakPasswordReason(pw: string, email?: string | null): string | null {
  if (pw.length < 10) return "La password deve avere almeno 10 caratteri.";
  const lower = pw.toLowerCase();
  if (new Set(lower).size < 6) return "La password è troppo ripetitiva: usa almeno 6 caratteri diversi.";
  if (/^\d+$/.test(pw)) return "La password non può essere di sole cifre.";
  // A run of 6+ from a keyboard row or the alphabet (either direction) that
  // makes up more than half of the letters and digits.
  const letters = lower.replace(/[^a-z0-9]/g, "");
  for (const row of ROWS) {
    for (const r of [row, [...row].reverse().join("")]) {
      for (let len = 6; len <= r.length; len++) {
        for (let i = 0; i + len <= r.length; i++) {
          if (len * 2 > letters.length && letters.includes(r.slice(i, i + len))) {
            return "La password è una sequenza troppo semplice (abcdef, 123456, qwerty…).";
          }
        }
      }
    }
  }
  const local = (email ?? "").split("@")[0].toLowerCase();
  if (local.length >= 3 && lower.includes(local)) {
    return "La password non può contenere il tuo indirizzo email.";
  }
  return null;
}
