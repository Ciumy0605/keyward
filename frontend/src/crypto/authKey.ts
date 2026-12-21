/**
 * Login secret, scheme 2: what the server receives instead of the password.
 *
 * The password unlocks the private key (vaultCrypto.decryptPrivateKey). If the
 * same password is what logs in, the server — or anything reading the traffic
 * after TLS ends — holds the one secret that opens the vault. So the client
 * derives an *auth key* from it and sends only that; the vault key keeps its
 * own random salt, so the auth key opens nothing.
 *
 * MUST stay byte-for-byte identical to backend/app/security.py
 * (derive_auth_key) and browser-extension/crypto.js — pinned by the reference
 * vector in backend/tests/test_auth_scheme.py.
 */
import { b64encode } from "./vaultCrypto";

export const AUTH_KDF_ITERATIONS = 600_000;
const SALT_PREFIX = "keyward-auth-v2|";

/*
 * No deadline for moving old accounts. There was one (31/12/2026), after which
 * an account that had not logged in would have needed a password reset; the
 * owner wants no user to ever have to do anything, so an old account moves at
 * its first login whenever that is. What the deadline bounded — a compromised
 * server pretending an account is old to be sent the password — is bounded
 * instead by the server's own `legacy` answer and by the per-device record of
 * accounts already seen moved. For the web app it adds nothing anyway: a server
 * able to lie here can also serve a page that reads the password field.
 */

const enc = new TextEncoder();

export async function deriveAuthKey(email: string, password: string): Promise<string> {
  const salt = await crypto.subtle.digest("SHA-256", enc.encode(SALT_PREFIX + email.trim().toLowerCase()));
  const material = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: AUTH_KDF_ITERATIONS, hash: "SHA-256" },
    material,
    256
  );
  return b64encode(bits);
}

// Accounts this device has seen on scheme 2. Once seen, the plain password is
// never sent for them again from here, whatever the server answers. Stored as a
// hash of the address, not the address.
const MIGRATED_KEY = "keyward.authV2";

async function emailTag(email: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(SALT_PREFIX + email.trim().toLowerCase()));
  return b64encode(digest).slice(0, 16);
}

function readTags(): string[] {
  try {
    const raw = localStorage.getItem(MIGRATED_KEY);
    return raw ? (JSON.parse(raw) as string[]) : [];
  } catch {
    return [];
  }
}

export async function markMigrated(email: string): Promise<void> {
  const tag = await emailTag(email);
  const tags = readTags();
  if (tags.includes(tag)) return;
  try {
    localStorage.setItem(MIGRATED_KEY, JSON.stringify([...tags, tag].slice(-50)));
  } catch {
    /* private mode: the server's `legacy` answer still decides */
  }
}

/** May this client still send the plain password for `email`? */
export async function legacyAllowed(email: string): Promise<boolean> {
  return !readTags().includes(await emailTag(email));
}

export type SecretFields = { password: string; scheme: 1 | 2; legacy_password?: string };

/**
 * The fields that carry a secret to the server: always the auth key.
 *
 * There used to be a fallback to the plain password when /api/health said the
 * server predated scheme 2 — for the minutes of a deploy in which a new page
 * could meet an old backend. That moment is past, and the fallback meant that a
 * server merely CLAIMING to be old received the password.
 */
export async function secretFields(email: string, password: string): Promise<SecretFields> {
  return { password: await deriveAuthKey(email, password), scheme: 2 };
}

/** The server's answer to a failed scheme-2 login: may a retry with the
 * password help, i.e. is this account still on the old hash? Read from the
 * 401 body (`legacy`). The server makes the answer up — stably — for addresses
 * with no account, so it says nothing about who is registered. Missing (an
 * older backend) counts as "yes", which is how every client behaved before. */
export function serverSaysLegacy(data: Record<string, unknown> | null | undefined): boolean {
  return !data || data.legacy !== false;
}

/**
 * Secret fields for an operation by a logged-in user (MFA, password change).
 * A session opened before the account moved to scheme 2 still has the old hash
 * behind it: the password goes along, once, so the server can move it.
 */
export async function currentSecretFields(
  user: { email: string; auth_scheme?: number },
  password: string
): Promise<SecretFields> {
  const fields = await secretFields(user.email, password);
  if (fields.scheme === 2 && user.auth_scheme !== 2 && (await legacyAllowed(user.email))) {
    return { ...fields, legacy_password: password };
  }
  return fields;
}
