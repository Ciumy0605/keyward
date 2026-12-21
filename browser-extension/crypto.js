/**
 * Vanilla-JS replica of the frontend crypto (Web Crypto API, zero npm deps).
 * Formats are identical to frontend/src/crypto/vaultCrypto.ts:
 * - public key:            base64(SPKI DER)
 * - encrypted private key: JSON {v, kdf, iter, salt, iv, ct}
 * - wrapped item-key:      base64(RSA-OAEP-SHA256(raw AES key))
 * - payload ciphertext:    JSON {v, iv, ct}  (AES-GCM-256)
 * - hybrid wrap:           JSON {v, key, iv, ct}
 */

export function b64decode(s) {
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function b64encode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

/** Export/import the RSA private key so it can be reused to re-decrypt the
 * vault on background refresh without asking the password again. The export is
 * kept only in chrome.storage.session (memory-backed, extension contexts only),
 * next to the already decrypted credentials, and wiped on lock. The imported
 * copy is non-extractable: nothing downstream needs to export it again. */
export async function exportPrivateKeyB64(privateKey) {
  return b64encode(await crypto.subtle.exportKey("pkcs8", privateKey));
}

export async function importPrivateKeyB64(b64) {
  return crypto.subtle.importKey(
    "pkcs8",
    b64decode(b64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"]
  );
}

async function deriveAesKey(password, salt, iterations) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}

export async function decryptPrivateKey(blob, password) {
  const data = JSON.parse(blob);
  const aes = await deriveAesKey(password, b64decode(data.salt), data.iter);
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(data.iv) },
    aes,
    b64decode(data.ct)
  );
  return crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true, // extractable: allows re-persisting into session storage for refresh
    ["decrypt"]
  );
}

export async function unwrapKey(privateKey, wrappedB64) {
  const raw = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    b64decode(wrappedB64)
  );
  return new Uint8Array(raw);
}

async function importAesRaw(raw) {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
}

export async function decryptPayload(rawKey, blob) {
  const data = JSON.parse(blob);
  const key = await importAesRaw(rawKey);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(data.iv) },
    key,
    b64decode(data.ct)
  );
  return new Uint8Array(pt);
}

export async function decryptJson(rawKey, blob) {
  return JSON.parse(new TextDecoder().decode(await decryptPayload(rawKey, blob)));
}

/** Unwrap a group private key (hybrid format) into a usable CryptoKey. */
export async function hybridUnwrapPrivateKey(privateKey, blob) {
  const data = JSON.parse(blob);
  const aesRaw = await unwrapKey(privateKey, data.key);
  const aes = await importAesRaw(aesRaw);
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(data.iv) },
    aes,
    b64decode(data.ct)
  );
  return crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"]
  );
}

/**
 * Login secret, scheme 2: the key the server receives instead of the password.
 * MUST match frontend/src/crypto/authKey.ts and backend/app/security.py
 * (derive_auth_key) byte for byte — see the reference vector in
 * backend/tests/test_auth_scheme.py.
 */
export const AUTH_KDF_ITERATIONS = 600000;
const AUTH_SALT_PREFIX = "keyward-auth-v2|";

export async function authSaltFor(email) {
  const enc = new TextEncoder();
  return crypto.subtle.digest("SHA-256", enc.encode(AUTH_SALT_PREFIX + email.trim().toLowerCase()));
}

export async function deriveAuthKey(email, password) {
  const enc = new TextEncoder();
  const salt = await authSaltFor(email);
  const material = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: AUTH_KDF_ITERATIONS, hash: "SHA-256" },
    material,
    256
  );
  return b64encode(bits);
}
