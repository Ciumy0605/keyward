/**
 * Client-side E2E crypto. The server only ever sees ciphertext.
 *
 * Formats (shared with the backend tests and the browser extension):
 * - public key:            base64(SPKI DER)
 * - encrypted private key: JSON {v:1, kdf:"PBKDF2-SHA256", iter, salt, iv, ct}
 * - wrapped item-key:      base64(RSA-OAEP-SHA256(raw 32-byte AES key))
 * - payload ciphertext:    JSON {v:1, iv, ct}   (AES-GCM-256)
 * - hybrid wrap:           JSON {v:1, key: RSA-wrapped AES key, iv, ct}
 */

export const KDF_ITERATIONS = 600_000;

const enc = new TextEncoder();
const dec = new TextDecoder();

// Native base64 where the browser has it: same standard padded alphabet, but a
// 5 MB attachment encodes in ~5 ms instead of ~300 ms blocking the main thread.
type NativeB64 = { toBase64?: () => string };
const nativeFromBase64 = (Uint8Array as unknown as { fromBase64?: (s: string) => Uint8Array })
  .fromBase64;

export function b64encode(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (typeof (bytes as NativeB64).toBase64 === "function") return (bytes as NativeB64).toBase64!();
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function b64decode(s: string): Uint8Array {
  if (nativeFromBase64) return nativeFromBase64.call(Uint8Array, s);
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

// ---------- KDF ----------

async function deriveAesKey(
  password: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

// ---------- RSA keypair ----------

export interface Keypair {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

const RSA_PARAMS: RsaHashedKeyGenParams = {
  name: "RSA-OAEP",
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};

export async function generateKeypair(): Promise<Keypair> {
  const kp = await crypto.subtle.generateKey(RSA_PARAMS, true, ["encrypt", "decrypt"]);
  return { privateKey: kp.privateKey, publicKey: kp.publicKey };
}

export async function exportPublicKey(key: CryptoKey): Promise<string> {
  return b64encode(await crypto.subtle.exportKey("spki", key));
}

export async function importPublicKey(b64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "spki",
    b64decode(b64) as BufferSource,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["encrypt"]
  );
}

export async function importPrivateKeyPkcs8(pkcs8: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "pkcs8",
    pkcs8 as BufferSource,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["decrypt"]
  );
}

// ---------- Private key at rest (wrapped with password-derived key) ----------

export async function encryptPrivateKey(
  privateKey: CryptoKey,
  password: string,
  iterations: number = KDF_ITERATIONS
): Promise<string> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const aes = await deriveAesKey(password, salt, iterations);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", privateKey);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, aes, pkcs8);
  return JSON.stringify({
    v: 1,
    kdf: "PBKDF2-SHA256",
    iter: iterations,
    salt: b64encode(salt),
    iv: b64encode(iv),
    ct: b64encode(ct),
  });
}

export async function decryptPrivateKey(blob: string, password: string): Promise<CryptoKey> {
  const data = JSON.parse(blob);
  const aes = await deriveAesKey(password, b64decode(data.salt), data.iter);
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(data.iv) as BufferSource },
    aes,
    b64decode(data.ct) as BufferSource
  );
  return importPrivateKeyPkcs8(new Uint8Array(pkcs8));
}

// ---------- Item keys ----------

export function newItemKeyRaw(): Uint8Array {
  return randomBytes(32);
}

async function importAesRaw(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function wrapKey(publicKey: CryptoKey, raw: Uint8Array): Promise<string> {
  return b64encode(
    await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, raw as BufferSource)
  );
}

export async function unwrapKey(privateKey: CryptoKey, wrapped: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, b64decode(wrapped) as BufferSource)
  );
}

// ---------- Payload encryption ----------

export async function encryptBytes(rawKey: Uint8Array, plaintext: Uint8Array): Promise<string> {
  const key = await importAesRaw(rawKey);
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    plaintext as BufferSource
  );
  return JSON.stringify({ v: 1, iv: b64encode(iv), ct: b64encode(ct) });
}

export async function decryptBytes(rawKey: Uint8Array, blob: string): Promise<Uint8Array> {
  const data = JSON.parse(blob);
  const key = await importAesRaw(rawKey);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(data.iv) as BufferSource },
    key,
    b64decode(data.ct) as BufferSource
  );
  return new Uint8Array(pt);
}

export async function encryptJson(rawKey: Uint8Array, obj: unknown): Promise<string> {
  return encryptBytes(rawKey, enc.encode(JSON.stringify(obj)));
}

export async function decryptJson<T = any>(rawKey: Uint8Array, blob: string): Promise<T> {
  return JSON.parse(dec.decode(await decryptBytes(rawKey, blob)));
}

// ---------- Hybrid wrap (arbitrary-size data to a public key) ----------

export async function hybridWrap(publicKey: CryptoKey, data: Uint8Array): Promise<string> {
  const aesRaw = randomBytes(32);
  const iv = randomBytes(12);
  const aes = await importAesRaw(aesRaw);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    aes,
    data as BufferSource
  );
  return JSON.stringify({
    v: 1,
    key: await wrapKey(publicKey, aesRaw),
    iv: b64encode(iv),
    ct: b64encode(ct),
  });
}

export async function hybridUnwrap(privateKey: CryptoKey, blob: string): Promise<Uint8Array> {
  const data = JSON.parse(blob);
  const aesRaw = await unwrapKey(privateKey, data.key);
  const aes = await importAesRaw(aesRaw);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(data.iv) as BufferSource },
    aes,
    b64decode(data.ct) as BufferSource
  );
  return new Uint8Array(pt);
}

/** Il modulo RSA di una chiave, come stringa base64url del suo JWK.
 *
 * È identico nelle due metà di una coppia, quindi è quello che dice se una
 * chiave privata appartiene a una data chiave pubblica. Serve perché Web Crypto
 * non offre nessun modo di derivare la pubblica dalla privata: il confronto dei
 * moduli è il sostituto, e non costa nessuna operazione crittografica. */
export async function keyModulus(key: CryptoKey): Promise<string> {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (!jwk.n) throw new Error("Chiave senza modulo RSA");
  return jwk.n;
}

// ---------- Recovery code ----------

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** A fresh recovery code: 160 random bits as 32 base32 characters in groups
 * of four. It encrypts a copy of the private key exactly as the password does
 * (encryptPrivateKey), so the same 600k-iteration KDF stands in front of it. */
export function newRecoveryCode(): string {
  const bytes = randomBytes(20);
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return out.match(/.{4}/g)!.join("-");
}

/** The code as it was generated, whatever way it was typed: case, spaces and
 * dashes don't matter, and 0/1/8 read as the O/I/B they are mistaken for.
 * Text pasted around it ("codice: XXXX-…") is ignored when the eight groups
 * of four can be found in it. Null when it cannot be one of ours. */
export function normalizeRecoveryCode(input: string): string | null {
  const strip = (s: string) =>
    s
      .toUpperCase()
      .replace(/0/g, "O")
      .replace(/1/g, "I")
      .replace(/8/g, "B")
      .replace(/[^A-Z2-7]/g, "");
  let clean = strip(input);
  if (clean.length !== 32) {
    const found = input
      .toUpperCase()
      .match(/(?<![A-Z2-7018])(?:[A-Z2-7018]{4}[\s-]*){7}[A-Z2-7018]{4}(?![A-Z2-7018])/);
    clean = found ? strip(found[0]) : "";
  }
  return clean.length === 32 ? clean.match(/.{4}/g)!.join("-") : null;
}

export async function exportPrivateKeyPkcs8(privateKey: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
}
