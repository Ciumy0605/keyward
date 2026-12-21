/**
 * One lane of the unwrap pool (see unwrapPool.ts): RSA-OAEP unwraps of item
 * keys with a CryptoKey the page hands over by structured clone. Same function
 * the page would call, so the result is byte-for-byte the same; a wrap that
 * fails to open comes back as null, exactly like a skipped item in the page.
 */
import { unwrapKey } from "./vaultCrypto";

type Job = { id: number; key: CryptoKey; wrapped: string[] };

const scope = self as unknown as {
  onmessage: ((e: MessageEvent<Job>) => void) | null;
  postMessage(msg: unknown, transfer: Transferable[]): void;
};

scope.onmessage = async (e) => {
  const { id, key, wrapped } = e.data;
  const out = await Promise.all(wrapped.map((w) => unwrapKey(key, w).catch(() => null)));
  scope.postMessage(
    { id, out },
    out.flatMap((raw) => (raw ? [raw.buffer] : []))
  );
};
