/**
 * Bulk RSA unwraps spread over a few Workers.
 *
 * Chrome runs one document's Web Crypto calls one after another: measured at
 * ~770 RSA-OAEP decrypts/s whether they are awaited in series or all at once
 * under Promise.all. Every Worker has a queue of its own, so opening a vault of
 * thousands of items — login, F5, unlock after the auto-lock — goes 3-7x faster
 * split across them. Same primitive and same key (a CryptoKey crosses
 * postMessage by structured clone, non-extractable or not, and never leaves the
 * origin), so the output is identical to the in-page path.
 *
 * Anything that stops a Worker from working — no support, a CSP or Trusted
 * Types refusal, the chunk missing from the offline cache, a hang — falls back
 * to the page for the rest of the session: slower, never wrong.
 */
import * as vc from "./vaultCrypto";

/** Below this, starting the workers costs more than it saves. */
const MIN_BATCH = 64;
/** A lane that has not answered by now is treated as broken; the page redoes its share. */
const LANE_TIMEOUT_MS = 30_000;

let pool: Worker[] | null = null;
let broken = false;
let seq = 0;
/** Bumped by every lock: work started before it must not finish after it. */
let lockGen = 0;
/** Rejecters of the lanes still running, so stopping the pool settles them at once. */
const running = new Set<(e: Error) => void>();

function lanes(): Worker[] | null {
  if (broken || typeof Worker === "undefined") return null;
  if (!pool) {
    const n = Math.max(2, Math.min(8, (navigator.hardwareConcurrency || 4) - 1));
    try {
      pool = Array.from(
        { length: n },
        () => new Worker(new URL("./unwrapWorker.ts", import.meta.url), { type: "module" })
      );
    } catch {
      broken = true;
      return null;
    }
  }
  return pool;
}

function stopPool(reason: string): void {
  pool?.forEach((w) => w.terminate());
  pool = null;
  running.forEach((reject) => reject(new Error(reason)));
  running.clear();
}

function runLane(w: Worker, key: CryptoKey, wrapped: string[]): Promise<(Uint8Array | null)[]> {
  const id = ++seq;
  return new Promise((resolve, reject) => {
    const done = () => {
      clearTimeout(timer);
      running.delete(fail);
      w.removeEventListener("message", onMessage);
      w.removeEventListener("error", onError);
      w.removeEventListener("messageerror", onError);
    };
    const onMessage = (e: MessageEvent<{ id: number; out: (ArrayBuffer | Uint8Array | null)[] }>) => {
      if (e.data?.id !== id) return;
      done();
      resolve(e.data.out.map((raw) => (raw ? new Uint8Array(raw as ArrayBuffer) : null)));
    };
    const fail = (e: Error) => {
      done();
      reject(e);
    };
    const onError = () => fail(new Error("unwrap worker failed"));
    const timer = setTimeout(onError, LANE_TIMEOUT_MS);
    running.add(fail);
    w.addEventListener("message", onMessage);
    w.addEventListener("error", onError);
    w.addEventListener("messageerror", onError);
    w.postMessage({ id, key, wrapped });
  });
}

/** Unwrap every `wrapped` with `key`; null where a wrap does not open. Order is preserved. */
export async function unwrapMany(key: CryptoKey, wrapped: string[]): Promise<(Uint8Array | null)[]> {
  const gen = lockGen;
  const ws = wrapped.length >= MIN_BATCH ? lanes() : null;
  if (ws) {
    try {
      const size = Math.ceil(wrapped.length / ws.length);
      const parts = await Promise.all(
        ws.map((w, i) => runLane(w, key, wrapped.slice(i * size, (i + 1) * size)))
      );
      return parts.flat();
    } catch {
      // Locked meanwhile: the session that asked is gone, and so is the answer.
      if (gen !== lockGen) throw new Error("Vault bloccato");
      if (!broken) {
        broken = true;
        stopPool("unwrap pool broken");
      }
    }
  }
  return Promise.all(wrapped.map((w) => vc.unwrapKey(key, w).catch(() => null)));
}

/** Drop the workers and abandon what they were doing (on lock): nothing outlives
 * the unlocked session. */
export function terminateUnwrapPool(): void {
  lockGen++;
  stopPool("Vault bloccato");
}
