/* Dependency-free transport regression tests. Compile the actual client with
 * the project's TypeScript runtime; mock only the browser/network boundaries.
 */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const ts = require("typescript");
const source = fs.readFileSync(path.join(__dirname, "../src/api/client.ts"), "utf8")
  .replace("import.meta.env.VITE_API_URL", "undefined");
const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
const csrfError = "CSRF token mancante o non valido.";
const json = (status, data) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
function setup(handler, bind = true) {
  const calls = [];
  const storage = new Map();
  const exports = {};
  vm.runInNewContext(compiled, {
    exports,
    sessionStorage: { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value), removeItem: (key) => storage.delete(key) },
    fetch: async (url, options = {}) => {
      const call = { url, ...options, method: options.method || "GET" };
      calls.push(call);
      return handler(call, calls.length);
    },
  });
  if (bind) exports.setCsrfToken("old", 7);
  return { client: exports, calls, storage };
}

test("stale CSRF recovers once for the same user and preserves the encrypted body", async () => {
  const { client, calls, storage } = setup((call) => call.url.endsWith("/csrf")
    ? json(200, { csrf_token: "fresh", user_id: 7 })
    : call.headers["X-CSRF-Token"] === "fresh" ? json(200, { saved: true }) : json(403, { detail: csrfError }));
  const body = { meta_ciphertext: "encrypted-username-and-password", version: 2 };
  assert.equal((await client.api.patch("/api/vault/items/1", body)).saved, true);
  assert.deepEqual(calls.map((call) => call.method), ["PATCH", "GET", "PATCH"]);
  assert.equal(calls[0].body, calls[2].body);
  assert.equal(calls[1].cache, "no-store");
  assert.equal(storage.get("vault_csrf_token"), "fresh");
});

test("parallel CSRF failures share one authenticated probe", async () => {
  const { client, calls } = setup((call) => call.url.endsWith("/csrf")
    ? json(200, { csrf_token: "fresh", user_id: 7 })
    : call.headers["X-CSRF-Token"] === "fresh" ? json(200, {}) : json(403, { detail: csrfError }));
  await Promise.all([client.api.patch("/api/vault/items/1", {}), client.api.patch("/api/vault/items/2", {})]);
  assert.equal(calls.filter((call) => call.url.endsWith("/csrf")).length, 1);
  assert.equal(calls.filter((call) => call.method === "PATCH").length, 4);
});

test("a second CSRF rejection stops without a retry loop", async () => {
  const { client, calls } = setup((call) => call.url.endsWith("/csrf")
    ? json(200, { csrf_token: "fresh", user_id: 7 }) : json(403, { detail: csrfError }));
  await assert.rejects(client.api.patch("/api/vault/items/1", {}), (error) => error.status === 403);
  assert.equal(calls.length, 3);
});

for (const [name, data, status] of [
  ["different account", { csrf_token: "other-user", user_id: 9 }, 200],
  ["expired session", { detail: "Non autenticato." }, 401],
]) test(`${name} seals the local session and never retries the mutation`, async () => {
  const { client, calls, storage } = setup((call) => call.url.endsWith("/csrf") ? json(status, data) : json(403, { detail: csrfError }));
  let lost = 0;
  client.setSessionLostHandler(() => lost++);
  await assert.rejects(client.api.patch("/api/vault/items/1", {}), (error) => error.status === 401);
  assert.equal(lost, 1);
  assert.equal(calls.length, 2);
  assert.equal(storage.has("vault_csrf_token"), false);
});

for (const data of [{ csrf_token: "fresh" }, { csrf_token: "", user_id: 7 }, { csrf_token: "fresh", user_id: "7" }])
  test(`unverifiable recovery data fails closed: ${JSON.stringify(data)}`, async () => {
    const { client, calls, storage } = setup((call) => call.url.endsWith("/csrf") ? json(200, data) : json(403, { detail: csrfError }));
    await assert.rejects(client.api.patch("/api/vault/items/1", {}), (error) => error.status === 503);
    assert.equal(calls.length, 2);
    assert.equal(storage.get("vault_csrf_token"), "old");
  });

test("late recovery cannot overwrite a newer login or log it out", async () => {
  let finish;
  const waiting = new Promise((resolve) => finish = resolve);
  const { client, calls, storage } = setup((call) => call.url.endsWith("/csrf") ? waiting : json(403, { detail: csrfError }));
  let lost = 0;
  client.setSessionLostHandler(() => lost++);
  const saving = client.api.patch("/api/vault/items/1", {});
  const rejected = assert.rejects(saving, (error) => error.status === 409);
  while (calls.length < 2) await new Promise((resolve) => setImmediate(resolve));
  client.setCsrfToken("new-login-token", 9);
  finish(json(200, { csrf_token: "late-old-token", user_id: 7 }));
  await rejected;
  assert.equal(storage.get("vault_csrf_token"), "new-login-token");
  assert.equal(lost, 0);
  assert.equal(calls.length, 2);
});

for (const [name, response] of [
  ["ordinary permission denial", () => json(403, { detail: "Non hai permessi di scrittura." })],
  ["conflict", () => json(409, { detail: "Versione obsoleta." })],
  ["server error", () => json(500, { detail: "Errore interno." })],
  ["network timeout", () => { throw new TypeError("Failed to fetch"); }],
]) test(`${name} does not replay a write`, async () => {
  const { client, calls } = setup(response);
  await assert.rejects(client.api.patch("/api/vault/items/1", {}));
  assert.equal(calls.length, 1);
});

for (const route of ["login", "register", "activate", "forgot-password", "reset-password", "logout"])
  test(`pre-auth ${route} is never automatically replayed`, async () => {
    const { client, calls } = setup(() => json(403, { detail: csrfError }));
    await assert.rejects(client.api.post(`/api/auth/${route}`, {}));
    assert.equal(calls.length, 1);
  });

test("unbound identity does not recover or replay a write", async () => {
  const { client, calls } = setup(() => json(403, { detail: csrfError }), false);
  await assert.rejects(client.api.patch("/api/vault/items/1", {}));
  assert.equal(calls.length, 1);
});

test("authenticated password operations can recover CSRF but a wrong password does not log out", async () => {
  let lost = 0;
  const { client, calls } = setup((call) => call.url.endsWith("/csrf") ? json(200, { csrf_token: "fresh", user_id: 7 })
    : call.headers["X-CSRF-Token"] === "fresh" ? json(401, { detail: "Password errata." }) : json(403, { detail: csrfError }));
  client.setSessionLostHandler(() => lost++);
  await assert.rejects(client.api.post("/api/auth/change-password", {}), (error) => error.status === 401);
  assert.equal(calls.length, 3);
  assert.equal(lost, 0);
});
