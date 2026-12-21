/* Real credential editing against the isolated Docker test app.
 * EXPECT_CSRF_RECOVERY=0 reproduces the pre-fix failure without changing data.
 */
const assert = require("node:assert/strict");
const { chromium } = require("playwright");
const frontend = process.env.REGISTRATION_TEST_URL;
assert.equal(frontend, "http://127.0.0.1:5174");
const backend = "http://127.0.0.1:8001";
const recover = process.env.EXPECT_CSRF_RECOVERY !== "0";
const root = "browser-root@vault.example.com";
const rootPassword = "BrowserRootPassword123!";
const run = String(Date.now());
const title = `CSRF regression ${run}`;

(async () => {
  const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL || "msedge", headless: true });
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    const errors = [];
    const saves = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("response", (response) => {
      if (response.request().method() === "PATCH" && /\/api\/vault\/items\/\d+$/.test(response.url())) saves.push(response.status());
    });
    await page.goto(frontend + "/login");
    await page.getByLabel("Email", { exact: true }).fill(root);
    await page.getByLabel("Password", { exact: true }).fill(rootPassword);
    await page.getByRole("button", { name: "Accedi", exact: true }).click();
    await page.getByRole("button", { name: "Nuovo elemento" }).waitFor({ timeout: 45000 });
    await page.getByRole("button", { name: "Nuovo elemento" }).click();
    await page.getByRole("button", { name: "Credenziale", exact: true }).click();
    const create = page.getByRole("dialog", { name: "Nuova credenziale" });
    await create.locator("input").nth(0).fill(title);
    await create.locator("input").nth(1).fill("original-user");
    await create.getByLabel("Password", { exact: true }).fill("original-secret");
    await create.getByRole("button", { name: "Salva", exact: true }).click();
    await create.waitFor({ state: "hidden" });
    await page.getByText(title, { exact: true }).click();
    const edit = page.getByRole("dialog", { name: "Modifica credenziale" });
    await edit.getByRole("button", { name: "Mostra password" }).click();
    const reauth = page.getByRole("dialog", { name: "Verifica di sicurezza" });
    await reauth.waitFor();
    await reauth.getByPlaceholder("Password principale").fill(rootPassword);
    await reauth.getByRole("button", { name: "Conferma", exact: true }).click();
    await reauth.waitFor({ state: "hidden" });
    await edit.locator("input").nth(1).fill("updated-user");
    await edit.getByLabel("Password", { exact: true }).fill("updated-secret");
    // A login in another tab/extension changes the shared cookies, not this
    // tab's in-memory token. No page reload is performed.
    const relogin = await context.request.post(backend + "/api/auth/login", { data: { email: root, password: rootPassword } });
    assert.equal(relogin.status(), 200);
    const fresh = await relogin.json();
    const stale = await page.evaluate(() => sessionStorage.getItem("vault_csrf_token"));
    assert.notEqual(stale, fresh.csrf_token, "The tab must still hold the previous session's CSRF token");
    const saved = page.waitForResponse((response) => response.request().method() === "PATCH" && /\/api\/vault\/items\/\d+$/.test(response.url()));
    await edit.getByRole("button", { name: "Salva", exact: true }).click();
    if (!recover) {
      assert.equal((await saved).status(), 403);
      await page.getByText("CSRF token mancante o non valido.", { exact: true }).first().waitFor();
      assert.deepEqual(saves, [403]);
      assert.equal(await edit.isVisible(), true);
      console.log("REPRODUCED: changing shared session cookies leaves the open credential editor with a stale CSRF token (403)");
      return;
    }
    await saved;
    await edit.waitFor({ state: "hidden" });
    assert.deepEqual(saves, [403, 200]);
    await page.getByText(title, { exact: true }).click();
    await edit.waitFor();
    assert.equal(await edit.locator("input").nth(1).inputValue(), "updated-user");
    await edit.getByRole("button", { name: "Mostra password" }).click();
    assert.equal(await edit.getByLabel("Password", { exact: true }).inputValue(), "updated-secret");
    // A missing double-submit cookie must also be repaired securely.
    await context.clearCookies({ name: "vault_csrf" });
    await edit.locator("input").nth(1).fill("cookie-repaired-user");
    await edit.getByRole("button", { name: "Salva", exact: true }).click();
    await edit.waitFor({ state: "hidden" });
    assert.deepEqual(saves, [403, 200, 403, 200]);
    console.log("PASS: username/password saved without reload after session rotation and missing CSRF cookie");
    // Create another real account, then replace cookies while the old editor
    // remains open. The retry must not run under this other identity.
    const other = `csrf-other-${run}@vault.example.com`;
    assert.equal((await context.request.post(backend + "/api/auth/register", { data: { email: other, password: "OtherBrowserPassword123!" } })).status(), 202);
    const csrf = await (await context.request.get(backend + "/api/auth/csrf")).json();
    const pending = await (await context.request.get(backend + "/api/registrations")).json();
    const candidate = pending.find((item) => item.email === other);
    assert.ok(candidate);
    assert.equal((await context.request.post(backend + `/api/registrations/${candidate.id}/decision`, { data: { decision: "approve" }, headers: { "x-csrf-token": csrf.csrf_token } })).status(), 200);
    await page.getByText(title, { exact: true }).click();
    await edit.locator("input").nth(1).fill("must-not-save-as-other-user");
    // Hold an old-session load across the identity change. Its late response
    // must not repopulate decrypted caches after the vault has been sealed.
    let releaseLoad;
    let signalFetched;
    const release = new Promise((resolve) => releaseLoad = resolve);
    const fetched = new Promise((resolve) => signalFetched = resolve);
    let held = false;
    const listing = /\/api\/vault\/items$/;
    await page.route(listing, async (route) => {
      if (route.request().method() === "GET" && !held) {
        held = true;
        const response = await route.fetch({ headers: { ...route.request().headers(), "if-none-match": "" } });
        assert.equal(response.status(), 200);
        signalFetched();
        await release;
        await route.fulfill({ response });
      } else await route.continue();
    });
    const lateLoad = page.evaluate(async () => {
      const { useVaultStore } = await import("/src/store/vaultStore.ts");
      await useVaultStore.getState().loadAll();
    });
    await fetched;
    assert.equal((await context.request.post(backend + "/api/auth/login", { data: { email: other, password: "OtherBrowserPassword123!" } })).status(), 200);
    await edit.getByRole("button", { name: "Salva", exact: true }).click();
    await page.waitForURL("**/login");
    releaseLoad();
    await lateLoad;
    await page.unroute(listing);
    assert.deepEqual(saves, [403, 200, 403, 200, 403]);
    const sealed = await page.evaluate(async () => {
      const { useVaultStore } = await import("/src/store/vaultStore.ts");
      const state = useVaultStore.getState();
      return { locked: state.locked, privateKeyCleared: state.privateKey == null, metas: Object.keys(state.metas).length, keys: Object.keys(state.itemKeys).length, groups: Object.keys(state.groupPrivates).length };
    });
    assert.deepEqual(sealed, { locked: true, privateKeyCleared: true, metas: 0, keys: 0, groups: 0 }, "An identity change must seal the old vault");
    assert.deepEqual(errors, []);
    console.log("PASS: account change cancels the retry and seals the vault; no browser errors");
  } finally { await browser.close(); }
})().catch((error) => { console.error(error); process.exitCode = 1; });
