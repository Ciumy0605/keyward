/* Browser acceptance against the isolated Docker SQL Server test app.
 * Uses an existing Playwright runtime; no production data or mail delivery.
 * REGISTRATION_TEST_URL must point to the dedicated local Vite instance.
 */
const assert = require("node:assert/strict");
const { chromium } = require("playwright");

const frontend = process.env.REGISTRATION_TEST_URL;
const backend = "http://127.0.0.1:8001";
assert.equal(frontend, "http://127.0.0.1:5174", "Only the isolated local test app is allowed");
const root = "browser-root@vault.example.com";
const rootPassword = "BrowserRootPassword123!";
const password = "BrowserCandidate123!";
const run = String(Date.now());
const approved = `browser-approved-${run}@vault.example.com`;
const adminApproved = `browser-admin-approved-${run}@vault.example.com`;
const rejected = `browser-rejected-${run}@vault.example.com`;
const retried = `browser-retried-${run}@vault.example.com`;
const reviewerEmail = `browser-reviewer-${run}@vault.example.com`;

(async () => {
  const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL || "msedge", headless: true });
  const errors = [];
  const pages = [];
  async function newPage() {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    page.on("pageerror", (error) => errors.push(error.message));
    pages.push(page);
    return page;
  }
  async function login(page, email, secret) {
    await page.getByLabel("Email", { exact: true }).fill(email);
    await page.getByLabel("Password", { exact: true }).fill(secret);
    await page.getByRole("button", { name: "Accedi", exact: true }).click();
  }
  async function register(page, email) {
    await page.goto(frontend + "/login");
    await page.getByRole("link", { name: "Registrati", exact: true }).click();
    await page.getByLabel("Email", { exact: true }).fill(email);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByLabel("Conferma password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Invia richiesta" }).click();
    await page.getByRole("status").filter({ hasText: "Riceverai l'esito via email" }).waitFor();
  }
  function row(page, email) {
    return page.getByRole("article").filter({ hasText: email });
  }
  async function decision(page, email, approve) {
    const label = approve ? "Approva" : "Rifiuta";
    await row(page, email).getByRole("button", { name: label, exact: true }).click();
    const dialog = page.getByRole("dialog", { name: label + " registrazione" });
    await dialog.waitFor();
    await dialog.getByRole("button", { name: label, exact: true }).click();
    await dialog.waitFor({ state: "hidden", timeout: 45000 });
  }

  try {
    const candidate = await newPage();
    await candidate.goto(frontend + "/register");
    await candidate.getByLabel("Email", { exact: true }).fill(approved);
    await candidate.getByLabel("Password", { exact: true }).fill(password);
    await candidate.getByLabel("Conferma password", { exact: true }).fill("MismatchPassword123!");
    await candidate.getByRole("button", { name: "Invia richiesta" }).click();
    await candidate.getByRole("alert").filter({ hasText: "Le password non coincidono" }).waitFor();
    await register(candidate, approved);
    await candidate.getByRole("link", { name: "Torna al login" }).click();
    await login(candidate, approved, password);
    await candidate.getByRole("alert").waitFor();
    assert.match(candidate.url(), /\/login$/);
    console.log("PASS: form validation and pending login blocked");

    const admin = await newPage();
    await admin.goto(frontend + "/users#registrazioni");
    await admin.getByLabel("Email", { exact: true }).waitFor();
    await login(admin, root, rootPassword);
    await admin.getByRole("heading", { name: "Richieste di registrazione" }).waitFor({ timeout: 45000 });
    assert.match(admin.url(), /\/users#registrazioni$/);
    await row(admin, approved).waitFor();
    await decision(admin, approved, true);
    await row(admin, approved).waitFor({ state: "hidden" });
    await admin.getByPlaceholder(/Cerca nome o email/).fill(approved);
    await admin.getByText(approved, { exact: true }).waitFor();
    console.log("PASS: super-admin email deep-link and approval");

    // Invite a real, non-super-admin account through the existing API. Its
    // browser session must see the panel and manage requests without receiving
    // any registration-request notification.
    const csrf = await (await admin.request.get(backend + "/api/auth/csrf")).json();
    const invite = await admin.request.post(backend + "/api/users", {
      data: { email: reviewerEmail, display_name: "Registration reviewer", role: "admin" },
      headers: { "x-csrf-token": csrf.csrf_token },
    });
    assert.equal(invite.status(), 201);
    const inviteMail = (await (await admin.request.get(backend + "/__test__/outbox")).json()).find((item) => item.to === reviewerEmail);
    const token = inviteMail.body.match(/token=([A-Za-z0-9_-]+)/)[1];
    const reviewer = await newPage();
    const activation = await reviewer.request.post(backend + "/api/auth/activate", { data: { token, password } });
    assert.equal(activation.status(), 200);
    const reviewerUser = (await activation.json()).user;
    assert.equal(reviewerUser.role, "admin");
    assert.equal(reviewerUser.is_superadmin, false);
    await reviewer.context().clearCookies();
    await reviewer.goto(frontend + "/users#registrazioni");
    await reviewer.getByLabel("Email", { exact: true }).waitFor();
    await login(reviewer, reviewerEmail, password);
    await reviewer.getByRole("heading", { name: "Richieste di registrazione" }).waitFor({ timeout: 45000 });
    const adminCandidate = await newPage();
    await register(adminCandidate, adminApproved);
    await reviewer.getByRole("button", { name: "Aggiorna richieste" }).click();
    await row(reviewer, adminApproved).waitFor();
    await decision(reviewer, adminApproved, true);
    await row(reviewer, adminApproved).waitFor({ state: "hidden" });
    await reviewer.getByPlaceholder(/Cerca nome o email/).fill(adminApproved);
    await reviewer.getByText(adminApproved, { exact: true }).waitFor();
    console.log("PASS: regular admin sees registration panel and approves a candidate");

    await candidate.reload();
    const enrollment = candidate.waitForResponse((response) => response.url().endsWith("/api/vault/keys/enroll") && response.request().method() === "POST", { timeout: 45000 });
    await login(candidate, approved, password);
    assert.equal((await enrollment).status(), 200);
    await candidate.getByRole("button", { name: "Esci", exact: true }).waitFor({ timeout: 45000 });
    await candidate.getByText(/Sblocco del vault/).waitFor({ state: "hidden", timeout: 45000 });
    assert.equal(new URL(candidate.url()).pathname, "/");
    await candidate.goto(frontend + "/users");
    await candidate.getByText("Sezione riservata agli amministratori.", { exact: false }).waitFor();
    assert.equal(await candidate.getByRole("heading", { name: "Richieste di registrazione" }).count(), 0);
    console.log("PASS: approved login/enrollment and restricted registration UI");

    const rejectedPage = await newPage();
    await register(rejectedPage, rejected);
    await reviewer.getByRole("button", { name: "Aggiorna richieste" }).click();
    await row(reviewer, rejected).waitFor();
    await decision(reviewer, rejected, false);
    await row(reviewer, rejected).waitFor({ state: "hidden" });
    await rejectedPage.getByRole("link", { name: "Torna al login" }).click();
    await login(rejectedPage, rejected, password);
    await rejectedPage.getByRole("alert").waitFor();
    console.log("PASS: regular admin rejects a candidate; rejected login blocked");

    const failedPage = await newPage();
    await register(failedPage, retried);
    assert.equal((await failedPage.request.post(backend + "/__test__/email-failure/true")).status(), 200);
    await reviewer.getByRole("button", { name: "Aggiorna richieste" }).click();
    await decision(reviewer, retried, true);
    await row(reviewer, retried).getByText("Email di esito all'utente non inviata.").waitFor();
    assert.equal((await failedPage.request.post(backend + "/__test__/email-failure/false")).status(), 200);
    await row(reviewer, retried).getByRole("button", { name: "Riprova email" }).click();
    await row(reviewer, retried).waitFor({ state: "hidden" });

    const allMail = await (await admin.request.get(backend + "/__test__/outbox")).json();
    const candidateEmails = [approved, adminApproved, rejected, retried];
    const mail = allMail.filter((item) => candidateEmails.some((email) => item.to === email || item.body.includes(email)));
    for (const email of candidateEmails) {
      assert.equal(mail.filter((item) => item.to === email).length, 1);
    }
    assert.equal(mail.filter((item) => item.to === root).length, 4);
    assert.equal(mail.length, 8);
    assert.equal(mail.filter((item) => item.to === reviewerEmail).length, 0);
    assert.match(mail.find((item) => item.to === approved).subject, /approvata/);
    assert.match(mail.find((item) => item.to === rejected).subject, /rifiutata/);
    assert.equal(JSON.stringify(mail).includes(password), false);

    await candidate.goto(frontend + "/privacy");
    await candidate.getByText("Registrazione con approvazione:", { exact: true }).waitFor();
    await candidate.getByText(/qualunque amministratore autenticato/).waitFor();
    assert.deepEqual(errors, [], "Browser JavaScript errors");
    console.log("PASS: super-admin and regular-admin decisions, user access blocked, outcome email retry, request mail only to super-admin, privacy. No browser errors.");
  } finally {
    await browser.close();
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
