// End-to-end test of the real web app in Microsoft Edge (already on every Windows PC, so no
// browser download is needed). The API (port 8000) and the web app (port 3010) must be running.
//
//   node e2e/flow.e2e.mjs path\to\vulnapp.zip path\to\secrets_deps.zip [screenshot-folder]
//
// The test ZIPs are made from backend/tests/fixtures/vulnapp and .../secrets_deps (see README).
// The second scan needs Gitleaks, OSV-Scanner and the offline OSV database.
// Set CR_E2E_GITHUB=1 to also scan the tiny public repo github.com/octocat/Hello-World by link
// (needs internet on the API machine).
import { chromium } from "playwright-core";

const [zipPath, depsZipPath, shotDir] = process.argv.slice(2);
if (!zipPath || !depsZipPath) {
  console.error("usage: node e2e/flow.e2e.mjs <vulnapp.zip> <secrets_deps.zip> [screenshot-folder]");
  process.exit(2);
}
const BASE = process.env.CR_WEB_URL ?? "http://localhost:3010";
const PASSWORD = "e2e-password-123";
const stamp = Date.now();
const WITH_GITHUB = process.env.CR_E2E_GITHUB === "1";

let failures = 0;
function check(ok, msg) {
  console.log(`${ok ? "PASS" : "FAIL"}  ${msg}`);
  if (!ok) failures += 1;
}
async function shot(page, name) {
  if (shotDir) await page.screenshot({ path: `${shotDir}/${name}.png`, fullPage: true });
}
const formError = (page) => page.getByTestId("form-error");
const FAKE_SECRETS = ["Zq8Rk3Lm9Vx2Tb7Wn4Ys6Pd1Hc5Jf0", "Hj5Kp2Nq8Wr3Xz6Bc9Df4Gm7Lt1Vs0"];

async function waitForScan(page) {
  const t0 = Date.now();
  await page.waitForSelector("text=/Scan finished|Scan failed/", { timeout: 10 * 60 * 1000 });
  console.log(`      scan finished after ${((Date.now() - t0) / 1000).toFixed(0)} s of polling`);
}

async function register(page, email, name) {
  await page.goto(`${BASE}/register`, { waitUntil: "networkidle", timeout: 120000 });
  await page.getByLabel("Your name").fill(name);
  await page.getByLabel("E-mail").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("heading", { name: "Your projects" }).waitFor({ timeout: 30000 });
}

(async () => {
  const browser = await chromium.launch({ channel: "msedge", headless: true });
  const owner = await browser.newContext({ viewport: { width: 1200, height: 900 } });
  const page = await owner.newPage();
  const consoleErrors = [];
  page.on("pageerror", (e) => consoleErrors.push(String(e)));
  page.on("console", (m) => {
    // Expected HTTP errors that the test causes on purpose: 400 refused GitHub link, 401 /auth checks
    // and wrong password, 403/404 for the intruder. Real script errors are still caught.
    if (m.type() === "error" && !/status of 40[0134]/.test(m.text())) consoleErrors.push(m.text());
  });

  // 1. logged-out home page
  await page.goto(BASE, { waitUntil: "networkidle", timeout: 120000 });
  check(await page.getByText("Is your website's code safe?").isVisible(), "logged-out visitors see the welcome page");

  // 2. register: weak password refused, then success
  await page.goto(`${BASE}/register`, { waitUntil: "networkidle" });
  await page.getByLabel("Your name").fill("Ali");
  await page.getByLabel("E-mail").fill(`owner${stamp}@example.com`);
  await page.getByLabel("Password").fill("short");
  await page.getByRole("button", { name: "Create account" }).click();
  check((await formError(page).textContent()).includes("at least 10"), "short password refused");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("heading", { name: "Your projects" }).waitFor({ timeout: 30000 });
  check(await page.getByText("Ali", { exact: true }).isVisible(), "registered and logged in (name in header)");

  // 3. create a project
  await page.getByLabel("New project name").fill("Ali Electronics");
  await page.getByRole("button", { name: "Create project" }).click();
  await page.getByRole("link", { name: /Ali Electronics/ }).click();
  await page.getByRole("heading", { name: "Ali Electronics" }).waitFor();
  check(true, "project created and opened");
  await shot(page, "1-project");

  // 4. upload form validation, then a real scan
  await page.getByRole("button", { name: "Scan code" }).click();
  check((await formError(page).textContent()).includes("choose a ZIP"), "error when no file chosen");
  await page.setInputFiles("#zip", zipPath);
  await page.getByRole("button", { name: "Scan code" }).click();
  check((await formError(page).textContent()).includes("permission"), "error when ownership not confirmed");
  await page.getByLabel(/I own this code/).check();
  await page.getByRole("button", { name: "Scan code" }).click();
  await page.waitForURL(/\/scans\/[0-9a-f-]{36}$/, { timeout: 60000 });
  const scanUrl = page.url();
  check(true, "redirected to the results page");
  await page.getByText(/Development mode \(local-dev\)/).waitFor({ timeout: 30000 });
  check(true, "local-dev warning banner shown");

  await waitForScan(page);
  check(await page.getByText("Scan finished").isVisible(), "status = Scan finished");
  check((await page.getByTestId("scan-notes").innerText()).includes("no third-party dependencies"),
    "note says there were no dependencies to check");
  await page.waitForSelector("article", { timeout: 30000 });
  const cards = await page.locator("article").count();
  check(cards === 11, `11 finding cards shown (got ${cards})`);
  const first = await page.locator("article").first().innerText();
  check(/critical/i.test(first) && first.includes("SQL injection") && first.includes("login.php:6"),
    "first card is the critical SQL injection at login.php:6");
  check(!(await page.locator("article").allInnerTexts()).some((t) => t.includes("safe.js")), "no finding in safe.js");
  check(await page.getByText("your code has been deleted").isVisible(), "code-deleted note shown");
  await shot(page, "2-results");

  // 5. scan history on the project page
  await page.getByRole("link", { name: /Ali Electronics/ }).click();
  await page.getByRole("heading", { name: "Scan history" }).waitFor();
  const row = await page.locator("tbody tr").first().innerText();
  check(row.includes("done") && /\b2\b/.test(row) && /\b5\b/.test(row), `history row shows done with counts (${row.replace(/\s+/g, " ")})`);
  const scanBtn = page.getByRole("button", { name: "Scan code" });
  check((await scanBtn.isVisible()) && (await scanBtn.isEnabled()) && !(await page.getByLabel(/I own this code/).isChecked()),
    "upload form is reset and ready for another scan");
  await shot(page, "3-history");

  // 5b. second scan: hardcoded secrets + vulnerable dependencies
  await page.setInputFiles("#zip", depsZipPath);
  await page.getByLabel(/I own this code/).check();
  await page.getByRole("button", { name: "Scan code" }).click();
  await page.waitForURL(/\/scans\/[0-9a-f-]{36}$/, { timeout: 60000 });
  await waitForScan(page);
  // the first scan page stays in the DOM (hidden) because of cacheComponents,
  // so only visible elements are counted here
  check(await page.getByText("Scan finished").filter({ visible: true }).isVisible(), "second scan finished");
  await page.waitForSelector("article:visible", { timeout: 30000 });
  const cardsText = (await page.locator("article:visible").allInnerTexts()).join("\n");
  check((cardsText.match(/Hardcoded secret/g) ?? []).length === 2, "two hardcoded secrets (incl. the one behind gitleaks:allow)");
  check(cardsText.includes("[MASKED SECRET]"), "secrets shown masked");
  const html = await page.content();
  check(!FAKE_SECRETS.some((s) => html.includes(s)), "the secret values appear nowhere in the page");
  check(/lodash[\s\S]*4\.17\.15[\s\S]*upgrade to/.test(cardsText) && cardsText.includes("guzzlehttp/guzzle"),
    "vulnerable lodash and guzzle shown with an upgrade version");
  check(await page.getByRole("link", { name: /^GHSA-/ }).filter({ visible: true }).first().isVisible(), "advisory links shown");
  check(cardsText.includes("found by secret scan") && cardsText.includes("found by dependency scan"),
    "each card says which scanner found it");
  await shot(page, "4-secrets-deps");
  await page.getByRole("link", { name: /Ali Electronics/ }).click();
  await page.getByRole("heading", { name: "Scan history" }).waitFor();

  // 5c. GitHub link: a non-GitHub address is refused by the server, nothing is queued
  await page.getByLabel("Public GitHub link").check();
  await page.getByLabel("Repository link").fill("https://169.254.169.254/latest/meta-data");
  await page.getByLabel(/I own this code/).check();
  await page.getByRole("button", { name: "Scan code" }).click();
  await formError(page).filter({ visible: true }).waitFor({ timeout: 30000 });
  check((await formError(page).filter({ visible: true }).textContent()).includes("github.com"),
    "non-GitHub link refused by the server");
  let expectedScans = 2;
  if (WITH_GITHUB) {
    await page.getByLabel("Repository link").fill("https://github.com/octocat/Hello-World");
    await page.getByRole("button", { name: "Scan code" }).click();
    await page.waitForURL(/\/scans\/[0-9a-f-]{36}$/, { timeout: 60000 });
    await waitForScan(page);
    check(await page.getByText("Scan finished").filter({ visible: true }).isVisible(), "GitHub scan finished");
    const info = await page.getByTestId("repo-info").filter({ visible: true }).innerText();
    check(info.includes("github.com/octocat/Hello-World") && /commit [0-9a-f]{7}/.test(info),
      `repository and scanned commit shown (${info})`);
    await shot(page, "5-github");
    await page.getByRole("link", { name: /Ali Electronics/ }).filter({ visible: true }).click();
    await page.getByRole("heading", { name: "Scan history" }).waitFor();
    expectedScans = 3;
  }

  // 6. another user cannot open the owner's scan
  const intruderCtx = await browser.newContext();
  const intruder = await intruderCtx.newPage();
  await register(intruder, `intruder${stamp}@example.com`, "Intruder");
  check(await intruder.getByText("No projects yet").isVisible(), "second user sees none of the owner's projects");
  await intruder.goto(scanUrl, { waitUntil: "networkidle" });
  await intruder.getByText("Scan not found.").waitFor({ timeout: 30000 });
  check(true, "second user gets 'Scan not found.' for the owner's scan");
  await intruderCtx.close();

  // 7. log out, then the scan page asks to log in
  await page.getByRole("button", { name: "Log out" }).click();
  await page.getByRole("heading", { name: "Log in" }).waitFor({ timeout: 30000 });
  await page.goto(scanUrl, { waitUntil: "networkidle" });
  await page.getByText("to continue.").waitFor({ timeout: 30000 });
  check(true, "after logout the scan page asks to log in");

  // 8. wrong password, then log in again
  await page.goto(`${BASE}/login`, { waitUntil: "networkidle" });
  await page.getByLabel("E-mail").fill(`owner${stamp}@example.com`);
  await page.getByLabel("Password").fill("wrong-password-1");
  await page.getByRole("button", { name: "Log in" }).click();
  check((await formError(page).textContent()).includes("wrong"), "wrong password refused");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Log in" }).click();
  await page.getByRole("link", { name: /Ali Electronics/ }).waitFor({ timeout: 30000 });
  check(await page.getByText(`${expectedScans} scans`).isVisible(), `logged back in; project shows ${expectedScans} scans`);

  check(consoleErrors.length === 0, `no browser script errors${consoleErrors.length ? ": " + consoleErrors.join(" | ") : ""}`);
  await browser.close();
  console.log(failures ? `\n${failures} check(s) FAILED` : "\nAll checks passed");
  process.exit(failures ? 1 : 0);
})().catch((e) => {
  console.error("FAIL  crashed:", e.message);
  process.exit(1);
});
