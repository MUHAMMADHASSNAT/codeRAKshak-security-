// End-to-end test of the real web app in Microsoft Edge (already on every Windows PC, so no
// browser download is needed). The API (port 8000) and the web app (port 3010) must be running.
//
//   node e2e/flow.e2e.mjs path\to\vulnapp.zip [screenshot-folder]
//
// The test ZIP is made from backend/tests/fixtures/vulnapp (see README).
import { chromium } from "playwright-core";

const [zipPath, shotDir] = process.argv.slice(2);
if (!zipPath) {
  console.error("usage: node e2e/flow.e2e.mjs <vulnapp.zip> [screenshot-folder]");
  process.exit(2);
}
const BASE = process.env.CR_WEB_URL ?? "http://localhost:3010";
const PASSWORD = "e2e-password-123";
const stamp = Date.now();

let failures = 0;
function check(ok, msg) {
  console.log(`${ok ? "PASS" : "FAIL"}  ${msg}`);
  if (!ok) failures += 1;
}
async function shot(page, name) {
  if (shotDir) await page.screenshot({ path: `${shotDir}/${name}.png`, fullPage: true });
}
const formError = (page) => page.getByTestId("form-error");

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
    // 401 from /auth/me style checks are expected in some steps; real script errors are not.
    if (m.type() === "error" && !/status of 40[134]/.test(m.text())) consoleErrors.push(m.text());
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

  const t0 = Date.now();
  await page.waitForSelector("text=/Scan finished|Scan failed/", { timeout: 10 * 60 * 1000 });
  console.log(`      scan finished after ${((Date.now() - t0) / 1000).toFixed(0)} s of polling`);
  check(await page.getByText("Scan finished").isVisible(), "status = Scan finished");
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
  check(await page.getByText("1 scan").isVisible(), "logged back in; project shows 1 scan");

  check(consoleErrors.length === 0, `no browser script errors${consoleErrors.length ? ": " + consoleErrors.join(" | ") : ""}`);
  await browser.close();
  console.log(failures ? `\n${failures} check(s) FAILED` : "\nAll checks passed");
  process.exit(failures ? 1 : 0);
})().catch((e) => {
  console.error("FAIL  crashed:", e.message);
  process.exit(1);
});
