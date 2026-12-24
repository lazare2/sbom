import { chromium } from "playwright";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Drives the real UI in a headless browser and screenshots each view.
 *
 * Complements the smoke test rather than duplicating it: that one proves the API
 * contracts, this one proves the pages actually render them - a route that
 * returns perfect JSON to a component that crashes on it is still broken.
 *
 * Every console error, page error, failed request and 5xx is collected as a
 * problem, so a silent regression in a panel nobody looked at still fails.
 */

/*
 * Screenshot directory, resolved against the repo rather than the working directory.
 *
 * The default used to be `.`, which meant a bare `node scripts/ui-drive.mjs` scattered
 * fifty PNGs across whatever directory it was launched from - usually the repo root, where
 * they are untracked clutter that is easy to commit by accident. Defaulting to a path under
 * `var/` makes the harmless invocation the harmless one; an explicit argument still wins.
 */
const OUT =
  process.argv[2] ?? path.join(path.dirname(new URL(import.meta.url).pathname.slice(1)), "..", "var", "ui-shots");
/*
  `localhost`, not `127.0.0.1`. Vite binds to whatever the OS resolves `localhost` to, and
  on this machine that is `[::1]` alone - a hardcoded IPv4 literal is then refused outright
  while the dev server is running perfectly well. Overridable so the script can be pointed
  at a preview build or a container.
*/
const BASE = process.env.UI_DRIVE_BASE ?? "http://localhost:5173";
/*
  The administrator to sign in as: UI_DRIVE_EMAIL / UI_DRIVE_PASSWORD, else the bootstrap
  account in `.env` (or the file UI_DRIVE_ENV_FILE names). Never written here: this file is
  in git.
*/
const envFile =
  process.env.UI_DRIVE_ENV_FILE ?? path.join(path.dirname(fileURLToPath(import.meta.url)), "..", ".env");
const envText = existsSync(envFile) ? readFileSync(envFile, "utf8") : "";
const fromEnvFile = (key) => envText.match(new RegExp(`^${key}=(.*)$`, "m"))?.[1].trim();
const EMAIL = process.env.UI_DRIVE_EMAIL ?? fromEnvFile("BOOTSTRAP_ADMIN_EMAIL") ?? "admin@sbom.local";
const PASSWORD = process.env.UI_DRIVE_PASSWORD ?? fromEnvFile("BOOTSTRAP_ADMIN_PASSWORD");
if (!PASSWORD) {
  console.error("Set UI_DRIVE_PASSWORD, or BOOTSTRAP_ADMIN_PASSWORD in .env, to the administrator's password.");
  process.exit(1);
}

// Suffixed so a re-run never collides with data a previous run left behind.
const SUFFIX = Math.random().toString(36).slice(2, 8);
const TEST_APP = `ui-drive-app-${SUFFIX}`;
const TEST_USER = `ui-drive-user-${SUFFIX}@sbom.local`;

mkdirSync(OUT, { recursive: true });

const problems = [];

function log(msg) {
  console.log(msg);
}

const browser = await chromium.launch();
const context = await browser.newContext({
  viewport: { width: 1500, height: 950 },
  deviceScaleFactor: 1,
  // The analytics page's report link is a plain anchor with `download`, so the
  // browser has to be allowed to accept it - without this Playwright cancels the
  // transfer and the download event never carries a body.
  acceptDownloads: true,
});
const page = await context.newPage();

function watch(target, prefix = "") {
  // Requests that already received a response, so a later `requestfailed` on the
  // same request can be recognised as a teardown artifact rather than a failure.
  const answered = new WeakSet();

  target.on("console", (msg) => {
    if (msg.type() !== "error") return;
    // The unauthenticated /auth/me probe legitimately 401s before login, and the
    // browser logs that as a console error even though it is the expected answer.
    if (/401/.test(msg.text())) return;
    // Likewise the deliberate 403 while a temp-password session is gated.
    if (/403/.test(msg.text())) return;
    /*
     * The duplicate-SBOM 409 is driven on purpose in step 15c.
     *
     * Matched on the request URL rather than on the status alone: a blanket /409/
     * filter would also swallow a genuine conflict from anywhere else in the app,
     * and 409 is the status this codebase uses for real, reportable collisions
     * (duplicate project name, duplicate attribute key).
     *
     * The path may be followed by a query string. Every request the SPA makes now carries
     * `?environment=`, and this pattern was anchored on the end of the path -- so it
     * silently stopped matching, and a deliberate failure began reporting as a defect.
     */
    if (
      /409/.test(msg.text()) &&
      /\/projects\/[0-9a-f-]+\/environments\/[^/]+\/scans(\?|$)/.test(msg.location()?.url ?? "")
    ) {
      return;
    }
    /*
     * The rejected mail-server URL in step 21c.
     *
     * Matched on the settings endpoint rather than on the status: a blanket /400/ filter
     * would hide a genuine bad request from anywhere else, and being refused is the exact
     * behaviour that step is there to prove.
     */
    if (
      /400/.test(msg.text()) &&
      /\/admin\/reports\/settings(\?|$)/.test(msg.location()?.url ?? "")
    ) {
      return;
    }
    /*
     * The rejected Xray URL in step 22-err.
     *
     * Same reasoning as the mail server above, and the same narrow match: that step exists
     * to prove a refusal is *explained*, so the refusal itself is the expected outcome. A
     * blanket /400/ filter would hide the next genuine one.
     */
    if (
      /400/.test(msg.text()) &&
      /\/admin\/vuln\/provider\/xray(\?|$)/.test(msg.location()?.url ?? "")
    ) {
      return;
    }
    problems.push(`${prefix}console.error: ${msg.text()}`);
  });

  target.on("pageerror", (err) => problems.push(`${prefix}pageerror: ${err.message}`));

  target.on("response", (res) => {
    answered.add(res.request());
    if (res.status() >= 500) problems.push(`${prefix}http ${res.status()}: ${res.url()}`);
  });

  target.on("requestfailed", (req) => {
    /**
     * Ignore a failure on a request that already got its response.
     *
     * Verified with a standalone probe: a `204 No Content` proxied by the Vite
     * dev server is delivered to `fetch()` intact and *then* reported as
     * ERR_ABORTED, because the proxy ends the connection in a way Chromium logs
     * as an abort. One request, one 204, one spurious failure. Flagging it would
     * mean every successful delete looks like a bug - the real defect this hook
     * exists to catch is a request that never completes at all.
     */
    if (answered.has(req)) return;
    /*
      Leaving a scanner page while it is asking the scanners about themselves. That read starts
      their programs and can take seconds during a sweep, and a browser drops it on navigation.
      Only this read: a dropped save, or any other request, is still reported.
    */
    if (
      req.method() === "GET" &&
      /\/admin\/vuln\/status(\?|$)/.test(req.url()) &&
      req.failure()?.errorText === "net::ERR_ABORTED"
    ) {
      return;
    }
    problems.push(`${prefix}requestfailed: ${req.method()} ${req.url()} - ${req.failure()?.errorText}`);
  });
}
watch(page);

const open = new Set();
page.on("request", (req) => /\/api\//.test(req.url()) && open.add(req));
page.on("requestfinished", (req) => open.delete(req));
page.on("requestfailed", (req) => open.delete(req));

/**
 * Waits until the page has had no API request open for 400 ms.
 *
 * Not `waitForLoadState("networkidle")`: that describes the last full page load, so after a
 * click inside the app it returns at once, and on a busy server the next step then runs
 * against rows that have not arrived. Capped, because some pages poll.
 */
async function settled() {
  const deadline = Date.now() + 20000;
  let quietSince = Date.now();
  while (Date.now() < deadline && Date.now() - quietSince < 400) {
    if (open.size > 0) quietSince = Date.now();
    await page.waitForTimeout(50);
  }
}

// Leaving a page drops whatever it was still fetching, which the hook above would report as a
// failed request. So every move to another page waits for the one being left.
const openPage = page.goto.bind(page);
page.goto = async (...args) => {
  await settled();
  return openPage(...args);
};

let shotIndex = 0;
async function shot(name) {
  shotIndex += 1;
  const file = path.join(OUT, `${String(shotIndex).padStart(2, "0")}-${name}.png`);
  await page.screenshot({ path: file, fullPage: false });
  log(`  screenshot -> ${path.basename(file)}`);
}

/**
 * `shot()` for the dark-mode pass, which runs on its own page object.
 *
 * Shares the one counter so the dark screenshots always sort after the light ones.
 * They used to be hardcoded as 24/25/26, which silently started colliding as soon
 * as a step was added earlier in the run.
 */
async function darkShot(target, name, options = {}) {
  shotIndex += 1;
  const file = path.join(OUT, `${String(shotIndex).padStart(2, "0")}-${name}.png`);
  await target.screenshot({ path: file, ...options });
  log(`  screenshot -> ${path.basename(file)}`);
}

async function expectText(text, label) {
  try {
    // Visible ones only: the narrow-screen menu holds a hidden copy of every main link.
    await page.getByText(text, { exact: false }).filter({ visible: true }).first().waitFor({ timeout: 8000 });
    log(`  OK   sees "${label ?? text}"`);
  } catch {
    problems.push(`missing expected text: "${text}"`);
    log(`  FAIL does not see "${label ?? text}"`);
  }
}

/** Clicks the scanning switch and waits for the save, which is slow while the scanners are busy. */
async function toggleScanning(box) {
  const saved = page.waitForResponse(
    (res) => res.request().method() === "PATCH" && /\/admin\/vuln\/settings/.test(res.url()),
    { timeout: 60000 },
  );
  await box.click();
  await saved;
  await settled();
}

/** Chooses from the app's own drop-down: a button that opens a list, not a <select>. */
async function pick(label, option, scope = page) {
  await scope.getByLabel(label, { exact: true }).first().click();
  await page.getByRole("option", { name: option }).first().click();
  await page.waitForTimeout(300);
}

/** Opens an admin page the way a person does: the group in the side menu, then the page in it. */
async function adminPage(group, label, url) {
  if (!/\/admin/.test(page.url())) {
    await page.getByRole("link", { name: "Admin", exact: true }).click();
    await page.waitForURL(/\/admin/, { timeout: 10000 });
  }
  const menu = page.getByRole("complementary", { name: "Administration" }).or(page.getByRole("navigation", { name: "Administration" }));
  // The group's name can be followed by a count of what waits in it.
  const heading = menu.getByRole("button", { name: new RegExp(`^${group}`) });
  await heading.waitFor({ timeout: 10000 });
  // Groups are folded until opened; the one holding the page on screen is always open.
  if ((await heading.getAttribute("aria-expanded")) !== "true") await heading.click();
  await menu.getByRole("link", { name: label }).click();
  await page.waitForURL(url, { timeout: 10000 });
  await settled();
}

async function expectHidden(selectorText, label) {
  const count = await page.getByText(selectorText, { exact: false }).count();
  if (count > 0) {
    problems.push(`expected NOT to see: "${selectorText}"`);
    log(`  FAIL unexpectedly sees "${label ?? selectorText}"`);
  } else {
    log(`  OK   does not see "${label ?? selectorText}"`);
  }
}

async function login(target, email, password) {
  /*
    The password form sits behind a tab whenever single sign-on is configured, and only then.

    Both states are real and which one a developer gets depends on whether their database has
    a sign-on connection saved -- so this clicks the tab if it is there and ignores it if it is
    not. Without this, every check after step 2 fails on a machine where sign-on is enabled,
    all of them reporting a missing Email field rather than the tab that moved it.
  */
  const localTab = target.getByRole("tab", { name: "Local account" });
  if (await localTab.count()) await localTab.click();

  await target.getByLabel("Email").fill(email);
  await target.getByLabel("Password", { exact: true }).fill(password);
  await target.getByRole("button", { name: "Sign in" }).click();
}

// --- 1. login page ---------------------------------------------------------
log("1. login page");
/*
  The checks below were written against the seeded data, which lives in one environment ("test"
  in the demo). With nothing chosen the platform opens on production, so the environment is
  named in the first address; it survives the sign-in redirect and is remembered from then on.
*/
const DRIVE_ENVIRONMENT = process.env.UI_DRIVE_ENVIRONMENT ?? "test";
await page.goto(`${BASE}/projects?environment=${encodeURIComponent(DRIVE_ENVIRONMENT)}`, { waitUntil: "networkidle" });
await page.waitForURL(/\/login/, { timeout: 15000 }).catch(() => {});
if (!page.url().includes("/login")) problems.push(`expected redirect to /login, got ${page.url()}`);
else log(`  OK   redirected to ${page.url().replace(BASE, "")}`);
await expectText("Sign in");
await expectHidden("Forgot your password", "a forgot-password link that no longer exists");
await shot("login");

// --- 2. wrong password ------------------------------------------------------
log("2. wrong password shows a generic error");
await login(page, EMAIL, "wrong-password-here");
await expectText("Invalid email or password", "generic auth error");
await shot("login-error");

// --- 3. real login ---------------------------------------------------------
log("3. sign in");
await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
await page.getByRole("button", { name: "Sign in" }).click();
await page.waitForURL(/\/projects/, { timeout: 10000 });
await settled();
await expectText("payments-api");
await expectText("Unconfirmed", "unconfirmed status badge");
await expectText("Stale", "the stale badge on a project with no recent build");
await shot("projects-list");

// --- 4. dashboard ----------------------------------------------------------
log("4. dashboard overview");
await page.getByRole("link", { name: "Overview", exact: true }).click();
await page.waitForURL(`${BASE}/`, { timeout: 10000 });
await settled();
await expectText("Never scanned", "the estate tiles");
await expectText("Needs attention", "the triage queue that moved here from analytics");
await expectText("Recent scans");
await expectText("Awaiting confirmation");
/*
  The point of the split: the overview must NOT carry the inventory tables any more. A
  duplicate that quietly comes back is invisible in a screenshot and is exactly what this
  restructure was for.
*/
for (const owned of ["Most widely deployed packages", "Ecosystem mix", "Operating systems"]) {
  if ((await page.getByText(owned, { exact: false }).count()) > 0) {
    problems.push(`"${owned}" is back on the overview; analytics owns it`);
  }
}
log("  OK   the overview no longer duplicates the analytics inventory tables");
await shot("dashboard");

log("5. a dashboard tile links into a filtered list");
await page.getByRole("link", { name: /Stale projects/i }).first().click();
await page.waitForURL(/staleOnly=true/, { timeout: 10000 });
await settled();
await expectText("notification-relay", "the stale project");
await shot("dashboard-stale-drilldown");

// --- 6. filters ------------------------------------------------------------
log("6. filter and search on the projects list");
await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
await page.getByRole("textbox", { name: "Search by name" }).fill("payments");
await page.waitForTimeout(700);
await settled();
await expectText("payments-worker");
await shot("projects-search");

// --- 7. project detail -------------------------------------------------
log("7. project detail");
await page.getByRole("link", { name: "payments-api" }).first().click();
await page.waitForURL(/\/projects\/[0-9a-f-]+/, { timeout: 10000 });
await settled();
await expectText("Attributes");
await page.getByRole("tab", { name: "Current components" }).click();
await settled();
await expectText("log4j-core");
await expectText("critical", "business importance attribute value");
await expectText("Edit project", "admin-only edit affordance");
await shot("project-detail");

// --- 8. what changed in the latest build -----------------------------------
log("8. latest build changes (diff)");
await page.getByRole("tab", { name: "Latest build changes" }).click();
await settled();
await page.waitForTimeout(500);
await expectText("Comparing builds");
await expectText("unchanged");
await shot("project-diff");

// --- 9. packages no longer used --------------------------------------------
log("9. packages no longer in the current build");
await page.getByRole("tab", { name: "No longer used" }).click();
await settled();
await page.waitForTimeout(500);
await expectText("Packages no longer in the current build");
// The demo data upgrades log4j-core 2.14.1 -> 2.24.1, so the old version must
// appear here with the build it was last seen in. This is the whole reason the
// platform retains scan history.
await expectText("2.14.1", "the dropped log4j version");
await expectText("build", "the last-seen build reference");
await shot("project-removed");

log("10. hiding version upgrades narrows the list");
await page.getByLabel("Hide version upgrades").click();
await page.waitForURL(/ignoreVersion=true/, { timeout: 5000 });
await settled();
await page.waitForTimeout(500);
await expectText("Showing only packages with no remaining version");
await shot("project-removed-ignore-version");

// --- 11. scan history + detail ---------------------------------------------
log("11. scan history and a historical build");
await page.getByRole("tab", { name: /Scan history/ }).click();
await settled();
await page.waitForTimeout(400);
await expectText("Upload SBOM", "the manual upload affordance");
await shot("scan-history");

// A row's popup: the image first, its source, one Vulnerabilities tile with both sides, the SBOM size last.
log("11a. a build's popup");
{
  await page.locator("tbody tr").first().locator("td").nth(-3).click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor({ timeout: 5000 });
  const labels = (await dialog.locator("dt").allInnerTexts()).map((t) => t.trim().toUpperCase());
  const want = ["IMAGE", "SOURCE", "VULNERABILITIES", "SBOM"];
  if (JSON.stringify(labels) !== JSON.stringify(want)) problems.push(`the build popup shows ${labels.join(", ")}, not ${want.join(", ")}`);
  else log("  OK   the popup shows Image, Source, Vulnerabilities and SBOM, in that order");
  await shot("scan-history-popup");
  await dialog.getByRole("button", { name: "Close" }).last().click();
  await page.waitForTimeout(300);
}

// The modal is opened and screenshotted here but deliberately NOT submitted:
// payments-api's current build is what steps 7-10 above asserted against, and a
// real upload would replace it. The full upload flow runs later against the
// project created in the admin section, which starts with no scans at all.
log("11b. the manual upload dialog");
await page.getByRole("button", { name: "Upload SBOM" }).click();
await page.waitForTimeout(400);
await expectText("it becomes the current build", "the warning that this replaces current state");
await expectText("CycloneDX JSON file");
await expectText("Why is this being uploaded by hand?");
await shot("scan-upload-dialog");
await page.getByRole("button", { name: "Cancel" }).click();
await page.waitForTimeout(300);

const scanLinks = page.locator('a[href^="/scans/"]');
const scanCount = await scanLinks.count();
log(`  found ${scanCount} scan links`);
// The second-oldest: historical, and it has a build before it for step 12 to compare with.
await scanLinks.nth(Math.max(0, scanCount - 2)).click();
await page.waitForURL(/\/scans\/[0-9a-f-]+/, { timeout: 10000 });
await settled();
await expectText("Build provenance");
await expectText("SBOM SHA-256");
await expectText("Components in this build");
await shot("scan-detail");

// --- 12. compare two arbitrary builds --------------------------------------
log("12. compare-builds page");
const compare = page.getByRole("button", { name: "Compare with previous" });
if ((await compare.count()) > 0) {
  await compare.click();
  await page.waitForURL(/\/diff\?/, { timeout: 10000 });
  await settled();
  await page.waitForTimeout(500);
  await expectText("Compare builds");
  await expectText("From (earlier build)");
  await shot("scan-compare");
} else {
  log("  skip  this scan is the first build, so there is nothing to compare");
}

// --- 13. global package search ---------------------------------------------
log("13. global search, previously-used scope");
await page.getByRole("link", { name: "Package search" }).click();
await page.waitForURL(/\/search/, { timeout: 10000 });
await page.getByLabel("Package name").fill("commons-collections");
await page.waitForTimeout(800);
await settled();
await page.getByRole("radio", { name: "Previously used, not now" }).click();
await page.waitForTimeout(800);
await settled();
// A package every demo project removed outright. log4j-core would find nothing here: its old
// version was replaced by a newer one, which is an upgrade, not a removal.
await expectText("dropped", "the dropped badge");
await expectText("3.2.2", "the version it was last shipped at");
await shot("search-historical");

// --- 13b. analytics and inventory -------------------------------------------
/*
  Scanning is off at this point of a fresh installation, so analytics has nothing to report
  and must say so rather than draw a page of zeros. Its filled-in state is step 22e.
*/
log("13b. analytics before any vulnerability history");
await page.getByRole("link", { name: "Analytics" }).click();
await page.waitForURL(/\/analytics/, { timeout: 15000 });
await settled();
await expectText("Where vulnerabilities stand at the end of a period");
await expectText("Last 90 days", "the period choices");
await shot("analytics");

log("13c. inventory page");
await page.getByRole("link", { name: "Inventory" }).click();
await page.waitForURL(/\/inventory/, { timeout: 15000 });
await settled();
for (const title of ["Most used packages", "Runtime Images", "Language Runtimes", "Ecosystem Mix"]) {
  await expectText(title);
}
await shot("inventory");

log("13d. an inventory row drills into a filtered list");
// Scroll it into view first: the runtime table is below the fold, and a
// click on an off-screen row is not the interaction a reader would have.
const nodeRow = page.getByRole("link", { name: "Node.js" }).first();
await nodeRow.scrollIntoViewIfNeeded();
await nodeRow.click();
await page.waitForURL(/runtime=node/, { timeout: 10000 });
await settled();
// The list shows the filter it was opened with (the platform column itself left the table).
await expectText("Node.js", "the runtime filter on the filtered list");
await shot("inventory-runtime-drilldown");

// --- 13f. bulk package list search ------------------------------------------
/*
 * Reached from the package search tab's own mode toggle rather than from a shortcut on the
 * analytics page. The shortcut was removed: a list check answers "are we exposed to these
 * specific things", which belongs with search, not with estate reporting.
 */
log("13f. the package list search is reachable from the search tab");
await page.getByRole("link", { name: "Package search" }).click();
await page.waitForURL(/\/search/, { timeout: 10000 });
await page.getByRole("button", { name: "A list" }).click();
await page.waitForURL(/mode=list/, { timeout: 10000 });
await settled();
await expectText("Paste a package list");
await expectText("Search a list of packages", "the empty state before anything is pasted");
await shot("bulk-empty");

log("13g. searching a mixed-format list");
// Every accepted input form, plus deliberate misses. The seeded estate has
// express, lodash and log4j-core; the rest should come back as not found.
const BULK_LIST = [
  "# advisory batch",
  "express",
  "express@0.0.0-never-shipped",
  "lodash",
  "log4j-core",
  "django>=4.2",
  "pkg:npm/lodash@4.17.21",
  "@wb-track/shared-front",
  "logaas",
  "cnapp-ui",
  "keyv@6.0.0",
  "this is not a package at all",
].join("\n");

await page.locator("#bulk-input").fill(BULK_LIST);
await page.getByRole("button", { name: "Search list" }).click();
// Submitting registers the list and navigates to its shareable address.
await page.waitForURL(/\/search\/list\/[0-9a-f-]{36}/, { timeout: 15000 });
await settled();
const listUrl = page.url();
log(`  OK   navigated to a shareable list URL`);

await expectText("Packages searched");
await expectText("in use", "the in-use verdict");
await expectText("not found", "the not-found verdict");
// The distinction the feature exists for: present, but not at the version asked.
await expectText("other version", "the wrong-version verdict");
// A line that could not be parsed must be reported, not silently dropped.
await expectText("not understood", "the unparsed-line warning");
await expectText("matched across all versions", "the dropped-range notice");
await shot("bulk-results");

log("13h. the flat by-project view");
await page.getByRole("button", { name: "By project" }).click();
await page.waitForURL(/view=matches/, { timeout: 10000 });
await settled();
await expectText("Last seen in", "the shared hits table");
await shot("bulk-matches");

log("13i. the list URL is shareable");
// Reload from the bare URL: a colleague opening this link must get the results
// and the original text back, not an empty box.
await page.goto(listUrl, { waitUntil: "networkidle" });
const restored = await page.locator("#bulk-input").inputValue();
if (!restored.includes("@wb-track/shared-front")) {
  problems.push("a shared list URL did not repopulate the input");
  log("  FAIL shared URL lost the pasted list");
} else {
  log("  OK   shared URL restored the pasted list");
}

log("13j. the Excel export downloads");
const xlsx = await Promise.all([
  page.waitForEvent("download", { timeout: 30000 }),
  page.getByRole("link", { name: "Download Excel" }).click(),
]).then(([d]) => d);
const xlsxPath = path.join(OUT, "package-list.xlsx");
await xlsx.saveAs(xlsxPath);
const xlsxBytes = await fs.readFile(xlsxPath);
// A real workbook is a ZIP container, not a CSV wearing an .xlsx name.
if (xlsxBytes[0] !== 0x50 || xlsxBytes[1] !== 0x4b) {
  problems.push(`downloaded workbook is not a zip container (${xlsxBytes.length} bytes)`);
  log("  FAIL downloaded file is not a real .xlsx");
} else {
  log(`  OK   downloaded ${xlsx.suggestedFilename()} (${xlsxBytes.length} bytes)`);
}
if (!/^package-list-\d{4}-\d{2}-\d{2}\.xlsx$/.test(xlsx.suggestedFilename())) {
  problems.push(`unexpected workbook filename: ${xlsx.suggestedFilename()}`);
}

log("13j2. a saved list switches back to one package");
// It used to stay put: the saved list lives at /search/list/:id, which forced list mode.
await page.goto(listUrl, { waitUntil: "networkidle" });
await page.getByRole("button", { name: "One package" }).click();
await page.waitForTimeout(800);
if (!/\/search(\?|$)/.test(page.url()) || /mode=list|\/search\/list\//.test(page.url())) {
  problems.push(`One package from a saved list stayed on ${page.url()}`);
  log("  FAIL One package from a saved list did not switch");
} else {
  log("  OK   One package from a saved list switched");
}

log("13k. recent lists are offered on a fresh list search");
await page.goto(`${BASE}/search?mode=list`, { waitUntil: "networkidle" });
await expectText("Recent lists");
await shot("bulk-recent-lists");

log("13l. switching back to single-package mode");
await page.getByRole("button", { name: "One package" }).click();
await settled();
await expectText("Package name", "the single-search form");
// Mode is not carried in the URL once single is selected, and the list state must
// not leak across.
await expectHidden("Paste a package list", "the list form after switching away");

// --- 14. admin: projects ------------------------------------------------
log("14. admin panel, projects");
await page.getByRole("link", { name: "Admin", exact: true }).click();
await page.waitForURL(/\/admin\/?$/, { timeout: 10000 });
await settled();
await expectText("Administration");
await expectText("Needs you", "the admin home's work list");
await adminPage("Projects", /^Projects/, /\/admin\/projects/);
await expectText("Register project");
await shot("admin-projects");

log("15. register a project");
await page.getByRole("button", { name: "Register project" }).click();
await page.getByLabel("Name", { exact: true }).fill(TEST_APP);
// Attribute inputs are rendered from the definitions, not hardcoded - filling
// one proves that indirection actually works end to end.
const registerDialog = page.locator("dialog[open]");
await registerDialog.getByRole("button", { name: /^Owner/ }).click();
await registerDialog.getByRole("textbox", { name: "Owner" }).fill("ui-drive");
await registerDialog.getByRole("button", { name: /^Business importance/ }).click();
await registerDialog.getByText("high", { exact: true }).click();
await shot("admin-create-project");
await page.getByRole("button", { name: "Create project" }).click();
await page.waitForTimeout(1200);
await settled();
/*
 * Filtered to the new project before asserting it exists.
 *
 * The admin list is paginated and sorted, so whether a freshly created record
 * lands on the first page depends on its random name suffix. Asserting against the
 * unfiltered list passed for a long time and then started failing - not because
 * creation broke, but because that run drew a suffix that sorted onto page two.
 */
await page.getByLabel("Search projects", { exact: true }).fill(TEST_APP);
await page.waitForTimeout(900);
await settled();
await expectText(TEST_APP, "the newly registered project");
await shot("admin-project-created");

// --- 15b. manual SBOM upload, end to end ------------------------------------
/*
 * Driven against the project just registered rather than a demo one, because
 * it has no scans yet. That covers the case the feature most has to work for - an
 * project whose pipeline is not wired up - and it exercises the empty-history
 * state, the first-build path, and the duplicate guard without disturbing any
 * demo data the earlier assertions depend on.
 */
log("15b. upload an SBOM by hand for the new project");
// In the OS temp dir, not OUT: a run that dies mid-flight would otherwise leave a
// JSON file sitting in the screenshots folder looking like output.
const uploadFixture = path.join(os.tmpdir(), `ui-drive-upload-${SUFFIX}.cdx.json`);
await fs.writeFile(
  uploadFixture,
  JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      tools: { components: [{ type: "application", name: "syft", version: "1.18.1" }] },
      component: { type: "container", name: `local/${TEST_APP}:1.0.0` },
    },
    components: [
      {
        type: "operating-system",
        name: "alpine",
        version: "3.20.3",
        properties: [
          { name: "syft:distro:id", value: "alpine" },
          { name: "syft:distro:versionID", value: "3.20.3" },
        ],
      },
      /*
       * Locations, in the three shapes the origin classifier has to tell apart.
       *
       * express sits in the application's own tree, lodash in the image's global
       * node_modules, and `no-location-here` carries no location property at all - which is
       * what a non-Syft SBOM looks like and must render as "recorded no location" rather than
       * as a blank cell. The alpine marker above covers the fourth case, os_package.
       */
      {
        type: "library",
        name: "express",
        version: "4.19.2",
        "bom-ref": "ref-express",
        purl: "pkg:npm/express@4.19.2",
        properties: [
          { name: "syft:package:type", value: "npm" },
          { name: "syft:location:0:path", value: "/app/node_modules/express/package.json" },
          { name: "syft:location:0:layerID", value: "sha256:0000000000000000000000000000000000000000000000000000000000000001" },
        ],
      },
      {
        type: "library",
        name: "lodash",
        version: "4.17.21",
        "bom-ref": "ref-lodash",
        purl: "pkg:npm/lodash@4.17.21",
        properties: [
          { name: "syft:package:type", value: "npm" },
          { name: "syft:location:0:path", value: "/usr/local/lib/node_modules/lodash/package.json" },
          { name: "syft:location:0:layerID", value: "sha256:0000000000000000000000000000000000000000000000000000000000000002" },
        ],
      },
      {
        type: "library",
        name: "no-location-here",
        version: "1.0.0",
        "bom-ref": "ref-no-location",
        purl: "pkg:npm/no-location-here@1.0.0",
      },
    ],
    /*
     * A dependency graph, so the cell renders both halves of a package's provenance.
     *
     * express pulls in lodash and no-location-here; nothing pulls in express. That last part
     * is the case worth having on screen: express must show no dependants line at all rather
     * than "nothing depends on this", because null here means no edge was recorded and an
     * image scan produces exactly that for every npm package in the build.
     */
    dependencies: [{ ref: "ref-express", dependsOn: ["ref-lodash", "ref-no-location"] }],
  }),
  "utf8",
);

// The list is already filtered to TEST_APP by the step above, so this row lookup is
// deterministic rather than dependent on where the record sorted.
await page
  .locator("tbody tr", { hasText: TEST_APP })
  .locator('a[href^="/projects/"]')
  .first()
  .click();
await page.waitForURL(/\/projects\/[0-9a-f-]+/, { timeout: 10000 });
await settled();
await page.getByRole("tab", { name: /Scan history/ }).click();
await settled();
await page.waitForTimeout(400);
await expectText("No scans recorded", "the empty-history state");
await expectText("you can upload one now", "the empty state pointing at the upload button");

await page.getByRole("button", { name: "Upload SBOM" }).click();
await page.waitForTimeout(400);
await page.setInputFiles("#sbom-file", uploadFixture);
await page.getByLabel("Build number").fill("manual-1");
await page.getByLabel("Branch").fill("main");
await page
  .getByLabel("Why is this being uploaded by hand?")
  .fill("pipeline not wired up yet; scanned the release image locally");
await shot("scan-upload-filled");

// Scoped to the dialog: the card header's opener button carries the same label,
// and an unscoped locator would be a strict-mode violation while the modal is up.
await page.locator("dialog").getByRole("button", { name: "Upload SBOM" }).click();
await page.waitForTimeout(1500);
await expectText("SBOM uploaded", "the upload receipt");
await expectText("Yes - this scan", "confirmation that it became the current build");
await expectText("View the scan", "the link to the stored scan");
await shot("scan-upload-receipt");
await page.getByRole("button", { name: "Done" }).click();
await page.waitForTimeout(1200);
await settled();

// The history table must now show the build, badged as a manual upload.
await expectText(`local/${TEST_APP}`, "the uploaded build, by its image");
// Located by the badge's own tooltip rather than by the word "manual", which the
// build number "manual-1" would satisfy on its own - a match that would pass even
// if the badge were missing entirely.
const manualBadge = page.locator('[title^="Uploaded manually"]');
if ((await manualBadge.count()) === 0) {
  problems.push("scan history does not badge the manually uploaded scan");
  log("  FAIL no manual-source badge in the scan history");
} else {
  log("  OK   sees the manual-source badge");
}
await shot("scan-history-after-upload");

log("15c. the duplicate guard refuses the same file twice");
await page.getByRole("button", { name: "Upload SBOM" }).click();
await page.waitForTimeout(400);
await page.setInputFiles("#sbom-file", uploadFixture);
await page.locator("dialog").getByRole("button", { name: "Upload SBOM" }).click();
await page.waitForTimeout(1500);
await expectText("already has this exact SBOM", "the duplicate warning");
await expectText("Upload anyway", "the explicit override");
await shot("scan-upload-duplicate");
await page.getByRole("button", { name: "Cancel" }).click();
await page.waitForTimeout(300);

// Not left behind in the screenshots directory, where it would look like output.
await fs.unlink(uploadFixture);

log("15d. the uploaded scan reads as a normal build");
await page.locator('a[href^="/scans/"]').first().click();
await page.waitForURL(/\/scans\/[0-9a-f-]+/, { timeout: 10000 });
await settled();
await expectText("Build provenance");
await expectText("Uploaded by", "the uploader field replacing the ingest token");
await expectText(EMAIL, "the uploader's identity");
await expectText("Reason given for the manual upload");
await expectText("Components in this build");
await expectText("lodash", "a package from the uploaded SBOM");

/*
 * Where each package is, and which of the four origins it was classified as.
 *
 * All four are exercised by one table because the upload fixture was built to contain one of
 * each. The origin label is a heuristic over a path prefix, and the rule that makes it
 * acceptable is that the path is always rendered beside it - so this checks for both, not
 * just the badge.
 */
await expectText("Location", "the component location column");
await expectText("/app/node_modules/express/package.json", "an application-tree path");
await expectText("/usr/local/lib/node_modules/lodash/package.json", "an image path");
await expectText(
  "This SBOM recorded no location",
  "the wording for a package the SBOM gave no path for",
);
for (const [label, origin] of [
  ["Application", "a package in the application's own tree"],
  ["Image", "a package inherited from the image"],
]) {
  const badge = page.locator(`text="${label}"`);
  if ((await badge.count()) === 0) {
    problems.push(`scan detail does not show the ${label} origin badge`);
    log(`  FAIL no ${label} origin badge`);
  } else {
    log(`  OK   badges ${origin}`);
  }
}
await shot("scan-detail-manual");

// --- 16. admin: attributes --------------------------------------------------
log("16. admin panel, attributes");
await adminPage("Projects", "Attributes", /\/admin\/attributes/);
await expectText("Project attributes");
await expectText("squad");
await expectText("Choice from a list", "a list attribute's type");
await shot("admin-attributes");

// --- 17. admin: users -------------------------------------------------------
log("17. admin panel, users");
await adminPage("People", /^Users/, /\/admin\/access\/users/);
await expectText("Accounts");
await expectText(EMAIL);
await expectText("you", "the self badge");
await shot("admin-users");

log("18. create an account and reveal its one-time password");
await page.getByRole("button", { name: "New account" }).click();
await page.getByLabel("Sign-in identifier").fill(TEST_USER);
await page.getByRole("dialog").getByRole("button", { name: "Create account" }).click();
await page.waitForTimeout(1200);
await expectText("Shown once and never again", "the one-time-password warning");
await expectText(`Password for ${TEST_USER}`);
// Kept for step 18z, which signs in as this account. The value is shown exactly once.
const TEST_USER_TEMP_PASSWORD = (await page.locator("code.select-all").first().innerText()).trim();
if (!TEST_USER_TEMP_PASSWORD || TEST_USER_TEMP_PASSWORD.length < 12) {
  problems.push("could not read the generated password out of the dialog");
}
await shot("admin-user-created");
await page.getByRole("button", { name: "Done" }).click();
await page.waitForTimeout(800);
await settled();
await expectText("temp password", "the must-change-password badge");
await shot("admin-users-after-create");


/*
  18z. The account an administrator just created can actually get in.

  This is the whole point of creating one, and it was broken in a way no API test could see.
  An admin-issued password sets `mustChangePassword`, and while that flag is set the API
  refuses every authenticated route except whoami, change-password and logout. The
  change-password screen was nested inside the application shell, whose EnvironmentProvider
  fetches the environment list -- one of the refused routes. So the page rendered as that
  refusal's error banner and a Retry button that could never succeed, and the account was
  permanently unable to reach the only form that would release it.

  Every layer was individually correct: the API allowed the route, the router redirected to
  it, the page existed. Only a browser signing in as a genuinely new user shows it.

  The run ends signed back in as the administrator, because everything after this depends on
  that session.
*/
log("18z. a new account can change its password and get in");
{
  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL(/\/login/, { timeout: 10000 });
  await settled();

  await login(page, TEST_USER, TEST_USER_TEMP_PASSWORD);
  await page.waitForTimeout(2500);
  await settled();

  if (!/\/change-password/.test(page.url())) {
    problems.push(`a new account was not sent to the change-password screen (at ${page.url()})`);
  }

  /*
    The form itself, not a message about it. The broken version still said the right words --
    it rendered the API's "must be changed before you can continue" as an error -- so
    asserting on that text would have passed against a screen with no way forward. What
    distinguishes working from broken is whether there is something to type into.
  */
  const newPasswordField = page.locator("#new-password");
  if ((await newPasswordField.count()) === 0) {
    problems.push("the forced change-password screen shows no password form");
  } else {
    log("  OK   the form is on screen, not an error about it");
  }
  const body = await page.locator("body").innerText();
  if (/Retry/.test(body)) {
    problems.push("the forced change-password screen offers Retry instead of a form");
  }
  // The way out, for someone who cannot type the password they were sent.
  if (!/Sign out instead/.test(body)) {
    problems.push("the forced change-password screen offers no way to sign out");
  }
  await shot("forced-password-change");

  const CHOSEN = `ui-drive-chosen-${SUFFIX}-aA1!`;
  await page.locator("#current-password").fill(TEST_USER_TEMP_PASSWORD);
  await newPasswordField.fill(CHOSEN);
  await page.locator("#confirm-password").fill(CHOSEN);
  await page.getByRole("button", { name: "Change password" }).click();

  // Cleared flag, refetched session, then the redirect. Generous: three round trips.
  await page.waitForTimeout(5000);
  await settled();

  if (/\/change-password/.test(page.url())) {
    problems.push(`still stranded on the change-password screen after changing it (${page.url()})`);
  } else {
    log("  OK   lands in the application once the password is their own");
  }
  await shot("after-forced-password-change");

  // Back to the administrator. Everything below this point assumes that session.
  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL(/\/login/, { timeout: 10000 });
  await login(page, EMAIL, PASSWORD);
  await page.waitForTimeout(2000);
  await settled();
  if (/\/login/.test(page.url())) {
    problems.push("could not sign back in as the administrator after step 18z");
  }
}

// --- 18a. narrowing an account to particular groups and projects --------
//
// The API proof that a restricted account sees only its grants lives in the smoke test.
// What that cannot reach is whether an administrator can actually express the restriction:
// the modal has to load two independent grant sets, offer only groups from the environments
// currently ticked, and save two endpoints in the right order.
//
// The specific failure worth catching is a screen that looks like it worked. Saving posts to
// two endpoints, and if the second is skipped the boxes still show as ticked when reopened -
// from local state - while nothing was stored.
log("18a. granting an account access to particular groups");
{
  await page.goto(`${BASE}/admin/access/users`, { waitUntil: "networkidle" });
  await page.waitForTimeout(800);

  const row = page.locator("tbody tr", { hasText: TEST_USER });
  if ((await row.count()) === 0) {
    problems.push("the account created above is not in the users table");
  } else {
    const openManage = async () => {
      await row.getByRole("button", { name: "Manage" }).first().click();
      await page.waitForTimeout(1200);
    };
    await openManage();

    const dialog = page.locator("dialog[open]");
    const sees = dialog.getByRole("tablist", { name: "What this person sees" });
    const everything = sees.getByRole("tab", { name: "All projects" });
    const onlyGranted = sees.getByRole("tab", { name: "Only what is granted" });
    const selected = async (t) => (await t.getAttribute("aria-selected")) === "true";
    const tab = (name) => dialog.getByRole("tablist", { name: "Access" }).getByRole("tab", { name });
    const save = async () => {
      await dialog.getByRole("button", { name: "Save access" }).click();
      await page.waitForTimeout(1500);
      await settled();
    };

    await expectText(`User: ${TEST_USER}`, "the access window");
    // A new account sees only what it is granted, like one made at first sign-in.
    if (!(await selected(onlyGranted))) {
      problems.push("a new account does not open as seeing only what is granted");
    } else {
      log("  OK   a new account opens as seeing only what is granted");
    }
    await expectText("will see no projects at all", "the warning that nothing is granted yet");
    await page.waitForTimeout(1200);
    if (!/\(0\)/.test(await tab(/^Has Access To/).innerText())) {
      problems.push("a new account with nothing granted does not reach nothing");
    }

    // Grant exactly one project, save, reopen, and read it back from the server.
    await tab(/^Projects/).click();
    await dialog.getByLabel(/^Search projects/).or(dialog.getByPlaceholder(/^Search projects/)).first().fill(TEST_APP);
    await page.waitForTimeout(900);
    await dialog.getByText(TEST_APP, { exact: true }).first().waitFor({ timeout: 10000 });
    await dialog.getByRole("button", { name: /^Add/ }).first().click();
    await page.waitForTimeout(1200);
    if (!/\(1\)/.test(await tab(/^Has Access To/).innerText())) {
      problems.push("the reach does not count a project that was just granted");
    } else {
      log("  OK   the reach follows the choices before anything is saved");
    }
    await save();

    // Reopened, so this reads what was stored rather than what was typed.
    await openManage();
    if (!(await selected(onlyGranted))) {
      problems.push("the restriction did not persist");
    } else {
      await tab(/^Has Access To/).click();
      await page.waitForTimeout(500);
      if ((await dialog.getByText(TEST_APP).count()) === 0) {
        problems.push("the project grant did not persist");
      } else {
        log("  OK   the restriction and its grant were stored, not just displayed");
      }
    }
    await shot("admin-user-access");

    // Switch to all projects and back, so the switch itself is shown to store.
    await everything.click();
    await page.waitForTimeout(300);
    await save();
    await openManage();
    if (!(await selected(everything))) {
      problems.push("switching to all projects did not take effect");
    } else {
      log("  OK   the account can be switched to all projects");
    }
    await onlyGranted.click();
    await page.waitForTimeout(300);
    await save();
  }

  /*
    Closed on every path, including the ones that recorded a problem.

    A native <dialog> opened with showModal() makes the rest of the page inert, so a step
    that leaves one open does not fail on its own -- it fails the *next* step, with a
    timeout naming a nav link that is plainly visible in the screenshot. That is a
    genuinely confusing ten minutes, and it cost them once already.
  */
  const stillOpen = page.locator("dialog[open]");
  if ((await stillOpen.count()) > 0) {
    await stillOpen.getByRole("button", { name: "Cancel" }).first().click().catch(() => {});
    await page.waitForTimeout(500);
  }
}

// --- 18b. environments: the switcher, the comparison, and isolation in a browser
//
// The API-level proof that estates do not blend lives in the smoke test. What that cannot
// reach is the half of the promise a person actually experiences: a control in the header
// that changes what every page below it means. Two things go wrong here and neither is a
// console error - the switcher renders but the pages keep showing the previous estate's
// cached rows, or it switches and the pages never refetch.
//
// So this creates a real second estate, switches to it, and checks that a project
// which is plainly visible in the first one is *absent* - then switches back and checks it
// returns. An empty list is a weak assertion on its own, which is why both directions are
// driven.
log("18b. admin panel, environments");
const UI_ENV = `ui-drive-env-${SUFFIX}`;
{
  await adminPage("Projects", "Environments", /\/admin\/environments/);
  await expectText("Side by side");
  await expectText("Packages in use");
  await shot("admin-environments");

  // The switcher is in the header on every page, so it has to be here too.
  const switcher = page.getByLabel("Environment", { exact: true });
  await switcher.waitFor({ state: "visible", timeout: 10000 }).catch(() => {});
  if ((await switcher.count()) === 0) {
    problems.push("the header has no environment switcher");
  }
  const startingEnv = (await switcher.getAttribute("title")) ?? "";
  /** What the switcher offers: opened, read, and closed again. */
  const offered = async () => {
    const control = page.getByLabel("Environment", { exact: true });
    await control.click();
    const names = await page.getByRole("option").allInnerTexts();
    await page.keyboard.press("Escape");
    return names.map((n) => n.trim());
  };

  log("18c. creating a second estate through the UI");
  await page.getByRole("button", { name: "New environment" }).click();
  await page.waitForTimeout(400);
  await page.locator("dialog[open]").getByLabel("Name").fill(UI_ENV);
  await page.locator("dialog").getByRole("button", { name: "Create environment" }).click();
  await page.waitForTimeout(1200);
  await settled();
  /*
    Asserted against the table row, not with a bare text match.

    The side-by-side table above it carries the same name as a column heading, so a bare
    text match would pass without the environment being listed at all.
  */
  const newRow = page.locator("tbody tr", { hasText: UI_ENV });
  await newRow.first().waitFor({ state: "visible", timeout: 10000 }).catch(() => {});
  if ((await newRow.count()) === 0) {
    problems.push("the new environment is not listed in the environments table");
  } else {
    log(`  OK   sees "${UI_ENV}" in the environments table`);
  }

  // Present in the switcher, not only in the table it was created from.
  const options = await offered();
  if (!options.some((name) => name.includes(UI_ENV))) {
    problems.push(`the new environment is not offered in the switcher: ${options.join(", ")}`);
  }

  log("18d. switching estate changes what every page shows");
  await pick("Environment", UI_ENV);
  await page.waitForTimeout(600);

  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page.waitForTimeout(800);
  // The estate was created seconds ago and nothing has ever been uploaded to it. Projects are
  // platform-wide, so every project is listed, but with none of the other estate's scans: its
  // row must say it was never scanned here.
  await expectText(TEST_APP, "the project, which is in every estate");
  {
    const row = page.locator("tbody tr", { hasText: TEST_APP }).first();
    const text = (await row.innerText().catch(() => "")).replace(/\s+/g, " ");
    if (/\bnever\b/.test(text)) log("  OK   its row says it was never scanned here");
    else problems.push(`the new estate shows another estate's scan for ${TEST_APP}: ${text}`);
  }
  await shot("projects-empty-estate");

  log("18e. switching back restores the original estate");
  await pick("Environment", startingEnv);
  await page.waitForTimeout(600);
  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page.waitForTimeout(800);
  await expectText(TEST_APP, "the original estate's project after switching back");

  log("18f. deleting the estate requires its name typed back");
  await page.goto(`${BASE}/admin/environments`, { waitUntil: "networkidle" });
  await page.waitForTimeout(600);
  await page
    .locator("tbody tr", { hasText: UI_ENV })
    .getByRole("button", { name: "Delete" })
    .first()
    .click();
  await page.waitForTimeout(500);
  await expectText("There is no undo", "the deletion warning");

  const confirmDelete = page.locator("dialog").getByRole("button", { name: "Delete" });
  // Armed only by the typed name. A dialog whose confirm button works before anything is
  // typed is a confirmation in appearance only.
  if (await confirmDelete.isEnabled()) {
    problems.push("the delete button is armed before the environment name is typed");
  }
  await shot("admin-environment-delete");

  await page.locator("#confirm-word").fill(UI_ENV);
  await confirmDelete.click();
  await page.waitForTimeout(1200);
  await settled();
  if ((await page.locator("tbody tr", { hasText: UI_ENV }).count()) > 0) {
    problems.push("the deleted environment is still listed in the environments table");
  } else {
    log(`  OK   "${UI_ENV}" is gone from the environments table`);
  }

  const afterOptions = await offered();
  if (afterOptions.some((name) => name.includes(UI_ENV))) {
    problems.push("the deleted environment is still offered in the switcher");
  }
}

// --- 19. admin: pending queue ----------------------------------------------
log("19. admin panel, pending confirmation queue");
await adminPage("Projects", /^Awaiting Confirmation/, /\/admin\/pending/);
await expectText("Projects Awaiting Confirmation");
await expectText("risk-scoring-svc", "the seeded unconfirmed project");
await shot("admin-pending");

log("20. the merge dialog offers once vs. always");
await page.getByRole("button", { name: "Merge" }).first().click();
await page.waitForTimeout(500);
await expectText("Always merge");
await expectText("Just this once");
await expectText("Records a permanent alias");
await shot("admin-merge-dialog");
await page.getByRole("button", { name: "Cancel" }).click();
await page.waitForTimeout(400);

// --- 21. pipeline tokens, on the API Tokens page ------------------------------
log("21. API Tokens: pipeline tokens");
await page.getByRole("link", { name: "API Tokens" }).first().click();
await page.waitForURL(/\/api-access/, { timeout: 10000 });
await settled();
await expectText("My Tokens");
await expectText("Pipeline Tokens");
await expectText("Use this when", "the line saying when to use each kind");
// Env-configured tokens must be listed, or an operator is told "no tokens" on a
// deployment where CI is authenticating perfectly well.
await expectText("environment", "the env-sourced token badge");
// The Edit window renames a token, beside its description and environment.
{
  const pipeline = page.locator("#pipeline-tokens");
  await pipeline.getByRole("button", { name: "Edit" }).first().click();
  await page.getByLabel("Name").first().waitFor({ timeout: 10000 });
  await expectText("Builds already uploaded keep the name", "the rename hint");
  await shot("pipeline-token-edit");
  await page.getByRole("button", { name: "Cancel" }).click();
}
await shot("admin-tokens");
// The old Admin address still opens it.
await page.goto(`${BASE}/admin/tokens`, { waitUntil: "networkidle" });
if (!/\/api-access/.test(page.url())) problems.push(`the old CI tokens address led to ${page.url()}, not the API Tokens page`);
else console.log("  OK   the old CI tokens address opens the API Tokens page");

// --- 21b. admin: platform settings ------------------------------------------
/*
  The stale threshold. Driven through a save and back rather than just rendered, because the
  failure that matters is not a missing field: it is a value that saves and changes nothing,
  or one that changes the dashboards and cannot be put back. The value is restored before
  moving on, so a run of this script leaves the estate as it found it.
*/
log("21b. admin panel, the days without a scan");
await adminPage("Projects", /^Projects/, /\/admin\/projects/);
await expectText("No Recent Build");

// The old Settings and Configuration addresses have been linked to and bookmarked; they must
// land on a page that exists rather than 404, or an upgrade looks like a broken deployment.
for (const old of ["/admin/settings", "/admin/configuration", "/admin/vulnerabilities"]) {
  await page.goto(`${BASE}${old}`, { waitUntil: "networkidle" });
  await settled();
  const landed = new URL(page.url()).pathname;
  if (landed === old || !landed.startsWith("/admin/")) problems.push(`${old} did not lead to a current admin page, landed on ${landed}`);
  else log(`  OK   the old ${old} address leads to ${landed}`);
}
await page.goto(`${BASE}/admin/projects`, { waitUntil: "networkidle" });
await page.getByLabel("Days without a scan").waitFor({ timeout: 15000 });

const staleField = page.getByLabel("Days without a scan");
const original = await staleField.inputValue();
/*
  A value chosen to differ from the one already stored, rather than a fixed 7.

  Filling the field with what is already in it leaves the form clean, so Save never enables
  and the click below waits out its full timeout. That is not hypothetical: a run killed
  between the save and the restore at the end of this section leaves the stored threshold at
  the test value, and every later run then fails here -- on a step that has nothing to do with
  whatever was actually changed.
*/
const target = original === "7" ? "9" : "7";
await staleField.fill(target);
await page.getByRole("button", { name: "Save threshold" }).click();
await page.waitForTimeout(900);
await page.reload({ waitUntil: "networkidle" });
const saved = await page.getByLabel("Days without a scan").inputValue();
if (saved !== target) {
  problems.push(`stale threshold did not persist: expected ${target}, found ${saved}`);
} else {
  log("  OK   stale threshold saved and survived a reload");
}
await shot("admin-stale-threshold");

// Out of range must be refused by the UI, not sent and rejected by the API.
await page.getByLabel("Days without a scan").fill("0");
await page.waitForTimeout(250);
if (await page.getByRole("button", { name: "Save threshold" }).isEnabled()) {
  problems.push("Save stayed enabled for an out-of-range threshold");
} else {
  log("  OK   Save is refused for a threshold of 0");
}

await page.getByLabel("Days without a scan").fill(original);
await page.getByRole("button", { name: "Save threshold" }).click();
await page.waitForTimeout(900);
log(`  OK   stale threshold restored to ${original}`);

// --- 21c. admin: monthly report ----------------------------------------------
/*
  The monthly report, driven end to end: generate one, download the PDF, and confirm the
  delivery form refuses a mail server address that is really a URL.

  The last of those is the one worth a browser. "smtp://user:pass@host:25/" pasted into a
  hostname box is exactly what someone does when the field is next to a port field, and the
  failure it would cause -- the platform opening a connection somewhere unintended -- is
  invisible until it happens.

  Delivery settings are restored to their original values before moving on.
*/
log("21c. admin panel, monthly report");
await page.goto(`${BASE}/admin/reports`, { waitUntil: "networkidle" });
await page.waitForTimeout(800);
await expectText("Generate a report");
await expectText("Monthly delivery");
await expectText("Report history");

// The mail server has its own page (Email), so this tab must not still carry the form.
if ((await page.getByLabel("Mail server").count()) > 0) {
  problems.push("the mail server field is still on the report tab");
} else {
  log("  OK   delivery settings are no longer duplicated on the report tab");
}

await page.getByRole("button", { name: "Generate now" }).click();
// Walks the estate and renders a PDF, so it is slower than a form save (about 10 s on the demo).
const downloadLink = page.getByRole("link", { name: /Download .* report/ });
await downloadLink.first().waitFor({ timeout: 60000 }).catch(() => {});
if ((await downloadLink.count()) === 0) {
  problems.push("generating a report produced no download link");
} else {
  const href = await downloadLink.first().getAttribute("href");
  const pdf = await page.request.get(`${BASE}${href}`);
  const body = await pdf.body();
  // A PDF, not an error page rendered with a 200: the magic number is the only proof.
  if (!pdf.ok() || body.subarray(0, 4).toString() !== "%PDF") {
    problems.push(`report PDF was not a PDF: status ${pdf.status()}, ${body.length} bytes`);
  } else {
    log(`  OK   report generated and downloaded (${body.length} bytes)`);
  }
}

// The report must now appear in the history table with a PDF link of its own.
if ((await page.getByRole("link", { name: "PDF" }).count()) === 0) {
  problems.push("the generated report did not appear in the report history");
} else {
  log("  OK   the report appears in the history with a download link");
}

await shot("admin-reports");

// A URL in the hostname field must be refused by the API rather than accepted and used.
// The mail server has a page of its own, so the check follows it there.
await page.goto(`${BASE}/admin/email`, { waitUntil: "networkidle" });
await page.waitForTimeout(600);
const originalHost = await page.getByLabel("Mail server").inputValue();
await page.getByLabel("Mail server").fill("smtp://user:pass@relay.internal:25/");
await page.getByRole("button", { name: "Save mail server" }).click();
await page.waitForTimeout(900);
/*
  The message has to name the correction, not the category.

  It used to read "must be a hostname or IP address, with no scheme, port, path or
  credentials" -- accurate, and it lists four possible mistakes and leaves the reader to
  work out which one they made. Asserting on the specific correction is what stops it
  regressing to a generic phrase that technically passes a looser check.
*/
if ((await page.getByText(/drop the "smtp:\/\/" prefix/i).count()) === 0) {
  problems.push("a URL in the mail server field was accepted, or refused without saying why");
} else {
  log("  OK   a URL in the mail server field is refused, naming the fix");
}

// And the message lands against the field rather than in a banner that names nothing.
const hostFieldError = page.locator("#smtp-host ~ p.text-danger");
if ((await hostFieldError.count()) === 0) {
  problems.push("the mail server error is not shown against the mail server field");
} else {
  log("  OK   the error is shown against the field it is about");
}

/*
  Restored by reloading rather than by saving the original value back, so the discard
  touches no endpoint at all -- the point is to leave the estate exactly as it was found.
*/
await page.reload({ waitUntil: "networkidle" });
await page.waitForTimeout(600);
const restoredHost = await page.getByLabel("Mail server").inputValue();
if (restoredHost !== originalHost) {
  problems.push(`mail server field not restored: expected "${originalHost}", found "${restoredHost}"`);
} else {
  log("  OK   the rejected value was not saved");
}
await shot("admin-email");

// Automatic emails: the three tabs, the form and the editor. Nothing is saved or sent.
log("21c-2. automatic emails");
await page.goto(`${BASE}/admin/automatic-emails`, { waitUntil: "networkidle" });
await page.getByRole("button", { name: "Create Automatic Email" }).click();
await expectText("Other addresses");
await shot("admin-automatic-emails-form");
await page.keyboard.press("Escape");
await page.getByRole("link", { name: "Templates", exact: true }).or(page.getByRole("tab", { name: "Templates" })).or(page.getByRole("button", { name: "Templates", exact: true })).first().click();
await expectText("KEV Alert");
await expectText("Malicious Package");
await shot("admin-automatic-emails-templates");
await page.getByRole("link", { name: "History", exact: true }).or(page.getByRole("tab", { name: "History" })).or(page.getByRole("button", { name: "History", exact: true })).first().click();
await expectText("All results");
await shot("admin-automatic-emails-history");
await page.goto(`${BASE}/profile`, { waitUntil: "networkidle" });
await expectText("Notification email");
await page.goto(`${BASE}/admin/email`, { waitUntil: "networkidle" });
await page.waitForTimeout(600);

/*
  21d. A relay that cannot be reached must be reported as a relay problem.

  This is the regression that produced the bug report. Pressing the test button against an
  unreachable relay threw inside the mail library, reached the API's error handler as an
  unrecognised exception, and came back as 500 "Internal server error" -- which says the
  platform is broken when the platform is working and the relay is not, sending whoever
  reads it to the wrong system entirely.

  Driven against a host that cannot resolve, because that is reliable from any machine with
  no fixture to stand up. The assertion is on both halves: the reader is told what happened,
  and is NOT told the server failed.
*/
log("21d. an unreachable relay is diagnosed, not reported as a server error");
await page.getByLabel("Mail server").fill("mail.corp.invalid");
await page.getByLabel("From address").fill("sbom@intranet");
await page.waitForTimeout(300);

const presets = await page.getByRole("button", { name: /^(25|587|465) -/ }).count();
if (presets !== 3) {
  problems.push(`expected 3 port/encryption presets, found ${presets}`);
} else {
  log("  OK   the common port and encryption pairings are offered as presets");
}
await page.getByRole("button", { name: /^25 -/ }).click();
await page.waitForTimeout(300);

await page.getByRole("button", { name: "Test connection" }).click();
/*
  Waits for the diagnosis to appear rather than for a fixed budget.

  This was `waitForTimeout(10000)` -- a DNS failure plus the mailer's own timeout, generous
  on an idle machine. It is not generous enough on a busy one, and when it ran out early the
  gate reported "an unreachable relay produced no diagnosis on screen", which reads as the
  defect this check exists to catch rather than as the check being impatient.

  The catch is deliberate: if no diagnosis ever arrives, this falls through to the assertions
  below so the real problem is still reported, instead of failing here as a timeout.
*/
await page
  .getByText(/could not be resolved|Internal server error/i)
  .first()
  .waitFor({ timeout: 45000 })
  .catch(() => {});

const afterTest = await page.locator("body").innerText();
if (/Internal server error/i.test(afterTest)) {
  problems.push("an unreachable relay is still reported as an internal server error");
} else if (!/could not be resolved/i.test(afterTest)) {
  problems.push("an unreachable relay produced no diagnosis on screen");
} else {
  log("  OK   the failure names the host and says what to check");
}
await shot("admin-email-diagnosis");

// Reloaded so nothing typed above survives into the next step. Nothing was saved.
await page.reload({ waitUntil: "networkidle" });
await page.waitForTimeout(600);

// --- 21e. admin: repositories (GitLab) --------------------------------------
log("21e. admin panel, repositories");
await page.goto(`${BASE}/admin/repositories`, { waitUntil: "networkidle" });
await page.waitForTimeout(600);
await expectText("Add GitLab Server");
// The form refuses to add a server without its token, rather than failing on the server.
await page.getByRole("navigation", { name: "GitLab" }).getByText("Add GitLab Server").click();
await page.locator("#repo-name-new").fill("ui-drive GitLab");
await page.locator("#repo-url-new").fill("https://gitlab.invalid");
if (await page.getByRole("button", { name: "Add server" }).isEnabled()) {
  problems.push("a GitLab server can be added without a token");
} else {
  log("  OK   a server without a token cannot be added");
}
await shot("admin-repositories");
await page.reload({ waitUntil: "networkidle" });
await page.waitForTimeout(400);

// --- 22. admin: audit log ---------------------------------------------------
log("22. admin panel, audit log");
await adminPage("System", "Audit Log", /\/admin\/audit/);
// The address changes at once; the page itself shows once its code has loaded, which on a busy
// development server can take a moment. Until then the previous page stays on screen.
await page.getByRole("heading", { name: "Audit Log" }).first().waitFor({ timeout: 30000 });
await page.getByText("Registered project").first().waitFor({ timeout: 15000 }).catch(() => {});
await expectText("Audit log");
await expectText("Registered project", "the create entry from step 15");
await expectText("Created account", "the create entry from step 18");
await expectText(EMAIL, "the actor");
await shot("admin-audit");

/*
  22-err. The error log.

  The page exists because of a failure this drive can reproduce exactly: a form that says
  "Body validation failed" and nothing else. So the step causes a real rejection through the
  real UI, then checks both places the reason has to appear -- inline on the form, and in the
  error log afterwards.

  Asserting the inline message is the more important half. The field-level reasons were being
  produced by the API, serialised, sent, parsed by the client, and then dropped at render, so
  every layer looked correct in isolation and the screen was still unreadable. Only a browser
  sees that.
*/
log("22-err. a rejected form explains itself, and the rejection is logged");
{
  await page.goto(`${BASE}/admin/scanners/vulnerabilities`, { waitUntil: "networkidle" });
  await page.waitForTimeout(1000);

  // A URL with no scheme: the exact mistake that produced an unexplained refusal.
  await page.locator("#xray-url").fill("repository.example.com");
  await page.locator("#xray-user").fill("ui-drive-svc");
  await page.locator("#xray-token").fill("ui-drive-token");
  await page.waitForTimeout(200);
  await page.getByRole("button", { name: "Save connection" }).click();
  await page.waitForTimeout(2500);

  const shown = await page.locator("body").innerText();
  if (!/Body validation failed|validation failed/i.test(shown)) {
    problems.push("saving an invalid Xray URL produced no visible error at all");
  } else if (!/http:\/\/ or https:\/\//.test(shown)) {
    // The whole point of the fix: the summary alone is not an explanation.
    problems.push("the rejected URL was reported without saying what was wrong with it");
  } else {
    log("  OK   the form names the field and the reason, not just 'validation failed'");
  }
  await shot("admin-vuln-validation-detail");

  // A plain http host must now be accepted, since that is how Artifactory is commonly
  // published internally -- refusing it is what made this provider unusable.
  await page.locator("#xray-url").fill("http://repository.example.com");
  await page.waitForTimeout(400);
  const warned = await page.locator("body").innerText();
  if (!/unencrypted/i.test(warned)) {
    problems.push("a plain http Xray URL is accepted without warning that the token is exposed");
  } else {
    log("  OK   a plaintext URL is allowed and the exposure is stated");
  }

  // Reloaded so nothing typed above leaks into a later step. Nothing was saved: the URL that
  // was submitted was rejected, and the valid one was never submitted.
  await page.reload({ waitUntil: "networkidle" });
  await page.waitForTimeout(600);

  await page.goto(`${BASE}/admin/errors`, { waitUntil: "networkidle" });
  await page.waitForTimeout(1200);
  await expectText("Error log", "the error log page");

  const logged = await page.locator("body").innerText();
  if (!/provider\/xray/.test(logged)) {
    problems.push("the rejected request was not recorded in the error log");
  } else if (!/validation_failed/.test(logged)) {
    problems.push("the error log recorded the request without its error code");
  } else {
    log("  OK   the rejection is readable afterwards, without developer tools");
  }
  if (/ui-drive-token/.test(logged)) {
    problems.push("the error log page displayed the submitted API token");
  }
  await shot("admin-error-log");
}

// --- 22b. vulnerability scanning ---------------------------------------------
/*
 * Drives the feature through the real UI, including the state that matters most: with
 * scanning off there must be NO vulnerability nav item and no cards, because an empty
 * vulnerability panel reads as "no vulnerabilities" for an estate nobody assessed.
 *
 * The run leaves the flag exactly as it found it.
 */

/*
  22b-prov. Choosing the vulnerability database.

  Two things the API tests cannot reach. First, that the JFrog Xray option is *unselectable*
  until a connection works - the server refuses it either way, but a checkbox that fails with
  a validation error tells an administrator less than one that is visibly unavailable.

  Second, that a failed connection produces a readable diagnosis rather than a stack trace or
  a bare status code. Driven against a host that cannot resolve, which is reliable from any
  machine and is also the most likely real failure in a corporate network.
*/
log("22b-prov. the vulnerability database provider");
{
  await page.goto(`${BASE}/admin/scanners/vulnerabilities`, { waitUntil: "networkidle" });
  await page.waitForTimeout(1200);

  await expectText("Vulnerability database", "the provider card");
  await expectText("Grype", "the local database option");

  const xrayOption = page.getByRole("checkbox", { name: /JFrog Xray/ });
  await xrayOption.waitFor({ state: "visible", timeout: 10000 }).catch(() => {});
  if ((await xrayOption.count()) === 0) {
    problems.push("the provider card does not offer JFrog Xray");
  } else if (!(await xrayOption.isDisabled())) {
    /*
      A previous smoke run stores a connection, so this is only asserted when none exists.
      Reporting it unconditionally would fail on a database that has been smoke-tested,
      which is most of them.
    */
    log("  NOTE a connection is already stored on this estate, so the option is selectable");
  } else {
    log("  OK   JFrog Xray cannot be selected until a connection is configured");
  }

  log("22b-prov2. a connection that cannot be reached is diagnosed");
  await page.locator("#xray-url").fill("https://xray.invalid.example");
  await page.locator("#xray-user").fill("ui-drive-svc");
  await page.locator("#xray-token").fill("ui-drive-token");
  await page.waitForTimeout(300);
  await page.getByRole("button", { name: "Test connection" }).click();
  // DNS failure plus the client's own timeout budget, generously.
  await page.waitForTimeout(14000);

  const after = await page.locator("body").innerText();
  if (/Internal server error/i.test(after)) {
    problems.push("an unreachable Xray is reported as an internal server error");
  } else if (!/Could not reach JFrog Xray/.test(after)) {
    problems.push("an unreachable Xray produced no diagnosis on screen");
  } else {
    log("  OK   the failure names the host and says what to check");
  }
  await shot("admin-vuln-provider");

  // Reloaded so nothing typed above leaks into a later step. Nothing was saved: the test
  // button does not persist, and Save was never pressed.
  await page.reload({ waitUntil: "networkidle" });
  await page.waitForTimeout(600);
}

log("22b. vulnerability scanning admin panel");
await page.goto(`${BASE}/admin/scanners/vulnerabilities`, { waitUntil: "networkidle" });
await page.waitForTimeout(1200);
await expectText("Vulnerability scanning");
await expectText("Scanner", "the binary status card");
await expectText("Vulnerability database");
await expectText("Match coverage");
await expectText("Update history");
await expectText("Accepted risks");
// The panel must say where the binary was found, or where it looked if it was not.
await expectText("Update source", "the exact listing URL");
await shot("admin-vuln-scanning");

const enableBox = page.getByLabel("Enable vulnerability scanning");
const wasEnabled = (await enableBox.count()) === 0;
log(`  scanning was ${wasEnabled ? "already enabled" : "disabled"}`);

if (!wasEnabled) {
  // With it off, the nav must not offer a Vulnerabilities link at all.
  await page.goto(`${BASE}/`, { waitUntil: "networkidle" });
  await page.waitForTimeout(600);
  const navWhenOff = await page.getByRole("link", { name: "Vulnerabilities" }).count();
  if (navWhenOff !== 0) {
    problems.push("the Vulnerabilities nav item is shown while scanning is disabled");
    log("  FAIL nav item present while disabled");
  } else {
    log("  OK   no vulnerability nav item while disabled");
  }

  // And the page itself must explain rather than show zeros.
  await page.goto(`${BASE}/vulnerabilities`, { waitUntil: "networkidle" });
  await page.waitForTimeout(600);
  await expectText("are not available", "the not-assessed notice");
  await expectText("not a clean result", "the explicit disclaimer");
  await shot("vuln-disabled-notice");

  log("22c. enable scanning and wait for the sweep");
  await page.goto(`${BASE}/admin/scanners/vulnerabilities`, { waitUntil: "networkidle" });
  await toggleScanning(page.getByLabel("Enable vulnerability scanning"));
}

// Wait for coverage to reach 100% (or give up and report, rather than hanging).
// Ten minutes: three scanners over every package, on a machine that may have to unpack their
// databases first.
await page.goto(`${BASE}/admin/scanners/vulnerabilities`, { waitUntil: "load" });
// The page refreshes itself while a sweep runs, so it is watched rather than reloaded:
// that is also what an administrator sees.
const swept = await page
  .getByText(/\(100%\)/)
  .first()
  .waitFor({ timeout: 10 * 60 * 1000 })
  .then(() => true, () => false);
await settled();
log(`  sweep complete: ${swept}`);
if (!swept) problems.push("the vulnerability sweep did not finish within ten minutes");

if (swept) {
  await page.goto(`${BASE}/vulnerabilities`, { waitUntil: "networkidle" });
  await page.waitForTimeout(1200);
  await expectText("advisories", "the advisory count");
  await shot("vuln-search");

  // The CVE-by-alias path: grype reports log4shell under a GHSA id.
  log("22d. search by CVE number");
  // log4j 2.14.1 was upgraded away in the demo estate, so it is only reachable with
  // dropped packages included - which is also the realistic shape of this question when
  // someone checks historical exposure to an old CVE.
  await page.goto(`${BASE}/vulnerabilities?currentOnly=false`, { waitUntil: "networkidle" });
  await page.getByLabel("Search advisories").fill("CVE-2021-44228");
  await page.waitForTimeout(1800);
  await settled();
  const advisoryLink = page.locator('a[href^="/vulnerabilities/"]').first();
  if ((await advisoryLink.count()) > 0) {
    // The CVE is the name people know it by, whatever id the database files it under.
    const shown = (await advisoryLink.innerText()).trim();
    if (!shown.startsWith("CVE-2021-44228")) {
      problems.push(`an advisory with a CVE is listed as ${shown}`);
    } else {
      log("  OK   the advisory is listed under its CVE");
    }
    await advisoryLink.click();
    await page.waitForURL(/\/vulnerabilities\/.+/, { timeout: 10000 });
    await settled();
    await expectText("Also known as", "the alias field that makes CVE search work");
    await shot("vuln-advisory-detail");
  } else {
    log("  note: no advisory matched CVE-2021-44228 in this estate");
  }

  log("22e. overview and analytics carry the vulnerability sections");
  await page.goto(`${BASE}/`, { waitUntil: "networkidle" });
  await page.waitForTimeout(1200);
  // The overview's half of the split: who to chase. The packages ranking is on analytics.
  await expectText("Vulnerable projects");
  // The combined total, then the split that explains it. All three have to be present:
  // the total alone would be a base-image-age figure wearing a dependency label.
  await expectText("findings in total");
  await expectText("Application");
  await expectText("Runtime image");
  await shot("overview-with-vulnerabilities");

  log("22e-0. the Vulnerabilities box in the popup of every table with both sides");
  {
    // Both values of the administrator's severity setting, by changing only what this browser is told.
    for (const mode of ["critical-high", "all"]) {
      await page.route("**/api/v1/vuln-status*", async (route) => {
        const res = await route.fetch();
        await route.fulfill({ response: res, json: { ...(await res.json()), severities: mode } });
      });
      await checkVulnBox("/", mode);
      await checkVulnBox("/projects", mode);
      await checkVulnBox("/groups", mode);
      await checkVulnBox("/my-teams", mode);
      await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
      // A project with a build: one that has a package count.
      const built = page.locator("tbody tr").filter({ has: page.locator("td.nums.border-l", { hasText: /^[1-9]/ }) });
      const href = await built.locator('a[href^="/projects/"]').first().getAttribute("href", { timeout: 10000 }).catch(() => null);
      if (href) await checkVulnBox(`${href.split("?")[0]}?tab=history`, mode, { kevColumn: false });
      else problems.push("no project to open for the scan history's Vulnerabilities box");
      await checkPackageBox("/inventory", "Vulnerable Projects", "Advisories", mode);
      await checkPackageBox("/inventory", "Distribution", "Findings", mode);
      await page.unroute("**/api/v1/vuln-status*");
    }
  }

  await driveSort("/", "Project", { markerColumn: "KEV" });
  await driveSort("/", "High", { markerColumn: "KEV" });
  await driveSort("/inventory", "Package", { markerColumn: "Vulnerable Projects" });
  await driveSort("/inventory", "Findings", { markerColumn: "Distribution" });
  await driveSort("/vulnerabilities", "Advisory");
  await driveSort("/vulnerabilities", "Projects");

  log("22e-1. the analytics report, its period and its PDF");
  await page.goto(`${BASE}/analytics`, { waitUntil: "networkidle" });
  await page.waitForTimeout(1500);
  await expectText("Open vulnerabilities", "the headline tile");
  await expectText("What changed in", "the change table");
  await page.getByRole("button", { name: "Last 90 days" }).click();
  await page.waitForURL(/period=/, { timeout: 10000 });
  await settled();
  await shot("analytics-with-vulnerabilities");
  {
    // Followed rather than clicked: the PDF is served to open in the browser, not to save.
    const href = await page.getByRole("link", { name: "Download PDF" }).getAttribute("href");
    const pdf = await page.request.get(`${BASE}${href}`);
    const bytes = await pdf.body();
    if (!pdf.ok() || bytes.subarray(0, 5).toString() !== "%PDF-") {
      problems.push(`the analytics PDF is not a PDF: status ${pdf.status()}, ${bytes.length} bytes`);
    } else {
      log(`  OK   the analytics PDF downloads (${bytes.length} bytes)`);
    }
  }

  await page.goto(`${BASE}/`, { waitUntil: "networkidle" });
  await page.waitForTimeout(1000);
  // --- 22e-2. the dashboard filter ------------------------------------------
  /*
   * The filter is the part with the most ways to mislead, so it is driven rather than just
   * rendered. Three properties are checked: the URL carries it (a filtered dashboard has to
   * survive being pasted into a ticket), the page says it is filtered, and an excluded
   * scope reads as excluded rather than as zero findings.
   */
  log("22e-2. filtering by severity");
  await page.getByRole("group", { name: "Severity" }).getByRole("button", { name: "High" }).click();
  await page.waitForURL(/severity=high/, { timeout: 10000 });
  await page.waitForTimeout(1800);
  await expectText("Filtered:", "the banner naming the active filter");
  await expectText("Unfiltered, for reference", "what the figures were narrowed from");
  await shot("overview-filtered-severity");

  log("22e-3. filtering to application dependencies only");
  await page.getByRole("group", { name: "Package scope" }).getByRole("button", { name: "Application" }).click();
  await page.waitForURL(/scope=app/, { timeout: 10000 });
  await page.waitForTimeout(1800);
  // Excluded, not zero. This is the invariant the whole feature is built around, one level
  // down from the feature flag.
  await expectText("Excluded by the current filter", "the runtime-image panel under an app-only filter");
  await shot("overview-filtered-scope");

  log("22e-4. clearing the filter");
  await page.getByRole("button", { name: "Clear filter" }).click();
  await page.waitForTimeout(1800);
  if (/severity=|scope=/.test(new URL(page.url()).search)) {
    problems.push(`clearing the filter left it in the URL: ${page.url()}`);
  }
  const clearedText = await page.locator("body").innerText();
  if (clearedText.includes("Filtered:")) {
    problems.push("the filter banner survived clearing the filter");
  } else {
    log("  OK   filter cleared from the URL and the page");
  }

  log("22f. per-project findings tab");
  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page.getByRole("link", { name: "payments-api" }).first().click();
  await page.waitForURL(/\/projects\/[0-9a-f-]+/, { timeout: 10000 });
  await page.getByRole("tab", { name: /^Vulnerabilities/ }).click();
  await settled();
  await page.waitForTimeout(1200);
  // Asserted on copy unique to the tiles: the filter dropdown carries the same two
  // labels as <option> elements, and an unselected option is not visible, so a plain
  // text match resolves to the hidden one and times out.
  await expectText("Fixed by rebuilding on a newer runtime image", "the base-image tile");
  await expectText("across", "the affected-package count on the app tile");
  await shot("project-vulnerabilities");

  // --- 22g. accepting a risk ------------------------------------------------
  /*
   * Driven because this dialog had a real bug: it is the only modal in the app that mounts
   * already open, so StrictMode's double-invoked mount effect ran the cleanup while the
   * element was still connected, and the queued `close` event tore down the state that had
   * just opened it. The dialog appeared and vanished in the same frame.
   *
   * The waits are the point of the test. Asserting visibility immediately after the click
   * would pass even with the bug present, because the teardown arrives a task later - so
   * this settles first, then checks the dialog is still there.
   */
  // The list opens by package, where the button covers a whole row.
  log("22g-0. accepting the risk of a whole row, by package");
  await page.getByRole("button", { name: "By package" }).click();
  await settled();
  const rowButton = page.getByRole("button", { name: "Accept risk" }).first();
  if ((await rowButton.count()) === 0) {
    log("  note: no row on this project to accept");
  } else {
    await rowButton.click();
    await page.waitForTimeout(1500);
    const dialog = page.locator("dialog[open]");
    if ((await dialog.count()) === 0) {
      problems.push("the accept-risk dialog of a row closed immediately after opening");
    } else {
      await expectText("What it covers", "the list of what is accepted");
      const submit = dialog.getByRole("button", { name: /^Accept \d/ });
      const day = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
      await dialog.getByLabel("Until (required)").fill(day);
      await dialog.getByLabel("Why (required)").fill("ui-drive: checking the form");
      if (await submit.isEnabled()) {
        problems.push("a row's risk could be accepted without a stated claim");
      } else {
        log("  OK   a row's risk needs a stated claim");
      }
      await pick("VEX status", /^Affected/, dialog);
      if (!(await submit.isEnabled())) {
        problems.push("a row's risk could not be accepted with everything filled in");
      }
      for (const box of await dialog.getByRole("checkbox").all()) await box.uncheck();
      if ((await dialog.getByRole("button", { name: /^Accept [1-9]/ }).count()) > 0) {
        problems.push("a row with nothing ticked still offers to accept something");
      } else {
        log("  OK   nothing ticked, nothing to accept");
      }
      await shot("accept-risk-row");
      await dialog.getByRole("button", { name: "Cancel" }).click();
      await page.waitForTimeout(600);
      if ((await page.locator("dialog[open]").count()) > 0) {
        problems.push("the accept-risk dialog of a row did not close on Cancel");
      }
    }
  }

  log("22g. accepting a risk keeps its dialog open");
  await page.getByRole("button", { name: "Every finding" }).click();
  await settled();
  await page.waitForTimeout(600);
  const acceptButton = page.getByRole("button", { name: "Accept risk" }).first();
  if ((await acceptButton.count()) === 0) {
    log("  note: no unsuppressed finding on this project to accept");
  } else {
    await acceptButton.click();
    await page.waitForTimeout(900);
    const dialog = page.locator("dialog[open]");
    if ((await dialog.count()) === 0) {
      problems.push("the accept-risk dialog closed immediately after opening");
    } else {
      await expectText("Why is this risk accepted?", "the required-reason field");
      await expectText("It is hidden, not deleted", "the wording that makes the decision auditable");
      // The submit button must stay disabled until a reason is given: an unexplained
      // suppression is indistinguishable from a mistake six months later.
      const submit = dialog.getByRole("button", { name: "Accept risk" });
      if (await submit.isEnabled()) {
        problems.push("accept-risk submit was enabled with no reason entered");
      } else {
        log("  OK   dialog stayed open and requires a reason");
      }

      /*
        The VEX status. Three things are checked, and the third is the one that matters:

          - the field is asked at all
          - it starts unchosen, so nothing is published by taking the path of least resistance
          - a reason ALONE does not enable submit

        The last is what stops a suppression being created with no stated claim. Internally
        the three statuses read the same; to a recipient of the VEX document they do not, and
        "affected" is an admission that the product is vulnerable.
      */
      await expectText("What are you claiming?", "the VEX status field");
      const statusSelect = dialog.getByLabel("VEX status");
      if (!/Choose one/.test(await statusSelect.innerText())) {
        problems.push("the VEX status defaulted to a value instead of asking");
      }
      await dialog.getByLabel(/Why is this risk accepted/).fill("ui-drive: checking the form");
      await page.waitForTimeout(300);
      if (await submit.isEnabled()) {
        problems.push("accept-risk submit was enabled with a reason but no stated claim");
      } else {
        log("  OK   a reason alone is not enough; the claim must be stated");
      }

      // Justification is asked for `not affected` and only there -- it is the one state the
      // spec attaches one to, because there is nothing to justify about a finding you agree
      // is real. The API rejects the mismatch either way, so the form must not offer it.
      await pick("VEX status", /^Not affected/, dialog);
      await expectText("Why is it not affected?", "the justification field for not_affected");
      if (await submit.isEnabled()) {
        problems.push("submit was enabled for not_affected with no justification chosen");
      }
      await shot("accept-risk-modal");

      await pick("VEX status", /^Affected/, dialog);
      if ((await dialog.getByLabel("VEX justification").count()) > 0) {
        problems.push("the justification field stayed visible on a status that cannot carry one");
      } else {
        log("  OK   justification is asked for not_affected and only there");
      }
      if (!(await submit.isEnabled())) {
        problems.push("submit stayed disabled with a reason and a claim that needs no justification");
      }
      await dialog.getByRole("button", { name: "Cancel" }).click();
      await page.waitForTimeout(600);
      if ((await page.locator("dialog[open]").count()) > 0) {
        problems.push("the accept-risk dialog did not close on Cancel");
      }

      /*
        Now do it for real, so the admin table has a classified row to render.

        Checking the column against an empty table would have proved nothing -- and on an
        estate where nothing has been accepted, that is exactly what happens. This creates
        one, reads it back, and removes it in the same block so the window in which the run
        could leave a suppression behind on real data is as short as possible. The reason
        string is distinctive so a leftover from a failed run is identifiable.
      */
      const REASON = "ui-drive: temporary, removed by this run";
      await acceptButton.click();
      await page.waitForTimeout(900);
      const live = page.locator("dialog[open]");
      await live.getByLabel(/Why is this risk accepted/).fill(REASON);
      await pick("VEX status", /^Affected/, live);
      await live.getByRole("button", { name: "Accept risk" }).click();
      await page.waitForTimeout(1500);

      if ((await page.locator("dialog[open]").count()) > 0) {
        problems.push("the accept-risk dialog stayed open after a complete submission");
      }

      await page.goto(`${BASE}/admin/accepted-risks`, { waitUntil: "networkidle" });
      await page.waitForTimeout(900);
      const acceptedRow = page.locator("tbody tr", { hasText: REASON });
      if ((await acceptedRow.count()) === 0) {
        problems.push("the accepted risk did not appear in the admin table");
      } else {
        // The label, not the raw enum: "affected" alone reads as a database value, and this
        // column is where somebody checks what is being said on their behalf.
        await expectText("Affected, risk accepted", "the published status of the new row");
        // Scrolled into view first: the row can be below the fold on this page,
        // and a viewport screenshot of the page top is evidence of nothing.
        await acceptedRow.first().scrollIntoViewIfNeeded();
        await page.waitForTimeout(300);
        await shot("admin-accepted-risks-classified");

        await acceptedRow.first().getByRole("button", { name: "Remove" }).click();
        await page.waitForTimeout(1500);
        if ((await page.locator("tbody tr", { hasText: REASON }).count()) > 0) {
          problems.push("the accepted risk created by this run was not removed");
        } else {
          log("  OK   an accepted risk shows its published status, and was cleaned up");
        }
      }
    }
  }
}

// Restore the flag so a rerun starts from the same place.
if (!wasEnabled) {
  await page.goto(`${BASE}/admin/scanners/vulnerabilities`, { waitUntil: "networkidle" });
  const box = page.getByLabel(/Enabled . packages are matched|Enable vulnerability scanning/);
  if ((await box.count()) > 0) {
    await toggleScanning(box.first());
    log("  restored scanning to disabled");
  }
}

// --- 22b-dep. what pulled each package in -----------------------------------
//
// The actionable half of a finding, and the half a table cell can most easily get wrong:
// the line has to appear where an edge exists and be absent - not empty, not "none" -
// where one does not.
log("22b-dep. dependants in the component list");
{
  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page
    .locator("tbody tr", { hasText: TEST_APP })
    .locator('a[href^="/projects/"]')
    .first()
    .click();
  await page.waitForURL(/\/projects\/[0-9a-f-]+/, { timeout: 10000 });
  await settled();
  await page.waitForTimeout(600);

  await page.getByRole("tab", { name: "Current components" }).click();
  await settled();
  await page.waitForTimeout(400);

  const lodashRow = page.locator("tbody tr", { hasText: "lodash" }).first();
  const expressRow = page.locator("tbody tr", { hasText: "express" }).first();

  if ((await lodashRow.count()) === 0 || (await expressRow.count()) === 0) {
    problems.push("the uploaded fixture's packages are not on the project page");
  } else {
    const lodashText = (await lodashRow.innerText()).replace(/\s+/g, " ");
    const expressText = (await expressRow.innerText()).replace(/\s+/g, " ");

    if (!/Pulled in by\s*express@4\.19\.2/.test(lodashText)) {
      problems.push(`lodash row does not name what pulled it in: ${lodashText.slice(0, 160)}`);
    } else {
      log("  OK   lodash names express as what pulled it in");
    }

    /*
      express is depended on by nothing in this fixture. The cell must stay silent rather
      than assert a negative - null means "no edge recorded", which is the state every npm
      package in a container-image scan is in, and printing "nothing depends on this" there
      would be wrong on every row of such a build.
    */
    if (/Pulled in by/.test(expressText)) {
      problems.push(`express claims a dependant it does not have: ${expressText.slice(0, 160)}`);
    } else {
      log("  OK   a package with no recorded edge says nothing at all");
    }

    // The locations half must still be there: the two live in one cell and a change to
    // either can silently displace the other.
    if (!/node_modules/.test(lodashText)) {
      problems.push("the location line disappeared from the cell alongside the dependants");
    }
  }
  await shot("component-dependants");
}

// --- 22b-raw. downloading a build's SBOM from the history ---------------------
//
// The size cell in the scan history doubles as the download. Two things can go wrong and
// neither shows up as a console error: the anchor renders but points somewhere that 404s,
// or it renders without `download` and the browser displays the JSON instead of saving it.
// So this follows the href for real rather than trusting that a link exists.
log("22b-raw. SBOM download from the scan history");
{
  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page
    .locator("tbody tr", { hasText: TEST_APP })
    .locator('a[href^="/projects/"]')
    .first()
    .click();
  await page.waitForURL(/\/projects\/[0-9a-f-]+/, { timeout: 10000 });
  await page.getByRole("tab", { name: /Scan history/ }).click();
  await settled();

  const link = page.locator('tbody tr a[href*="/raw"]').first();

  // count() does not auto-wait, so it has to be given something that does. networkidle
  // fires when the request finishes, which is before React has rendered the row.
  await link.waitFor({ state: "visible", timeout: 10000 }).catch(() => {});

  if ((await link.count()) === 0) {
    problems.push("the scan history has no SBOM download link");
  } else {
    const href = await link.getAttribute("href");
    const label = (await link.innerText()).trim();

    if (!/^\/api\/v1\/scans\/[0-9a-f-]+\/raw$/.test(href ?? "")) {
      problems.push(`the SBOM link points somewhere unexpected: ${href}`);
    }

    // Without this the browser navigates to the JSON rather than saving it, which looks
    // like a broken page rather than a missing attribute.
    if ((await link.getAttribute("download")) === null) {
      problems.push("the SBOM link is missing the download attribute");
    }

    // The size has to stay readable as a size - it is still the cell's own content, and
    // turning it into a link must not have replaced it with a generic word.
    if (!/\d/.test(label)) {
      problems.push(`the SBOM cell no longer shows a size: "${label}"`);
    }

    // Follow it. A link that renders and 404s is the failure this step exists for.
    const res = await page.request.get(`${BASE}${href}`);
    if (res.status() !== 200) {
      problems.push(`the SBOM download returned ${res.status()}`);
    } else {
      const disposition = res.headers()["content-disposition"] ?? "";
      if (!/attachment/.test(disposition)) {
        problems.push(`the SBOM download is not served as an attachment: "${disposition}"`);
      }
      const body = await res.body();
      if (body.length === 0) {
        problems.push("the SBOM download returned an empty body");
      } else {
        try {
          JSON.parse(body.toString("utf8"));
          log(`  OK   ${label} of valid SBOM JSON, served as an attachment`);
        } catch {
          problems.push("the SBOM download is not parseable JSON");
        }
      }
    }
  }
  await shot("scan-history-download");
}

// --- 22c. exporting ---------------------------------------------------------
//
// The export dialog is the only place the disclosure boundary is visible to a human. The
// checks below are about what it *tells* somebody: which flavour they are about to download,
// and that the combination SPDX cannot represent is not offered at all rather than offered
// and rejected on click.
log("22c. export dialog");
{
  await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
  await page
    .locator("tbody tr", { hasText: TEST_APP })
    .locator('a[href^="/projects/"]')
    .first()
    .click();
  await page.waitForURL(/\/projects\/[0-9a-f-]+/, { timeout: 10000 });
  await settled();

  await page.getByRole("button", { name: "Export SBOM…" }).click();
  await page.waitForTimeout(400);

  await expectText("Format", "the export format field");
  await expectText("Assessments (VEX)", "the VEX section of the export dialog");
  // The disclosure wording, not just the label. "Safe to send outside the organization" is
  // the sentence that stops somebody handing over an enriched export by accident.
  await expectText("Safe to send outside the organization", "the inventory disclosure hint");

  const sbomHref = await page
    .locator('a[href*="/api/v1/exports/projects/"]')
    .first()
    .getAttribute("href");
  if (!/format=cyclonedx&flavour=inventory/.test(sbomHref ?? "")) {
    problems.push(`export link defaults wrong: ${sbomHref}`);
  }

  const vexHref = await page.locator('a[href$="/vex"]').first().getAttribute("href");
  if (!/\/api\/v1\/exports\/projects\/[0-9a-f-]+\/environments\/[0-9a-f-]+\/vex$/.test(vexHref ?? "")) {
    problems.push(`VEX link malformed: ${vexHref}`);
  }

  // Enriched must warn about what it carries, in different words from the inventory hint.
  await pick("Export contents", "Inventory with findings");
  await page.waitForTimeout(300);
  await expectText("Internal use", "the enriched disclosure hint");
  await shot("export-dialog-enriched");

  /*
    Switching to SPDX while "enriched" is selected. The dialog must fall back to inventory
    AND stop offering the combination: a Download button that is guaranteed to 400 would be a
    trap rather than a safeguard, and this is the interaction that produces it.
  */
  await pick("Export format", /SPDX/);
  await page.waitForTimeout(300);
  await page.getByLabel("Export contents", { exact: true }).click();
  const flavourOptions = await page.getByRole("option").count();
  await page.getByRole("option").first().click();
  if (flavourOptions !== 1) {
    problems.push(`SPDX still offers ${flavourOptions} content options; expected only inventory`);
  }
  const spdxHref = await page
    .locator('a[href*="/api/v1/exports/projects/"]')
    .first()
    .getAttribute("href");
  if (!/format=spdx&flavour=inventory/.test(spdxHref ?? "")) {
    problems.push(`SPDX export did not fall back to inventory: ${spdxHref}`);
  }
  await expectText("SPDX 2.3 has no representation", "the SPDX limitation note");
  await shot("export-dialog-spdx");

  // getByLabel, not getByRole: the modal carries both an aria-labelled x and a footer button
  // reading "Close", and a role lookup by name matches them both.
  await page.locator("dialog[open]").getByLabel("Close").first().click();
  await page.waitForTimeout(300);
  log("  OK   export dialog offers only combinations the API will serve");
}

// --- 23. clean up the records this run created ------------------------------
log("23. clean up");
// Navigated by URL rather than by link text. "Projects" and "Users" each
// appear twice - once in the main nav, once as an admin tab - and a name-based
// locator resolves to the main-nav one, which leaves the admin panel entirely.
await page.goto(`${BASE}/admin/access/users`, { waitUntil: "networkidle" });

/*
 * Loops over every `ui-drive-user` account, not just this run's.
 *
 * A run that crashes partway through leaves its account behind, and the next run's search
 * then matches two rows. Taking `.first()` clicked whichever sorted first - often the stale
 * one - and the confirmation dialog then asked for a name this run had never generated, so
 * cleanup hung waiting for a label that would never appear. The failure looked like a
 * broken dialog and was really an accumulated fixture, so this drains them all, exactly as
 * the project cleanup below already does.
 */
let usersDeleted = 0;
for (let attempt = 0; attempt < 10; attempt += 1) {
  await page.getByLabel("Search accounts").fill("ui-drive-user");
  await page.waitForTimeout(900);
  await settled();

  const rows = page.locator("tbody tr", { hasText: "ui-drive-user" });
  if ((await rows.count()) === 0) break;

  // Delete sits at the right of the Manage window's tab row, and asks in a window of its own.
  await rows.first().getByRole("button", { name: "Manage" }).click();
  await page.waitForTimeout(800);
  await page.locator("dialog[open]").first().getByRole("button", { name: "Delete", exact: true }).click();
  await page.waitForTimeout(400);

  const dialog = page.locator("dialog[open]").last();
  // The dialog names its own target, so the confirmation text is read from it rather than
  // assumed - that is what makes deleting an account this run did not create still work.
  const prompt = await dialog.locator("label").first().innerText();
  const target = prompt.replace(/^Type\s+/, "").replace(/\s+to confirm$/, "").trim();
  await dialog.getByLabel(prompt).fill(target);

  // Waits for the actual response rather than sleeping. A fixed delay that ends
  // while the request is still in flight makes the next navigation abort it, which
  // shows up as a spurious `requestfailed` and looks like an application bug.
  const userDeleted = page.waitForResponse(
    (res) => res.request().method() === "DELETE" && /\/admin\/users\//.test(res.url()),
    { timeout: 10000 },
  );
  await dialog.getByRole("button", { name: "Delete", exact: true }).click();
  const userDeleteRes = await userDeleted;
  if (userDeleteRes.status() !== 204) {
    problems.push(`user delete returned ${userDeleteRes.status()}, expected 204`);
    break;
  }
  usersDeleted += 1;
  if (target !== TEST_USER) log(`  note: also removed a leftover account (${target})`);
  await page.waitForTimeout(500);
}
if (usersDeleted === 0) {
  problems.push("cleanup found no ui-drive account to remove");
} else {
  log(`  OK   removed ${usersDeleted} test account(s)`);
}

await page.goto(`${BASE}/admin/projects`, { waitUntil: "networkidle" });
await page.getByLabel("Search projects", { exact: true }).fill("ui-drive-app");
await page.waitForTimeout(900);
await settled();

// Loops rather than deleting one, so a run that crashed partway through does
// not leave its project behind for every subsequent run to accumulate.
for (let attempt = 0; attempt < 10; attempt += 1) {
  const rows = page.locator('tbody tr a[href^="/projects/"]');
  if ((await rows.count()) === 0) break;

  const name = (await rows.first().innerText()).trim();
  await page.getByRole("button", { name: "Delete" }).first().click();
  await page.waitForTimeout(400);
  // The confirm word is the project's own name, so it has to be read from
  // the row rather than assumed to be this run's.
  await page.getByLabel(`Type ${name} to confirm`).fill(name);
  const appDeleted = page.waitForResponse(
    (res) => res.request().method() === "DELETE" && /\/admin\/projects\//.test(res.url()),
    { timeout: 10000 },
  );
  await page.getByRole("button", { name: "Delete", exact: true }).last().click();
  const appDeleteRes = await appDeleted;
  if (appDeleteRes.status() !== 200) {
    problems.push(`project delete returned ${appDeleteRes.status()}, expected 200`);
  }
  await page.waitForTimeout(600);
  await settled();
  log(`  OK   removed ${name}`);
}

await expectHidden(TEST_APP, "the deleted test project");
await shot("admin-after-cleanup");

// --- 24. dark mode ---------------------------------------------------------
// --- 23e. API access and personal tokens ------------------------------------
/*
  The page a developer is sent to, and the one feature on it that can silently not work: a
  token that mints but does not authenticate. Driven here rather than only in the smoke test
  because the secret is shown exactly once, in the browser, and a page that mints a token
  without displaying it is useless in a way no API assertion would catch.
*/
log("23e. API access page and a personal token");
await page.goto(`${BASE}/api-access`, { waitUntil: "networkidle" });
await expectText("Where the API is", "the API access card");
await expectText("/api/v1", "the API base URL");

{
  const name = `ui-drive-${Date.now().toString(36)}`;
  await page.locator("#token-name").fill(name);
  await page.getByRole("button", { name: "Create token" }).click();
  await page.waitForTimeout(1500);

  // Shown once: if the reveal is missing the token is unrecoverable, which is worse than a
  // failure because it looks like success.
  const reveal = page.locator("code.select-all").first();
  if ((await reveal.count()) === 0) {
    problems.push("a minted token was not displayed, so it cannot be recovered");
  } else {
    const secret = (await reveal.innerText()).trim();
    if (!secret.startsWith("sbp_")) {
      problems.push(`the minted token does not carry the sbp_ prefix: ${secret.slice(0, 8)}`);
    } else {
      log("  OK   the token is shown once, with its prefix");
    }

    // And it actually authenticates. Fetched from inside the page so it travels through the
    // same origin the app uses.
    const status = await page.evaluate(async (token) => {
      const r = await fetch("/api/v1/projects?pageSize=1", {
        headers: { Authorization: `Bearer ${token}` },
        // No cookie, so the bearer header is the only credential.
        credentials: "omit",
      });
      return r.status;
    }, secret);
    if (status === 200) log("  OK   the token authenticates a read with no cookie");
    else problems.push(`a freshly minted token did not authenticate: HTTP ${status}`);
  }

  await page.getByRole("button", { name: "Done" }).click();
  await page.waitForTimeout(400);

  // It appears in the list, defaulting to read-only -- the default is the safety property.
  const row = page.locator("tbody tr", { hasText: name }).first();
  if ((await row.count()) === 0) {
    problems.push("the new token is not listed");
  } else if (!/read only/.test(await row.innerText())) {
    problems.push("a new token does not default to read-only");
  } else {
    log("  OK   it is listed and defaults to read-only");
  }

  // Renamed in place: same token, new name.
  let current = row;
  if (await row.count()) {
    const renamed = `${name}-renamed`;
    await row.getByRole("button", { name: "Rename" }).click();
    await page.locator("#token-rename").fill(renamed);
    await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
    await page.waitForTimeout(1200);
    current = page.locator("tbody tr", { hasText: renamed }).first();
    if ((await current.count()) === 0) problems.push("a personal token renamed in its window kept its old name in the list");
    else log("  OK   a personal token is renamed");
  }

  // Revoke, so the run leaves nothing behind.
  if (await current.count()) {
    await current.getByRole("button", { name: "Revoke" }).click();
    await page.waitForTimeout(1200);
    log("  OK   revoked it again");
  }
}
await shot("api-access");

log("24. dark colour scheme");
// --- 23b. sortable column headers -------------------------------------------
/*
  Drives the arrows the way a person does, in the real browser, because the parts that
  break are the parts a request-level test cannot see: whether the header is actually a
  button, whether the caret reflects the state the rows are in, and whether the round trip
  reorders anything at all.

  Asserted through `aria-sort` rather than the caret glyph. It is the same state the
  screen reader gets, so a passing check means the control is announced correctly too - and
  it does not break the next time the arrows are restyled.
*/
/**
 * Opens the first row's popup of the table with Application and Runtime image columns and compares
 * its Vulnerabilities box with the row: same rows, same order, same numbers.
 */
async function checkVulnBox(route, mode, { kevColumn = true } = {}) {
  const label = `${route.replace(/[0-9a-f-]{36}/, "…")} (${mode})`;
  await page.goto(`${BASE}${route}`, { waitUntil: "networkidle" });
  await page.waitForTimeout(800);
  // My Teams loads a squad's table when the squad is opened.
  if (route === "/my-teams") {
    const squad = page.locator('main button[aria-expanded="false"]').first();
    if ((await squad.count()) > 0) {
      await squad.click();
      await page.locator("table").filter({ hasText: "Runtime image" }).first().waitFor({ timeout: 10000 }).catch(() => {});
    }
  }
  const table = page.locator("table").filter({ hasText: "Runtime image" }).first();
  if (route !== "/my-teams" && route !== "/groups") await table.waitFor({ timeout: 10000 }).catch(() => {});
  if ((await table.count()) === 0) {
    // My Teams and Groups can be empty here; the other pages always have the table.
    if (route === "/my-teams" || route === "/groups") log(`  note: ${label} has no such table to check`);
    else problems.push(`${label} has no table with Application and Runtime image`);
    return;
  }
  const keys = ["packages", "critical", "high", ...(mode === "all" ? ["medium", "low"] : []), "kev"];
  const columns = keys.length - (kevColumn ? 0 : 1);
  const groups = (await table.locator("thead tr").first().locator("th").allInnerTexts()).map((t) => t.trim()).filter(Boolean);
  if (groups.join().toLowerCase() !== "application,runtime image") problems.push(`${label} groups its columns as ${groups.join(", ")}`);

  const row = table.locator("tbody tr").first();
  const cells = (await row.locator("td").allInnerTexts()).map((t) => t.trim());
  const first = await table.locator("thead tr").last().locator("th").evaluateAll((ths) => ths.findIndex((th) => /^PKGs/.test(th.textContent.trim())));
  await row.locator("td").nth(first).click();
  const dialog = page.locator("dialog[open]");
  await dialog.waitFor({ timeout: 5000 });
  const boxes = await dialog.locator("[data-vuln-box]").evaluateAll((all) =>
    all.map((box) =>
      [...box.querySelectorAll("[data-vuln-row]")].map((r) => ({
        key: r.dataset.vulnRow,
        app: r.querySelector('[data-vuln-side="app"]').textContent.trim(),
        os: r.querySelector('[data-vuln-side="os"]').textContent.trim(),
      })),
    ),
  );
  const before = problems.length;
  if (boxes.length !== 1) problems.push(`${label}: the popup has ${boxes.length} Vulnerabilities boxes, not 1`);
  else {
    const box = boxes[0];
    if (box.map((r) => r.key).join() !== keys.join()) problems.push(`${label}: the box shows ${box.map((r) => r.key).join(", ")}, not ${keys.join(", ")}`);
    box.slice(0, columns).forEach((r, i) => {
      if (r.app !== cells[first + i] || r.os !== cells[first + columns + i])
        problems.push(`${label}: ${r.key} is ${r.app} / ${r.os} in the box and ${cells[first + i]} / ${cells[first + columns + i]} in the row`);
    });
  }
  const loose = (await dialog.locator("dt").allInnerTexts()).filter((t) => /^(PKGs|C|H|M|L|Crit|High|Med|Low|KEV)$/i.test(t.trim()));
  if (loose.length > 0) problems.push(`${label}: the popup also has loose tiles ${loose.join(", ")}`);
  if (problems.length === before) log(`  OK   ${label}: the box matches the row`);
  await dialog.getByRole("button", { name: "Close" }).last().click();
}

/** The same for a package or distribution: its popup's box against the severity columns of its row. */
async function checkPackageBox(route, column, what, mode) {
  const label = `${route} [${column}] (${mode})`;
  await page.goto(`${BASE}${route}`, { waitUntil: "networkidle" });
  const table = page.locator("table").filter({ has: page.getByRole("columnheader", { name: new RegExp(column, "i") }) }).first();
  await table.waitFor({ timeout: 10000 }).catch(() => {});
  if ((await table.count()) === 0) {
    problems.push(`${label} has no such table`);
    return;
  }
  const keys = ["critical", "high", ...(mode === "all" ? ["medium", "low"] : [])];
  const row = table.locator("tbody tr").first();
  const cells = (await row.locator("td").allInnerTexts()).map((t) => t.trim());
  const first = await table.locator("thead tr").last().locator("th").evaluateAll((ths) => ths.findIndex((th) => /^C(rit|ritical)?\W*$/.test(th.textContent.trim())));
  await row.locator("td").nth(first).click();
  const dialog = page.locator("dialog[open]");
  await dialog.waitFor({ timeout: 5000 });
  const box = await dialog.locator('[data-vuln-box="package"] [data-vuln-row]').evaluateAll((rows) =>
    rows.map((r) => ({ key: r.dataset.vulnRow, n: r.querySelector('[data-vuln-side="all"]').textContent.trim() })),
  );
  const before = problems.length;
  const want = ["all", ...keys, "kev"];
  if (box.map((r) => r.key).join() !== want.join()) problems.push(`${label}: the box shows ${box.map((r) => r.key).join(", ") || "nothing"}, not ${want.join(", ")}`);
  else keys.forEach((k, i) => {
    if (box[i + 1].n !== cells[first + i]) problems.push(`${label}: ${k} is ${box[i + 1].n} in the box and ${cells[first + i]} in the row`);
  });
  if (!(await dialog.innerText()).includes(what)) problems.push(`${label}: the box does not say ${what}`);
  if (problems.length === before) log(`  OK   ${label}: the box matches the row`);
  await dialog.getByRole("button", { name: "Close" }).last().click();
}

async function driveSort(route, headerName, { expectRowsChange = true, markerColumn = null } = {}) {
  await page.goto(`${BASE}${route}`, { waitUntil: "networkidle" });
  await page.locator("tbody tr").first().waitFor({ timeout: 15000 });

  /*
    The overview and inventory pages carry several tables at once, and they share column
    names - "Package" and "Projects" each appear in several of them. Unscoped, the lookup would
    take whichever header came first in the DOM and then compare row text from every table
    on the page, so a sort that worked would look broken and a broken one could look fine.
    `markerColumn` names a column unique to the intended table and scopes both to it.
  */
  const scope = markerColumn
    ? page
        .locator("table")
        .filter({ has: page.getByRole("columnheader", { name: new RegExp(markerColumn, "i") }) })
        .first()
    : page;
  const label = markerColumn ? `${route} [${markerColumn}]` : route;
  if (markerColumn) {
    if ((await scope.count()) === 0) {
      problems.push(`no table on ${route} has a "${markerColumn}" column`);
      return;
    }
    await scope.locator("tbody tr").first().waitFor({ timeout: 15000 });
  }

  const header = scope.getByRole("columnheader", { name: new RegExp(headerName, "i") }).first();
  const button = header.getByRole("button").first();
  if ((await button.count()) === 0) {
    problems.push(`"${headerName}" on ${label} has no sort button`);
    return;
  }

  const rowsNow = () => scope.locator("tbody tr").evaluateAll((trs) => trs.map((tr) => tr.textContent).join("|"));
  const sortState = () => header.getAttribute("aria-sort");

  const before = await rowsNow();
  const initial = await sortState();

  // First click: the column's natural direction.
  await button.click();
  await settled();
  await page.waitForTimeout(350);
  const firstDir = await sortState();
  const afterFirst = await rowsNow();

  if (firstDir !== "ascending" && firstDir !== "descending") {
    problems.push(`"${headerName}" on ${label} did not report a sort direction (aria-sort=${firstDir})`);
    return;
  }

  // Second click: the reverse.
  await button.click();
  await settled();
  await page.waitForTimeout(350);
  const secondDir = await sortState();
  const afterSecond = await rowsNow();

  if (secondDir === firstDir) {
    problems.push(`"${headerName}" on ${label} did not reverse on a second click (still ${secondDir})`);
  }
  /*
    Row text must actually change between the two directions. This is the assertion that
    catches a header wired to a column the API silently ignores - the caret would flip
    while the rows sat still, which is the failure mode most likely to ship unnoticed.
    Skipped where the table is too short or too uniform for a reversal to be visible.
  */
  if (expectRowsChange && afterFirst === afterSecond && afterFirst.includes("|")) {
    problems.push(`"${headerName}" on ${label} flipped its caret but did not reorder any rows`);
  }
  log(
    `  OK   ${label} "${headerName}": ${initial ?? "none"} -> ${firstDir} -> ${secondDir}` +
      `${before === afterFirst ? " (rows unchanged on first click)" : ""}`,
  );
}

log("23b. sortable column headers");
// One server-paginated table per shape, plus two client-sorted ones. Between them these
// cover both hooks, the attribute-keyed sort, and a ranked (non-alphabetical) column.
await driveSort("/projects", "Project");
await driveSort("/projects", "Last Scan");
await driveSort("/projects", "Squad");
await driveSort("/admin/access/users", "Identifier", { expectRowsChange: false });
await driveSort("/admin/audit", "Action");
await driveSort("/api-access", "Name", { expectRowsChange: false, markerColumn: "Source" });
await driveSort("/inventory", "Ecosystem", { markerColumn: "Share" });
await driveSort("/inventory", "Distribution", { markerColumn: "Distribution" });
await driveSort("/inventory", "Runtime", { markerColumn: "Runtime" });

// The tables that only exist while scanning is on are sorted in step 22e.

// The neutral state: a column nobody has clicked must announce itself as unsorted, or the
// caret is decoration rather than state.
await page.goto(`${BASE}/projects`, { waitUntil: "networkidle" });
await page.locator("tbody tr").first().waitFor({ timeout: 15000 });
const untouched = await page
  .getByRole("columnheader", { name: /Last Scan/i })
  .first()
  .getAttribute("aria-sort");
if (untouched !== "none") {
  problems.push(`an unclicked header reports aria-sort="${untouched}" instead of "none"`);
} else {
  log("  OK   an unclicked column announces itself as unsorted");
}
await shot("sortable-headers");

// --- 23c. exact-match checkbox ----------------------------------------------
/*
  The reported bug: searching "react" returned reactive-element and reactor but never react
  itself, with no visible way to narrow it. Both modes already existed behind a two-value
  dropdown in a row of other dropdowns, which is why nobody found it. Driven here to prove
  the checkbox is present, changes the query, and survives a reload - the last part matters
  because the mode lives in the URL and a shared link has to carry it.
*/
log("23c. exact name match");
await page.goto(`${BASE}/search?name=core&scope=all`, { waitUntil: "networkidle" });
await page.waitForTimeout(800);

const exactBox = page.getByLabel("Exact name match");
if ((await exactBox.count()) === 0) {
  problems.push("the package search has no 'Exact name match' checkbox");
} else {
  const containsCount = await page.locator("tbody tr").count();
  /*
    `click()`, not `check()`. Toggling re-renders the filter bar and React replaces the input
    node, so `check()` asserts against a handle that is no longer in the document and reports
    "clicking the checkbox did not change its state" even though it did. Verified below on a
    freshly resolved locator instead.
  */
  await exactBox.click();
  await settled();
  await page.waitForTimeout(800);

  if (!(await page.getByLabel("Exact name match").isChecked())) {
    problems.push("clicking 'Exact name match' did not check it");
  }

  if (!page.url().includes("match=exact")) {
    problems.push(`checking exact match did not reach the URL: ${page.url()}`);
  }
  const exactCount = await page.locator("tbody tr").count();
  // "core" is a substring of log4j-core and spring-core but is no package's whole name, so
  // exact matching must return strictly fewer rows.
  if (exactCount >= containsCount && containsCount > 0) {
    problems.push(`exact match returned ${exactCount} rows, not fewer than contains' ${containsCount}`);
  } else {
    log(`  OK   contains ${containsCount} rows -> exact ${exactCount} rows`);
  }

  // Survives a reload, which is what makes the mode shareable.
  await page.reload({ waitUntil: "networkidle" });
  await page.waitForTimeout(500);
  if (!(await page.getByLabel("Exact name match").isChecked())) {
    problems.push("the exact-match checkbox did not survive a reload");
  } else {
    log("  OK   the mode survives a reload, so a shared link carries it");
  }
  await shot("exact-name-match");

  await page.getByLabel("Exact name match").click();
  await settled();
  await page.waitForTimeout(500);
  if (page.url().includes("match=exact")) {
    problems.push("unchecking exact match left match=exact in the URL");
  } else {
    log("  OK   unchecking returns the URL to its default");
  }
}

// The list search carries the same control, defaulting the other way.
await page.goto(`${BASE}/search?mode=list`, { waitUntil: "networkidle" });
await page.waitForTimeout(500);
const listExact = page.getByLabel("Exact name match");
if ((await listExact.count()) === 0) {
  problems.push("the list search has no 'Exact name match' checkbox");
} else if (!(await listExact.isChecked())) {
  // Deliberately the opposite default: a pasted list is an audit, and every saved list was
  // run under exact matching.
  problems.push("the list search's exact-match checkbox does not default to checked");
} else {
  log("  OK   the list search defaults to exact matching");
}

// --- 24. the authentication tab -------------------------------------------
//
// The gate that matters for a new page: the endpoints can return correct JSON to a component
// that crashes on it, and nothing else here would notice. Deliberately exercises the failure
// path as well, because the diagnosis renderer is the part with branches in it.
log("\n24. single sign-on configuration");

await page.goto(`${BASE}/admin/authentication`, { waitUntil: "networkidle" });
await page.waitForTimeout(900);
await expectText("Single sign-on", "the authentication tab");

// The redirect URI has to be readable before anything is configured -- it is the string an
// administrator has to hand their directory team, and needing to run a test to learn it would
// make that a chicken-and-egg.
await expectText("/api/v1/auth/oidc/callback", "the redirect URI to register");

{
  const enable = page.getByRole("checkbox", { name: /Offer the organization sign-in button/ });
  if (await enable.isEnabled()) {
    problems.push("the sign-on switch was offered with no connection configured");
  } else {
    log("  OK   the switch is inert until there is something to switch on");
  }
}

/*
  A deliberately unresolvable issuer, so the diagnosis renders without this gate depending on
  reaching Microsoft. `.invalid` is reserved by RFC 2606 and never resolves, so it fails fast
  and identically on every machine.

  Nothing is saved: testing unsaved values takes the candidate path, which does not record a
  verdict, so this leaves no state behind for the next run or for the smoke test.
*/
const DRIVE_SECRET = "ui-drive-oidc-secret";
await page.getByLabel("Issuer URL").fill("https://oidc.invalid/v2.0");
await page.getByLabel("Application (client) ID").fill("ui-drive-client");
await page.getByLabel("Client secret").fill(DRIVE_SECRET);
await page.waitForTimeout(200);
await page.getByRole("button", { name: "Test connection" }).click();
/*
  Waits for the verdict, not for a fixed interval.

  This was `waitForTimeout(2500)`, which is long enough on an idle machine and not on a busy
  one -- it reported "an unreachable issuer did not render as a failure" on a run where the
  server had answered correctly in 67ms and the page rendered it a moment after the check
  looked. A gate that fails when the machine is loaded teaches people to re-run it rather
  than read it, which is worse than no gate.
*/
await page
  .locator("span")
  .filter({ hasText: /^(Failed|Working|Reachable)$/ })
  .first()
  .waitFor({ timeout: 20000 });
await settled();

{
  const body = await page.locator("body").innerText();
  if (!/Failed/.test(body)) {
    problems.push("an unreachable issuer did not render as a failure");
  } else if (!/issuer_unreachable/.test(body)) {
    problems.push("the failure rendered without the code that names it");
  } else {
    log("  OK   an unreachable issuer is diagnosed on the page, with its code");
  }
  // The secret was typed into this form and sent to the server. It must not come back, and
  // must not be echoed into the diagnosis -- which carries text this platform did not author.
  if (new RegExp(DRIVE_SECRET).test(body)) {
    problems.push("the authentication page displayed the submitted client secret");
  }
}

await shot("admin-authentication");

// Reloaded so nothing typed above leaks into a later step. Nothing was saved.
await page.reload({ waitUntil: "networkidle" });
await page.waitForTimeout(500);
{
  const after = await page.locator("body").innerText();
  if (/oidc\.invalid/.test(after)) {
    problems.push("testing an unsaved connection stored it anyway");
  } else {
    log("  OK   testing unsaved values stored nothing");
  }
}

await context.close();
const darkContext = await browser.newContext({
  viewport: { width: 1500, height: 950 },
  colorScheme: "dark",
});
const darkPage = await darkContext.newPage();
watch(darkPage, "dark ");
await darkPage.goto(`${BASE}/login`, { waitUntil: "networkidle" });
await login(darkPage, EMAIL, PASSWORD);
await darkPage.waitForURL(`${BASE}/`, { timeout: 10000 });
await darkPage.waitForLoadState("networkidle");
// Wait for real content, not just a quiet network: otherwise the shot can catch
// the loading state and tell us nothing about how the page looks.
await darkPage.getByText("Needs attention").waitFor({ timeout: 10000 });
// Numbered off the same counter as `shot()`, so adding a step earlier in the run
// no longer makes the dark screenshots collide with light ones.
await darkShot(darkPage, "dark-dashboard");

await darkPage.goto(`${BASE}/analytics`, { waitUntil: "networkidle" });
await darkPage.getByText("Where vulnerabilities stand").first().waitFor({ timeout: 15000 });
await darkShot(darkPage, "dark-analytics", { fullPage: true });

await darkPage.goto(`${BASE}/admin/access/users`, { waitUntil: "networkidle" });
await darkPage.locator("tbody tr").first().waitFor({ timeout: 10000 });
await darkShot(darkPage, "dark-admin-users");

const bg = await darkPage.evaluate(() => getComputedStyle(document.body).backgroundColor);
log(`  body background in dark mode: ${bg}`);
if (bg === "rgba(0, 0, 0, 0)" || bg === "transparent") {
  problems.push("body has no explicit background in dark mode");
}

// --- 25. horizontal overflow ------------------------------------------------
// `/inventory` and a bulk result carry the widest tables in the app, so they are the
// routes most likely to push the body sideways.
const OVERFLOW_ROUTES = [
  "/",
  "/projects",
  "/search",
  "/analytics",
  "/inventory",
  // The saved list from step 13g, so the check covers a populated rollup table
  // rather than the empty state.
  listUrl.replace(BASE, ""),
  "/admin/audit",
  // Wide rows: a method, a full path, a code and a message all on one line.
  "/admin/errors",
];
for (const route of OVERFLOW_ROUTES) {
  await darkPage.goto(`${BASE}${route}`, { waitUntil: "networkidle" });
  await darkPage.waitForTimeout(600);
  const overflow = await darkPage.evaluate(
    () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
  );
  if (overflow) problems.push(`page body scrolls horizontally at ${route}`);
}
log(`  OK   checked horizontal overflow on ${OVERFLOW_ROUTES.length} routes`);

await darkContext.close();
await browser.close();

// --- report ----------------------------------------------------------------
console.log("\n" + "=".repeat(64));
if (problems.length === 0) {
  console.log("UI drive: no problems detected");
  process.exit(0);
} else {
  console.log(`UI drive: ${problems.length} problem(s)`);
  for (const p of problems) console.log(`  - ${p}`);
  process.exit(1);
}
