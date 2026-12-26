/**
 * How long an upload waits for its findings while the whole estate is being re-checked.
 *
 * Runs the real sweep, worker and merging against a throwaway database with stand-in scanners
 * that only sleep, at the speeds measured on real ones (a start-up cost per run plus seconds per
 * 1,000 packages) and a deliberately slow Xray. Clocks run SPEEDUP times faster; the figures
 * printed are converted back to real time.
 *
 *   BENCH_DATABASE_URL=postgres://.../sbom_bench npx tsx packages/api/test/bench/upload-during-recheck.ts
 *
 * The database name must end in `_bench`: its tables are emptied.
 */
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import type { VulnScanner } from "@sbom/shared";
import { loadConfig } from "../../src/config.js";
import { createDb } from "../../src/db/client.js";
import { SettingsService } from "../../src/modules/settings/settings.service.js";
import { buildVulnerabilityServices } from "../../src/modules/vulnerabilities/services.js";
import { advisoryStore } from "../../src/modules/vulnerabilities/fix-answers.js";
import { scanResultStore } from "../../src/modules/vulnerabilities/scan-results.js";
import { CompositeScanner, XRAY_RULES } from "../../src/services/scanner/composite.js";
import type { ParsedFinding, ScannablePackage, VulnerabilityScanner } from "../../src/services/scanner/types.js";

const SPEEDUP = Number(process.env.BENCH_SPEEDUP ?? 20);
const PACKAGES = Number(process.env.BENCH_PACKAGES ?? 40_000);
const NEW_PACKAGES = 300;
const SHARED_PACKAGES = 1_200;
const LIMIT_MS = Number(process.env.BENCH_LIMIT_MS ?? 9 * 60_000);

const url = process.env.BENCH_DATABASE_URL ?? "";
if (!/_bench$/.test(url)) throw new Error("BENCH_DATABASE_URL must name a database ending in _bench; it is emptied.");

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const quiet = { info() {}, debug() {}, warn: (o: unknown, m?: string) => console.log("  warn:", m, (o as { err?: Error }).err?.message ?? ""), error: console.error } as never;

const running = new Map<string, number>();
let mostLocalAtOnce = 0;
let xrayRequests = 0;

/** Seconds of real time: `start` per run, plus `per1000` for every 1,000 packages. */
function standIn(name: VulnScanner, start: number, per1000: number, chunk = Infinity, parallel = 1) {
  let builtAt = new Date(Date.now() - 86_400_000);
  const scanner: VulnerabilityScanner = {
    name,
    availability: async () => ({ available: true, version: "1", path: name, resolvedBy: "settings", supportedDbSchema: null, attempts: [] }),
    dbStatus: async () => ({ present: true, builtAt, schemaVersion: "1", valid: true, error: null, path: name }),
    watermark: async () => builtAt,
    listingUrl: async () => name,
    checkReachable: async () => ({ reachable: true, url: name, message: null }),
    updateDb: async () => ({ outcome: "already-current", message: "", builtBefore: builtAt, builtAfter: builtAt, schemaVersion: "1", sourceUrl: null }),
    importDb: async () => ({ outcome: "failed", message: "", builtBefore: builtAt, builtAfter: builtAt, schemaVersion: "1", sourceUrl: null }),
    match: async (packages) => {
      running.set(name, (running.get(name) ?? 0) + 1);
      const local = [...running].filter(([n, c]) => n !== "xray" && c > 0).reduce((n, [, c]) => n + c, 0);
      mostLocalAtOnce = Math.max(mostLocalAtOnce, local);
      const requests = Math.max(1, Math.ceil(packages.length / chunk));
      if (name === "xray") xrayRequests += requests;
      const each = start + (Math.min(packages.length, chunk) / 1000) * per1000;
      await sleep((Math.ceil(requests / parallel) * each * 1000) / SPEEDUP);
      running.set(name, running.get(name)! - 1);
      return {
        findings: packages.filter((p) => p.componentId % 5 === 0).map((p) => finding(name, p)),
        grypeVersion: null,
        dbBuiltAt: builtAt,
        unmappedFindings: 0,
        submittedComponentIds: packages.map((p) => p.componentId),
      };
    },
  };
  return { member: { name, scanner }, publish: () => { builtAt = new Date(); } };
}

function finding(source: VulnScanner, p: ScannablePackage): ParsedFinding {
  return {
    componentId: p.componentId, source, vulnerabilityId: `CVE-2020-${10_000 + (p.componentId % 900)}`, severity: "high", aliases: [],
    cvssBaseScore: null, cvssVector: null, epssScore: null, epssPercentile: null, knownExploited: false, description: "text",
    summary: null, cwes: [], dataSource: null, namespace: null, urls: [], fixState: "unknown", fixVersions: [], matchType: null, affectedRange: null,
  };
}

const config = loadConfig({ NODE_ENV: "test", LOG_LEVEL: "silent", DATABASE_URL: url, SESSION_SECRET: "t".repeat(48), PUBLIC_URL: "http://localhost:5173" });
const db = createDb(config);
const one = async <T>(q: ReturnType<typeof sql>) => (await db.execute(q)).rows[0] as T;

async function addBuild(name: string, componentRange: ReturnType<typeof sql>): Promise<string> {
  const [project, instance, scan] = [randomUUID(), randomUUID(), randomUUID()];
  await db.execute(sql`INSERT INTO project (id, name) VALUES (${project}, ${name})`);
  await db.execute(sql`INSERT INTO project_instance (id, name, environment_id, project_id) SELECT ${instance}, ${name}, id, ${project} FROM environment ORDER BY created_at LIMIT 1`);
  await db.execute(sql`INSERT INTO scan (id, instance_id, sbom_blob_key, sbom_sha256) VALUES (${scan}, ${instance}, ${scan}, ${scan})`);
  await db.execute(sql`INSERT INTO scan_component (scan_id, component_id, instance_id) SELECT ${scan}, c.id, ${instance} FROM component c WHERE ${componentRange}`);
  await db.execute(sql`UPDATE project_instance SET latest_scan_id = ${scan}, last_scan_at = now(), scan_count = 1 WHERE id = ${instance}`);
  return scan;
}

const addComponents = (from: number, to: number) => db.execute(sql`
  INSERT INTO component (identity_hash, name, version, ecosystem, purl)
  SELECT 'bench-' || i, 'package-' || i, '1.0.0', 'npm', 'pkg:npm/package-' || i || '@1.0.0' FROM generate_series(${from}::int, ${to}::int) i`);

const real = (ms: number) => {
  const s = Math.round((ms * SPEEDUP) / 1000);
  return s >= 120 ? `${(s / 60).toFixed(1)} min` : `${s} s`;
};

async function main() {
  await migrate(db, { migrationsFolder: path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../drizzle") });
  await db.execute(sql`TRUNCATE project, component, vulnerability, scanner_advisory_text RESTART IDENTITY CASCADE`);
  await db.execute(sql`DELETE FROM setting WHERE key LIKE 'vuln.%'`);
  await db.execute(sql`INSERT INTO environment (name) SELECT 'Bench' WHERE NOT EXISTS (SELECT 1 FROM environment)`);

  await addComponents(1, PACKAGES);
  for (let at = 0; at < PACKAGES; at += 1_000) await addBuild(`project-${at}`, sql`c.id > ${at} AND c.id <= ${at + 1_000}`);

  const settings = new SettingsService({ db, config } as never);
  await settings.setVulnScanners({ grype: true, trivy: true, osv: true, xray: true });

  const grype = standIn("grype", 5, 15);
  const trivy = standIn("trivy", 5, 20);
  const osv = standIn("osv", 10, 20);
  const xray = standIn("xray", 10, 240, 1_000, 2);
  const scanner = new CompositeScanner({
    logger: quiet,
    settings: () => settings.vulnScanners(),
    watermarkStore: { read: () => settings.readVulnWatermark(), write: (v) => settings.writeVulnWatermark(v) },
    results: scanResultStore(db),
    members: async () => [grype.member, trivy.member, osv.member, xray.member],
    knownAdvisories: async () => new Map(),
    acceptedAdvisories: async () => new Set(),
    installed: async () => new Map(),
    advisories: advisoryStore(db),
    updateSources: { grype: async () => null, trivy: async () => null, osv: async () => null, xray: async () => null },
  });
  const services = buildVulnerabilityServices({ db, config, settings, logger: quiet, scanner, speedup: SPEEDUP });
  (settings as unknown as { vulnScanningEnabled: () => Promise<boolean> }).vulnScanningEnabled = async () => true;

  // Everything was checked yesterday, with answers from every scanner.
  const yesterday = new Date(Date.now() - 86_400_000);
  const watermark = (await scanner.watermark())!;
  const provider = (await scanner.dbStatus()).schemaVersion;
  await db.execute(sql`UPDATE component SET vuln_scanned_at = ${yesterday.toISOString()}::timestamptz, vuln_db_built_at = ${watermark.toISOString()}::timestamptz, vuln_provider = ${provider}`);

  // Xray's answers are spread over the last day, as its round leaves them.
  await db.execute(sql`
    INSERT INTO component_scan_result (component_id, scanner, db_built_at, rules, findings, checked_at)
    SELECT id, 'xray', now(), ${XRAY_RULES}, '[]'::jsonb, now() - (id::float / ${PACKAGES}) * interval '24 hours' FROM component`);

  // New Grype, Trivy and OSV databases, and Xray's turn: the whole estate is due.
  for (const s of [grype, trivy, osv, xray]) s.publish();
  scanner.invalidate();
  const recheckStarted = Date.now();
  let recheckDone: number | null = null;
  services.vulnWorker.requestSweepAfterDbChange();
  setInterval(() => void services.xrayLane.beat(), 60_000 / SPEEDUP);

  await sleep((10 * 60_000) / SPEEDUP); // ten minutes into the re-check
  await addComponents(PACKAGES + 1, PACKAGES + NEW_PACKAGES);
  const scan = await addBuild("just-uploaded", sql`(c.id > ${PACKAGES - SHARED_PACKAGES})`);
  const uploaded = Date.now();
  services.vulnWorker.requestSweepAfterIngest();
  console.log(`${PACKAGES} packages; upload of ${SHARED_PACKAGES} known + ${NEW_PACKAGES} new packages, 10 min into a re-check. Real-time figures:`);

  let found: number | null = null;
  let shown: number | null = null;
  let xrayToo = false;
  while (Date.now() - recheckStarted < LIMIT_MS && (shown === null || recheckDone === null)) {
    await sleep(100);
    if (found === null) {
      const r = await one<{ n: number }>(sql`SELECT count(*)::int AS n FROM component WHERE id > ${PACKAGES} AND vuln_scanned_at IS NULL`);
      if (r.n === 0) { found = Date.now() - uploaded; console.log(`  new packages checked after      ${real(found)}`); }
    }
    if (!xrayToo) {
      const r = await one<{ n: number }>(sql`SELECT count(*)::int AS n FROM component_scan_result WHERE component_id > ${PACKAGES} AND scanner = 'xray'`);
      if (r.n === NEW_PACKAGES) { xrayToo = true; console.log(`  Xray answered for them after    ${real(Date.now() - uploaded)}`); }
    }
    if (shown === null) {
      const r = await one<{ s: string }>(sql`SELECT vuln_status AS s FROM scan WHERE id = ${scan}`);
      if (r.s === "scanned") { shown = Date.now() - uploaded; console.log(`  the build's figures shown after ${real(shown)}`); }
    }
    if (recheckDone === null) {
      const w = (await settings.readVulnWatermark())!.at.toISOString();
      const r = await one<{ n: number }>(sql`SELECT count(*)::int AS n FROM component WHERE id <= ${PACKAGES} AND vuln_db_built_at < ${w}::timestamptz`);
      if (r.n === 0) { recheckDone = Date.now() - recheckStarted; console.log(`  re-check of all packages took   ${real(recheckDone)}`); }
    }
  }
  if (found === null) console.log(`  new packages NOT checked within ${real(Date.now() - uploaded)}`);
  if (shown === null) console.log(`  build figures NOT shown within ${real(Date.now() - uploaded)}`);
  if (recheckDone === null) console.log(`  re-check NOT finished within ${real(Date.now() - recheckStarted)}`);
  const lane = (await services.xrayLane.progress())!;
  console.log(`  Xray: ${lane.checkedInRound} of ${lane.packages} packages checked in the last ${lane.roundHours} h; ${xrayRequests} requests during the test`);
  console.log(`  local scanners running at once, most: ${mostLocalAtOnce}`);
}

main().then(() => process.exit(0), (err: unknown) => { console.error(err); process.exit(1); });
