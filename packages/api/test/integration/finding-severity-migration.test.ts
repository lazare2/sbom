import { randomBytes } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as schema from "../../src/db/schema.js";
import { SweepService } from "../../src/modules/vulnerabilities/sweep.service.js";

/**
 * Migration 0060 on a database as 0.15.0 left it: severities one project's scan had overwritten for
 * another are put right from the stored answers, without a scan, and frozen figures stay.
 *
 * Needs TEST_DATABASE_URL, as finding-severity.test.ts.
 */
const SERVER = process.env.TEST_DATABASE_URL;
const migrations = fileURLToPath(new URL("../../drizzle", import.meta.url));
const NAME = `sbom_test_${randomBytes(6).toString("hex")}`;

async function admin(statement: string): Promise<void> {
  const client = new pg.Client({ connectionString: SERVER });
  await client.connect();
  try {
    await client.query(statement);
  } finally {
    await client.end();
  }
}

/** The numbered migrations before `first`, in a folder of their own. */
function migrationsBefore(first: number): string {
  const folder = mkdtempSync(path.join(tmpdir(), "sbom-migrations-"));
  cpSync(migrations, folder, { recursive: true });
  const file = path.join(folder, "meta/_journal.json");
  const journal = JSON.parse(readFileSync(file, "utf8"));
  journal.entries = journal.entries.filter((e: { idx: number }) => e.idx < first);
  writeFileSync(file, JSON.stringify(journal));
  return folder;
}

describe.skipIf(!SERVER)("the upgrade that gives each finding its own severity", () => {
  let pool: pg.Pool;
  const rows = async (query: string, values: unknown[] = []): Promise<any[]> => (await pool.query(query, values)).rows;
  let frozen: unknown;
  const readFrozen = async () => ({
    summary: await rows("SELECT scan_id, superseded_counts, superseded_at FROM scan_vuln_summary ORDER BY scan_id"),
    days: await rows("SELECT to_jsonb(d) - 'source_method' AS day FROM vuln_snapshot_day d ORDER BY snapshot_on, instance_id"),
  });

  beforeAll(async () => {
    await admin(`CREATE DATABASE ${NAME}`);
    const url = new URL(SERVER!);
    url.pathname = `/${NAME}`;
    pool = new pg.Pool({ connectionString: url.toString(), max: 5 });
    const db = drizzle(pool, { schema });
    const old = migrationsBefore(60);
    await migrate(db as never, { migrationsFolder: old });
    rmSync(old, { recursive: true, force: true });

    const answer = (id: string, severity: string, over: object = {}) => ({
      vulnerabilityId: id, severity, aliases: [], cvssBaseScore: null, cvssVector: null, epssScore: null, epssPercentile: null,
      knownExploited: false, cwes: [], fixState: "unknown", fixVersions: [], ...over,
    });
    const source = (scanner: string, id: string, severity: string) => ({ scanner, advisoryId: id, severity, fixState: "unknown", fixVersions: [], affectedRange: null });

    // As 0.15.0 left it: the last package stored had rated both advisories lower and knew nothing of KEV.
    await pool.query(`INSERT INTO vulnerability (id, severity, cvss_base_score, known_exploited, cwes) VALUES
      ('CVE-2099-0001', 'medium', 5, false, '{}'), ('CVE-2099-0002', 'low', 3.3, true, '{CWE-20}')`);
    const environment = (await rows("SELECT id FROM environment LIMIT 1"))[0]?.id
      ?? (await rows("INSERT INTO environment (name) VALUES ('Test') RETURNING id"))[0].id;
    const packages: Array<[string, string, object[], Array<[string, object[]]>]> = [
      ["example-one", "CVE-2099-0001", [source("grype", "GHSA-0000-0000-0001", "critical"), source("trivy", "CVE-2099-0001", "high")], [
        ["grype", [answer("GHSA-0000-0000-0001", "critical", { cvssBaseScore: 9.8, cvssVector: "CVSS:3.1/AV:N", knownExploited: true, epssScore: 0.5, epssPercentile: 0.9, cwes: ["CWE-79"] })]],
        ["trivy", [answer("CVE-2099-0001", "high", { cvssBaseScore: 8.1 })]],
      ]],
      ["example-two", "CVE-2099-0001", [source("xray", "CVE-2099-0001", "medium")], [["xray", [answer("CVE-2099-0001", "medium", { cvssBaseScore: 5 })]]]],
      // Checked before the scanners' answers were kept: nothing to correct it from.
      ["example-old", "CVE-2099-0002", [], []],
    ];
    for (const [name, advisory, sources, stored] of packages) {
      const project = (await rows("INSERT INTO project (name) VALUES ($1) RETURNING id", [name]))[0].id;
      const instance = (await rows("INSERT INTO project_instance (name, environment_id, project_id) VALUES ($1, $2, $3) RETURNING id", [name, environment, project]))[0].id;
      const component = (await rows("INSERT INTO component (identity_hash, name, version, ecosystem, vuln_scanned_at, vuln_db_built_at) VALUES ($1, $1, '1.0.0', 'npm', now(), now()) RETURNING id", [name]))[0].id;
      await pool.query("INSERT INTO component_vulnerability (component_id, vulnerability_id, found_by, source_details) VALUES ($1, $2, '{grype}', $3)", [component, advisory, JSON.stringify(sources)]);
      for (const [scanner, findings] of stored) {
        await pool.query("INSERT INTO component_scan_result (component_id, scanner, db_built_at, rules, findings) VALUES ($1, $2, now(), 1, $3)", [component, scanner, JSON.stringify(findings)]);
      }
      // An older build and the current one, both counted with the wrong severity.
      for (const latest of [false, true]) {
        const scan = (await rows("INSERT INTO scan (instance_id, sbom_blob_key, sbom_sha256) VALUES ($1, $2, $2) RETURNING id", [instance, `${name}-${latest}`]))[0].id;
        await pool.query("INSERT INTO scan_component (scan_id, component_id, instance_id) VALUES ($1, $2, $3)", [scan, component, instance]);
        if (latest) await pool.query("UPDATE project_instance SET latest_scan_id = $1 WHERE id = $2", [scan, instance]);
        await pool.query("INSERT INTO scan_vuln_summary (scan_id, instance_id, app_findings, app_critical, superseded_counts, superseded_at) VALUES ($1, $2, 1, 0, $3, $4)",
          [scan, instance, latest ? null : JSON.stringify({ app: { critical: 0, high: 0, medium: 7 } }), latest ? null : "2026-12-01"]);
      }
      await pool.query("INSERT INTO vuln_snapshot_day (snapshot_on, environment_id, instance_id, project_name, status, medium) VALUES ('2026-12-01', $1, $2, $3, 'active', 1)", [environment, instance, name]);
    }
    frozen = await readFrozen();
    await migrate(db as never, { migrationsFolder: migrations });
  }, 60_000);

  afterAll(async () => {
    await pool?.end();
    await admin(`DROP DATABASE IF EXISTS ${NAME} WITH (FORCE)`);
  }, 60_000);

  it("corrects every finding from its own scanners' answers", async () => {
    const found = await rows(`SELECT c.name, cv.severity, cv.cvss_base_score AS cvss, cv.cvss_vector AS vector, cv.known_exploited AS kev, cv.epss_score AS epss, cv.cwes
      FROM component_vulnerability cv JOIN component c ON c.id = cv.component_id ORDER BY c.name`);
    expect(found).toEqual([
      { name: "example-old", severity: "low", cvss: 3.3, vector: null, kev: true, epss: null, cwes: ["CWE-20"] },
      { name: "example-one", severity: "critical", cvss: 9.8, vector: "CVSS:3.1/AV:N", kev: true, epss: 0.5, cwes: ["CWE-79"] },
      { name: "example-two", severity: "medium", cvss: 5, vector: null, kev: false, epss: null, cwes: [] },
    ]);
  });

  it("restores the advisory's highest severity and its KEV mark at once", async () => {
    expect(await rows("SELECT id, severity, cvss_base_score AS cvss, known_exploited AS kev, epss_score AS epss, epss_percentile AS pct, cwes FROM vulnerability ORDER BY id")).toEqual([
      { id: "CVE-2099-0001", severity: "critical", cvss: 9.8, kev: true, epss: 0.5, pct: 0.9, cwes: ["CWE-79"] },
      { id: "CVE-2099-0002", severity: "low", cvss: 3.3, kev: true, epss: null, pct: null, cwes: ["CWE-20"] },
    ]);
  });

  it("asks for no scan, recounts every build once, and leaves frozen figures as they were", async () => {
    expect(await rows("SELECT 1 FROM component WHERE vuln_scanned_at IS NULL OR vuln_db_built_at IS NULL")).toEqual([]);
    expect(await readFrozen()).toEqual(frozen);

    let scans = 0;
    const sweep = new SweepService({
      db: drizzle(pool, { schema }),
      config: { GRYPE_BATCH_SIZE: 5000 },
      settings: { vulnScanningEnabled: async () => true },
      logger: { info() {}, warn() {}, error() {}, debug() {} },
      scanner: { name: "grype", availability: async () => ({ available: false, version: null }), match: async () => { scans += 1; throw new Error("not asked for"); } },
    } as never);
    expect(await sweep.recountAfterUpgrade()).toBe(true);
    expect(await sweep.recountAfterUpgrade()).toBe(false);
    expect(scans).toBe(0);
    const counts = await rows(`SELECT i.name, s.app_critical AS critical, s.app_known_exploited AS kev FROM scan_vuln_summary s
      JOIN project_instance i ON i.id = s.instance_id ORDER BY i.name`);
    // Both builds of each: the older one's figure against today's database is live too.
    expect(counts).toEqual([
      ...Array(2).fill({ name: "example-old", critical: 0, kev: 1 }),
      ...Array(2).fill({ name: "example-one", critical: 1, kev: 1 }),
      ...Array(2).fill({ name: "example-two", critical: 0, kev: 1 }),
    ]);
    expect(await readFrozen()).toEqual(frozen);
  });
});
