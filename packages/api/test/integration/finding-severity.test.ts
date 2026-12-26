import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import pg from "pg";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { FastifyInstance } from "fastify";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { VulnScanner, VulnSeverity } from "@sbom/shared";
import { buildApp } from "../../src/app.js";
import { loadConfig } from "../../src/config.js";
import type { Database } from "../../src/db/client.js";
import * as schema from "../../src/db/schema.js";
import { VulnHistoryService } from "../../src/modules/analytics/vuln-history.service.js";
import { SweepService } from "../../src/modules/vulnerabilities/sweep.service.js";
import type { ParsedFinding, ScannablePackage } from "../../src/services/scanner/index.js";

/**
 * One package's findings must not change another package's. Severity belongs to the finding, and what
 * is shared about an advisory must not depend on which package was stored last.
 *
 * Needs TEST_DATABASE_URL, a PostgreSQL server where databases may be created. Makes its own database
 * and drops it again. The scanner is replaced; storing and counting are the real ones.
 */
const SERVER = process.env.TEST_DATABASE_URL;
const migrations = fileURLToPath(new URL("../../drizzle", import.meta.url));
const NAME = `sbom_test_${randomBytes(6).toString("hex")}`;
const ADVISORY = "CVE-2099-0001";

async function admin(statement: string): Promise<void> {
  const client = new pg.Client({ connectionString: SERVER });
  await client.connect();
  try {
    await client.query(statement);
  } finally {
    await client.end();
  }
}

type Answer = Partial<Pick<ParsedFinding, "knownExploited" | "cvssBaseScore" | "cvssVector" | "epssScore" | "epssPercentile" | "description" | "summary" | "cwes" | "aliases">>
  & { severity: VulnSeverity; source?: VulnScanner; withdrawn?: boolean };

describe.skipIf(!SERVER)("the severity of a finding", () => {
  let pool: pg.Pool;
  let db: Database;
  let sweep: SweepService;
  let url: string;
  let environment: string;
  /** What the scanners say about each package, by name and version. */
  const answers = new Map<string, Answer>();

  const one = async (query: ReturnType<typeof sql>): Promise<any> => (await db.execute(query)).rows[0];

  /** A project whose current build holds exactly this package, not checked yet. */
  async function upload(name: string, answer: Answer): Promise<string> {
    const project = await one(sql`INSERT INTO project (name) VALUES (${name}) RETURNING id`);
    const instance = await one(sql`INSERT INTO project_instance (name, environment_id, project_id) VALUES (${name}, ${environment}::uuid, ${project.id}::uuid) RETURNING id`);
    const scan = await one(sql`INSERT INTO scan (instance_id, sbom_blob_key, sbom_sha256) VALUES (${instance.id}::uuid, ${name}, ${name}) RETURNING id`);
    await db.execute(sql`UPDATE project_instance SET latest_scan_id = ${scan.id}::uuid WHERE id = ${instance.id}::uuid`);
    await putIn(scan.id, name, "1.0.0", answer);
    return scan.id;
  }

  async function putIn(scan: string, name: string, version: string, answer: Answer): Promise<void> {
    const key = `${name}@${version}`;
    answers.set(key, answer);
    const component = await one(sql`
      INSERT INTO component (identity_hash, name, version, ecosystem, purl) VALUES (${key}, ${name}, ${version}, 'npm', ${`pkg:npm/${key}`})
      ON CONFLICT (identity_hash) DO UPDATE SET name = excluded.name RETURNING id`);
    await db.execute(sql`INSERT INTO scan_component (scan_id, component_id, instance_id) SELECT id, ${component.id}::bigint, instance_id FROM scan WHERE id = ${scan}::uuid`);
  }

  /** The scanners now say something else about a package that was checked before. */
  async function recheck(name: string, answer: Answer): Promise<void> {
    answers.set(`${name}@1.0.0`, answer);
    await db.execute(sql`UPDATE component SET vuln_db_built_at = NULL WHERE name = ${name}`);
    expect(await sweep.sweep({ reason: "test" })).toMatchObject({ status: "completed", componentsScanned: 1 });
  }

  const summary = async (scan: string) => {
    const { computed_at: _at, ...rest } = await one(sql`SELECT * FROM scan_vuln_summary WHERE scan_id = ${scan}::uuid`);
    return rest;
  };
  const advisory = async () => {
    const { updated_at: _at, first_seen_at: _first, ...rest } = await one(sql`SELECT * FROM vulnerability WHERE id = ${ADVISORY}`);
    return { ...rest, aliases: [...rest.aliases].sort(), urls: [...rest.urls].sort() };
  };

  /** The figures of a build after everything was recounted. */
  async function figures(scan: string) {
    await sweep.refreshFigures();
    return one(sql`SELECT app_critical AS critical, app_high AS high, app_known_exploited AS kev FROM scan_vuln_summary WHERE scan_id = ${scan}::uuid`);
  }

  beforeAll(async () => {
    await admin(`CREATE DATABASE ${NAME}`);
    const address = new URL(SERVER!);
    address.pathname = `/${NAME}`;
    url = address.toString();
    pool = new pg.Pool({ connectionString: url, max: 5 });
    db = drizzle(pool, { schema }) as never;
    await migrate(db as never, { migrationsFolder: migrations });

    const built = new Date("2026-12-01T00:00:00Z");
    const finding = (p: ScannablePackage): ParsedFinding => {
      const { source, withdrawn: _w, ...said } = answers.get(`${p.name}@${p.version}`)!;
      return {
        componentId: p.componentId, vulnerabilityId: ADVISORY, aliases: [], cvssBaseScore: null,
        cvssVector: null, epssScore: null, epssPercentile: null, knownExploited: false, description: null,
        summary: null, cwes: [], dataSource: null, namespace: null, urls: [], fixState: "unknown", fixVersions: [],
        matchType: null, source: source ?? "grype", affectedRange: null, ...said,
      };
    };
    sweep = new SweepService({
      db,
      config: { GRYPE_BATCH_SIZE: 5000 } as never,
      settings: { vulnScanningEnabled: async () => true, fixSources: async () => ({ otherPackages: false }) } as never,
      logger: { info() {}, warn() {}, error() {}, debug() {} } as never,
      scanner: {
        name: "grype",
        availability: async () => ({ available: true, version: "test", path: null, resolvedBy: null, supportedDbSchema: null, attempts: [] }),
        dbStatus: async () => ({ present: true, builtAt: built, schemaVersion: "6", error: null }),
        watermark: async () => built,
        match: async (packages: ScannablePackage[]) => ({
          findings: packages.filter((p) => !answers.get(`${p.name}@${p.version}`)?.withdrawn).map(finding), submittedComponentIds: packages.map((p) => p.componentId), unmappedFindings: 0, dbBuiltAt: built,
        }),
      } as never,
    });
  }, 60_000);

  beforeEach(async () => {
    answers.clear();
    await db.execute(sql`TRUNCATE project, project_instance, scan, component, vulnerability CASCADE`);
    environment = (await one(sql`SELECT id FROM environment ORDER BY id LIMIT 1`)
      ?? await one(sql`INSERT INTO environment (name, slug, position) VALUES ('Test', 'test', 1) RETURNING id`)).id;
  });

  afterAll(async () => {
    await pool?.end();
    await admin(`DROP DATABASE IF EXISTS ${NAME} WITH (FORCE)`);
  }, 60_000);

  it("stays when another project's package has the same advisory at a lower severity", async () => {
    const first = await upload("example-one", { severity: "critical" });
    expect((await sweep.sweepNew("test")).status).toBe("completed");
    expect(await figures(first)).toMatchObject({ critical: 1, high: 0 });

    const second = await upload("example-two", { severity: "high" });
    await sweep.sweepNew("test");
    expect(await figures(second)).toMatchObject({ critical: 0, high: 1 });
    expect(await figures(first)).toMatchObject({ critical: 1, high: 0 });
  });

  it.each([["critical", "high"], ["high", "critical"]] as const)("is each package's own in one batch, %s then %s", async (a, b) => {
    const first = await upload("example-one", { severity: a });
    const second = await upload("example-two", { severity: b });
    await sweep.sweepNew("test");
    expect([await figures(first), await figures(second)]).toMatchObject([{ [a]: 1, [b]: 0 }, { [b]: 1, [a]: 0 }]);
  });

  it("keeps KEV when another package's answer comes from a scanner that does not report it", async () => {
    const first = await upload("example-one", { severity: "high", knownExploited: true });
    await sweep.sweepNew("test");
    expect(await figures(first)).toMatchObject({ kev: 1 });

    await upload("example-two", { severity: "high", source: "trivy" });
    await sweep.sweepNew("test");
    expect(await figures(first)).toMatchObject({ kev: 1 });
  });

  it("clears KEV only when no current answer reports it, in every build holding the advisory", async () => {
    const first = await upload("example-one", { severity: "high", knownExploited: true });
    const second = await upload("example-two", { severity: "high", knownExploited: true });
    const third = await upload("example-three", { severity: "high", source: "xray" });
    await sweep.sweepNew("test");
    const kev = async () => Promise.all([first, second, third].map(async (s) => (await summary(s)).app_known_exploited));
    expect(await kev()).toEqual([1, 1, 1]);

    await recheck("example-one", { severity: "high" });
    expect((await advisory()).known_exploited).toBe(true);
    expect(await kev()).toEqual([1, 1, 1]);

    // The last one that said so is withdrawn altogether.
    await recheck("example-two", { severity: "high", withdrawn: true });
    expect((await advisory()).known_exploited).toBe(false);
    expect(await kev()).toEqual([0, 0, 0]);
  });

  it("marks KEV in builds counted before a new upload brought it", async () => {
    const first = await upload("example-one", { severity: "high", source: "xray" });
    await sweep.sweepNew("test");
    expect((await summary(first)).app_known_exploited).toBe(0);
    await upload("example-two", { severity: "high", knownExploited: true });
    await sweep.sweepNew("test");
    expect(await summary(first)).toMatchObject({ app_known_exploited: 1, app_high: 1 });
  });

  it("leaves every figure of another project alone after an upload", async () => {
    const first = await upload("example-one", { severity: "critical", knownExploited: true, cvssBaseScore: 9.8 });
    await sweep.sweepNew("test");
    const before = await summary(first);
    await upload("example-two", { severity: "low", source: "xray", cvssBaseScore: 3.1 });
    await sweep.sweepNew("test");
    await sweep.refreshFigures();
    expect(await summary(first)).toEqual(before);
    expect(await one(sql`SELECT cv.severity, cv.cvss_base_score FROM component_vulnerability cv JOIN component c ON c.id = cv.component_id WHERE c.name = 'example-one'`))
      .toEqual({ severity: "critical", cvss_base_score: 9.8 });
  });

  it("gives identical figures for the same image uploaded twice", async () => {
    const answer: Answer = { severity: "critical", knownExploited: true };
    const first = await upload("example-one", answer);
    await sweep.sweepNew("test");
    const project = await one(sql`SELECT instance_id FROM scan WHERE id = ${first}::uuid`);
    const again = await one(sql`INSERT INTO scan (instance_id, sbom_blob_key, sbom_sha256) VALUES (${project.instance_id}::uuid, 'again', 'again') RETURNING id`);
    await putIn(again.id, "example-one", "1.0.0", answer);
    await upload("example-two", { severity: "medium", source: "xray" });
    await sweep.sweepNew("test");
    await sweep.refreshFigures();
    const { scan_id: _a, ...one_ } = await summary(first);
    const { scan_id: _b, ...two } = await summary(again.id);
    expect(two).toEqual(one_);
    expect(two).toMatchObject({ app_critical: 1, app_known_exploited: 1 });
  });

  it("stores the same advisory whatever order and batches the answers come in", async () => {
    const said: Array<[string, Answer]> = [
      ["example-one", { severity: "critical", cvssBaseScore: 9.8, cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", knownExploited: true, epssScore: 0.7, epssPercentile: 0.98, description: "A longer text", cwes: ["CWE-79"], aliases: ["GHSA-0000-0000-0001"] }],
      ["example-two", { severity: "high", source: "trivy", cvssBaseScore: 9.9, description: "Short", summary: "Title B", cwes: ["CWE-20"], aliases: ["GHSA-0000-0000-0001", "GHSA-0000-0000-0002"] }],
      ["example-three", { severity: "medium", source: "xray", summary: "Title A" }],
    ];
    const orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    const results = [];
    for (const together of [true, false]) {
      for (const order of orders) {
        await db.execute(sql`TRUNCATE project, project_instance, scan, component, vulnerability CASCADE`);
        for (const i of order) {
          await upload(...said[i]!);
          if (!together) await sweep.sweepNew("test");
        }
        await sweep.sweepNew("test");
        results.push(await advisory());
      }
    }
    for (const r of results) expect(r).toEqual(results[0]);
    // The highest, with its own CVSS; and what one scanner does not report is not lost.
    expect(results[0]).toMatchObject({
      severity: "critical", cvss_base_score: 9.8, known_exploited: true, epss_score: 0.7, epss_percentile: 0.98,
      description: "A longer text", summary: "Title A", cwes: ["CWE-20", "CWE-79"],
    });
    // Twelve runs: past the usual limit it would go on emptying tables under the next tests.
  }, 60_000);

  it("records one open finding when a build holds two versions that differ, and a correction is not a new finding", async () => {
    const first = await upload("example-one", { severity: "high" });
    await putIn(first, "example-one", "2.0.0", { severity: "medium" });
    await sweep.sweepNew("test");
    const history = new VulnHistoryService({ db, logger: { info() {}, warn() {}, error() {}, debug() {} }, settings: { getReportSettings: async () => ({ timeZone: "UTC" }) } } as never);
    await history.record("2026-12-01");
    const spans = async () => (await db.execute(sql`SELECT severity, opened_on::text AS opened, closed_on FROM vuln_finding_span`)).rows;
    expect(await spans()).toEqual([{ severity: "high", opened: "2026-12-01", closed_on: null }]);
    const dayOne = await one(sql`SELECT critical, high FROM vuln_snapshot_day WHERE snapshot_on = '2026-12-01'`);

    await db.execute(sql`UPDATE component_vulnerability cv SET severity = 'critical' FROM component c WHERE c.id = cv.component_id AND c.version = '2.0.0'`);
    await history.record("2026-12-02");
    expect(await spans()).toEqual([{ severity: "critical", opened: "2026-12-01", closed_on: null }]);
    expect(await one(sql`SELECT critical, high FROM vuln_snapshot_day WHERE snapshot_on = '2026-12-01'`)).toEqual(dayOne);
  });

  describe("on every page, export and email", () => {
    let app: FastifyInstance;
    let cookies: Record<string, string>;
    let ids: { a: any; b: any; scanA: string; scanB: string };
    const get = async (address: string): Promise<any> => {
      const res = await app.inject({ method: "GET", url: `/api/v1${address}`, cookies });
      expect(res.statusCode, `${address}: ${res.body.slice(0, 300)}`).toBe(200);
      return res.json();
    };

    beforeAll(async () => {
      app = await buildApp({ db, config: loadConfig({
        DATABASE_URL: url, NODE_ENV: "test", LOG_LEVEL: "silent", SESSION_SECRET: randomBytes(32).toString("hex"),
        PUBLIC_URL: "https://sbom.example.com", BLOB_STORE_DRIVER: "fs", BLOB_STORE_FS_ROOT: mkdtempSync(path.join(tmpdir(), "sbom-test-")),
      }) });
      const user = await one(sql`INSERT INTO "user" (email, role) VALUES ('admin@example.com', 'admin') RETURNING id`);
      cookies = { sbom_session: (await app.ctx.sessions.create(user.id)).token };
      await app.ctx.settings.updateVulnSettings({ enabled: true }, null);
    }, 60_000);
    afterAll(async () => app?.close());

    beforeEach(async () => {
      // The same package in two versions: critical in one project, high in the other.
      const scanA = await upload("example-a", { severity: "critical", withdrawn: true });
      const scanB = await upload("example-b", { severity: "high", withdrawn: true });
      const vector = (scope: string) => `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:${scope}/I:H/A:H`;
      await putIn(scanA, "example-lib", "1.0.0", { severity: "critical", cvssBaseScore: 9.8, cvssVector: vector("H"), knownExploited: true });
      await putIn(scanB, "example-lib", "2.0.0", { severity: "high", cvssBaseScore: 7.5, cvssVector: vector("L"), source: "xray" });
      await sweep.sweepNew("test");
      const place = (scan: string) => one(sql`SELECT a.project_id, a.environment_id, a.id FROM project_instance a WHERE a.latest_scan_id = ${scan}::uuid`);
      ids = { scanA, scanB, a: await place(scanA), b: await place(scanB) };
    });

    it("shows each project its own severity", async () => {
      for (const [p, scan, severity, cvss] of [[ids.a, ids.scanA, "critical", 9.8], [ids.b, ids.scanB, "high", 7.5]] as const) {
        const base = `/projects/${p.project_id}/environments/${p.environment_id}`;
        const list = await get(`${base}/vulnerabilities`);
        expect(list.items.map((f: any) => [f.severity, f.cvssBaseScore, f.knownExploited])).toEqual([[severity, cvss, true]]);
        expect((await get(`${base}/vulnerabilities?severity=${severity}`)).items).toHaveLength(1);
        expect((await get(`${base}/vulnerabilities?severity=${severity === "high" ? "critical" : "high"}`)).items).toHaveLength(0);
        expect((await get(`/scans/${scan}/vulnerabilities`)).items[0].severity).toBe(severity);
        const other = severity === "high" ? "critical" : "high";
        expect((await get(`${base}/scans`)).items[0].vulnerabilities.today.app).toMatchObject({ [severity]: 1, [other]: 0 });
        expect(await summary(scan)).toMatchObject({ [`app_${severity}`]: 1, [`app_${other}`]: 0 });
        const sbom = await get(`/exports/projects/${p.project_id}/environments/${p.environment_id}?flavour=enriched`);
        expect(sbom.vulnerabilities[0].ratings[0]).toMatchObject({ severity, score: cvss });
        const upgrades = await get(`${base}/vulnerabilities/recommendations?verify=false`);
        expect(JSON.stringify(upgrades)).toContain(`"severity":"${severity}"`);
        expect(JSON.stringify(upgrades)).not.toContain(`"severity":"${other}"`);
      }
    });

    it("counts one advisory once across projects, at its highest", async () => {
      const env = `environment=${ids.a.environment_id}`;
      const found = await get(`/vulnerabilities?${env}`);
      expect(found.items.map((v: any) => [v.severity, v.cvssBaseScore])).toEqual([["critical", 9.8]]);
      const detail = await get(`/vulnerabilities/${ADVISORY}?${env}`);
      expect(detail.advisory).toMatchObject({ severity: "critical", cvssBaseScore: 9.8 });
      expect(detail.projects.flatMap((p: any) => p.packages.map((k: any) => [p.projectName, k.severity])).sort())
        .toEqual([["example-a", "critical"], ["example-b", "high"]]);

      // Once the critical version is only in an older build, it no longer decides.
      const newer = await one(sql`INSERT INTO scan (instance_id, sbom_blob_key, sbom_sha256) VALUES (${ids.a.id}::uuid, 'newer', 'newer') RETURNING id`);
      await db.execute(sql`UPDATE project_instance SET latest_scan_id = ${newer.id}::uuid WHERE id = ${ids.a.id}::uuid`);
      expect((await get(`/vulnerabilities/${ADVISORY}?${env}`)).advisory).toMatchObject({ severity: "high", cvssBaseScore: 7.5 });
      await db.execute(sql`UPDATE project_instance SET latest_scan_id = ${ids.scanA}::uuid WHERE id = ${ids.a.id}::uuid`);

      const packages = await get(`/components/packages?${env}&name=example-lib`);
      expect(packages.items[0].vulnerabilities).toMatchObject({ critical: 1, high: 0 });
      const inventory = await get(`/inventory/report?${env}`);
      expect(inventory.mostVulnerablePackages).toMatchObject([{ name: "example-lib", vulnerabilities: { critical: 1, high: 0 } }]);

      await db.execute(sql`TRUNCATE project_group CASCADE`);
      const group = await one(sql`INSERT INTO project_group (name) VALUES ('Example') RETURNING id`);
      await db.execute(sql`INSERT INTO project_group_member (group_id, project_id) VALUES (${group.id}::uuid, ${ids.a.project_id}::uuid), (${group.id}::uuid, ${ids.b.project_id}::uuid)`);
      const shown = await get(`/groups/${group.id}?${env}`);
      expect(shown.group.vulnerabilities).toMatchObject({ bySeverity: { critical: 1, high: 0 }, app: { bySeverity: { critical: 1, high: 0 } } });
      expect((await get(`/groups/${group.id}/advisories?${env}`)).items.map((v: any) => v.severity)).toEqual(["critical"]);
      expect((await get(`/groups/${group.id}/advisories?${env}&severity=high`)).items).toEqual([]);
      const sbom = await get(`/exports/groups/${group.id}?${env}&flavour=enriched`);
      expect(sbom.vulnerabilities.map((v: any) => v.ratings[0].severity)).toEqual(["critical"]);
    });

    it("says the same in the dashboard, the report behind the PDF, and the KEV Alert", async () => {
      const env = `environment=${ids.a.environment_id}`;
      const dashboard = await get(`/dashboard/vulnerabilities?${env}`);
      const report = await get(`/analytics/report?${env}&periodDays=30`);
      expect(dashboard.vulnerabilities.app.counts).toMatchObject({ critical: 1, high: 1 });
      expect(dashboard.vulnerabilities.app.knownExploited).toBe(2);
      expect(Object.fromEntries(report.progress.projects.map((p: any) => [p.name, [p.vulnerabilities.openCritical, p.vulnerabilities.openHigh]])))
        .toEqual({ "example-a": [1, 0], "example-b": [0, 1] });

      const data = (app.ctx.automaticEmailEngine as any).deps.data;
      const scope = { id: ids.a.environment_id, name: "Test", visibility: { unrestricted: true }, __readScope: true };
      expect(await data.problems("exploited_vulnerability", scope)).toEqual([
        { finding: ADVISORY, projectId: ids.a.project_id }, { finding: ADVISORY, projectId: ids.b.project_id },
      ]);
      expect((await data.exploitedRows(scope)).map((r: any) => [r.project_name, r.severity])).toEqual([["example-a", "critical"], ["example-b", "high"]]);
    });
  });
});
