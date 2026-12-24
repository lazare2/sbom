import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { findingShows, findingsQuerySchema, type ActionPlanResponse, type FixRecommendationReport, type PackageRow, type PackageRowsReport, type VulnerabilityFinding } from "@sbom/shared";
import { VulnerabilityService } from "../../src/modules/vulnerabilities/vulnerability.service.js";
import { commit, Lab, npmProject, SERVER, type Build } from "./source-lab.js";

vi.setConfig({ testTimeout: 60_000 });

/** The table by package on a whole server, with fixed answers of the scanners. Names and CVEs are made up. */
const lab = new Lab();
const REPO = 31;

type Answer = ReturnType<NonNullable<Lab["answers"]>>[number];
const refused = (vulnerabilityId: string): Answer => ({ vulnerabilityId, severity: "medium", fixState: "wont-fix" });
const fixed = (vulnerabilityId: string, fixVersions: string[], severity: Answer["severity"] = "high"): Answer => ({ vulnerabilityId, severity, fixState: "fixed", fixVersions });

const deb = (name: string, version: string, upstream?: string) => ({
  type: "library", name, version,
  purl: `pkg:deb/ubuntu/${name}@${encodeURIComponent(version)}?arch=amd64&distro=ubuntu-24.04${upstream ? `&upstream=${encodeURIComponent(upstream)}` : ""}`,
});
const npm = (name: string, version: string) => ({ type: "library", name, version, purl: `pkg:npm/${name}@${version}` });
const ubuntu = { type: "operating-system", name: "ubuntu", version: "24.04", description: "Ubuntu 24.04.1 LTS" };

/** The owner's example: util-linux in 7 packages, acl with 2, glibc 2 in 2 packages, and one application package. */
const UTIL = "2.39.3-9ubuntu6";
const EXAMPLE = [
  ubuntu,
  ...["libblkid1", "libmount1", "libsmartcols1", "libuuid1", "mount"].map((n) => deb(n, UTIL, "util-linux")),
  deb("util-linux", UTIL), deb("bsdutils", `1:${UTIL}`, `util-linux@${UTIL}`),
  deb("libacl1", "2.3.2-1", "acl"), deb("libc6", "2.39-0ubuntu8.3", "glibc"), deb("libc-bin", "2.39-0ubuntu8.3", "glibc"),
  { type: "library", group: "org.example", name: "search-client", version: "6.8.0", purl: "pkg:maven/org.example/search-client@6.8.0" },
];
const GLIBC = [fixed("CVE-2099-3001", ["2.39-0ubuntu8.4"]), fixed("CVE-2099-3002", ["2.39-0ubuntu8.5"])];
const ANSWERS: Record<string, Answer[]> = {
  ...Object.fromEntries(EXAMPLE.filter((c) => c.version.includes(UTIL)).map((c) => [`${c.name}@${c.version}`, [refused("CVE-2099-1001")]])),
  "libacl1@2.3.2-1": [refused("CVE-2099-2001"), refused("CVE-2099-2002")],
  "libc6@2.39-0ubuntu8.3": GLIBC,
  "libc-bin@2.39-0ubuntu8.3": GLIBC,
  "search-client@6.8.0": [fixed("CVE-2099-4001", ["7.7.3", "8.19.2"])],
};

const place = (b: Build) => `/projects/${b.projectId}/environments/${b.environmentId}/vulnerabilities`;
const table = async (b: Build, query = ""): Promise<PackageRowsReport> => (await lab.get(`${place(b)}/by-package?scope=all&pageSize=200${query}`)).report;
const rowsOf = (r: PackageRowsReport): PackageRow[] => r.sections.flatMap((s) => s.rows.items);
const row = async (b: Build, name: string): Promise<PackageRow | undefined> => rowsOf(await table(b)).find((r) => r.name === name);
const covered = async (b: Build, r: PackageRow): Promise<VulnerabilityFinding[]> => (await lab.get(`${place(b)}?scope=all&pageSize=200&row=${encodeURIComponent(r.key)}`)).items;
const pairs = (list: VulnerabilityFinding[]) => list.map(({ vulnerabilityId, componentId }) => ({ vulnerabilityId, componentId }));
const accepting = (findings: object[], over: object = {}) => ({ findings, reason: "Not reachable here", expiresAt: "2099-01-01T00:00:00.000Z", vexStatus: "affected", ...over });
const stored = async () => (await lab.one(sql`SELECT count(*)::int AS n FROM vulnerability_suppression`)).n as number;

describe.skipIf(!SERVER)("the table by package", () => {
  beforeAll(() => lab.open(), 60_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(async () => {
    await lab.clean();
    await lab.db.execute(sql`DELETE FROM vulnerability_suppression`);
    lab.answers = (p) => ANSWERS[`${p.name}@${p.version}`] ?? [];
  });

  it("turns the owner's 14 findings into 4 rows", async () => {
    const b = await lab.buildPackages("example-shop", EXAMPLE);
    const report = await table(b);
    expect(report.sections.map((s) => [s.side, s.rows.total, s.findings])).toEqual([["app", 1, 1], ["os", 3, 13]]);
    expect(rowsOf(report).map((r) => [r.name, r.version, r.vulnerabilities, r.packageCount, r.findings, r.step.fixedIn, r.target.version, r.step.title])).toEqual([
      ["search-client", "6.8.0", 1, 1, 1, null, "7.7.3", "Upgrade the package"],
      ["glibc", "2.39-0ubuntu8.3", 2, 2, 4, "Fixed by Ubuntu", "2.39-0ubuntu8.5", "Rebuild on the newest image"],
      ["acl", "2.3.2-1", 2, 1, 2, "Ubuntu will not fix", null, "Cannot be upgraded here"],
      ["util-linux", UTIL, 1, 7, 7, "Ubuntu will not fix", null, "Cannot be upgraded here"],
    ]);
    expect(rowsOf(report)[0]).toMatchObject({ target: { major: true, newestLine: "8.19.2" }, step: { text: "No fix exists in 6.x. Check for breaking changes and test." } });
    expect((await lab.get(`${place(b)}?scope=all`)).total).toBe(14);
    // The same for the build's own page.
    expect((await lab.get(`/scans/${b.scanId}/vulnerabilities/by-package?scope=all&pageSize=200`)).report).toEqual(report);
  });

  it("holds the same findings as the flat list, for every filter", async () => {
    const b = await lab.buildPackages("example-shop", EXAMPLE);
    for (const show of findingShows) {
      for (const more of ["", "&scope=app", "&scope=os", "&severity=medium", "&q=glibc", "&fixable=true"]) {
        const query = `${more.includes("scope") ? "" : "&scope=all"}&show=${show}${more}`;
        const { report } = await lab.get(`${place(b)}/by-package?pageSize=200${query}`);
        const flat = await lab.get(`${place(b)}?pageSize=200${query}`);
        const inRows = report.sections.reduce((n: number, s: { findings: number }) => n + s.findings, 0);
        expect([inRows, flat.shows], query).toEqual([flat.total, report.shows]);
      }
    }
  });

  it("reads findings stored before the reason was kept", async () => {
    const b = await lab.buildPackages("example-shop", EXAMPLE);
    await lab.db.execute(sql`UPDATE component_vulnerability SET source_details = '[]'::jsonb`);
    const old = await table(b);
    expect(rowsOf(old).map((r) => r.findings).reduce((a, n) => a + n, 0)).toBe(14);
    expect(old.shows).toMatchObject({ app: { fixable: 1 }, os: { fixable: 4, decision: 9 } });
  });

  describe("accept risk on a row", () => {
    const signIn = async (email: string, projectIds: string[]) => {
      const cookies = await lab.signIn(email, "viewer");
      await lab.db.execute(sql`UPDATE "user" SET project_access_restricted = true WHERE email = ${email}`);
      for (const id of projectIds) {
        await lab.db.execute(sql`INSERT INTO user_project (user_id, project_id) SELECT id, ${id}::uuid FROM "user" WHERE email = ${email}`);
      }
      return cookies;
    };

    it("stores one for each finding, and touches no other project", async () => {
      const b = await lab.buildPackages("example-shop", EXAMPLE);
      const other = await lab.buildPackages("example-other", EXAMPLE);
      const findings = pairs(await covered(b, (await row(b, "util-linux"))!));
      expect(findings).toHaveLength(7);
      expect(await lab.call("POST", `/projects/${b.projectId}/accepted-risks/batch`, accepting(findings))).toEqual({ accepted: 7 });
      expect(await stored()).toBe(7);
      expect(await lab.all(sql`SELECT DISTINCT project_id, component_id IS NOT NULL AS exact FROM vulnerability_suppression`)).toEqual([{ project_id: b.projectId, exact: true }]);
      expect(await row(b, "util-linux")).toBeUndefined();
      expect(await row(other, "util-linux")).toMatchObject({ findings: 7 });
      expect((await table(b)).shows.os).toMatchObject({ all: 6, decision: 2 });
      expect((await table(b, "&includeSuppressed=true")).shows.os.all).toBe(13);
    });

    it("does not cover what is found later in the same package", async () => {
      const b = await lab.buildPackages("example-shop", EXAMPLE);
      await lab.call("POST", `/projects/${b.projectId}/accepted-risks/batch`, accepting(pairs(await covered(b, (await row(b, "acl"))!))));
      const { id } = await lab.one(sql`SELECT id FROM component WHERE name = 'libacl1'`);
      await lab.db.execute(sql`INSERT INTO vulnerability (id, severity) VALUES ('CVE-2099-2003', 'low')`);
      await lab.db.execute(sql`INSERT INTO component_vulnerability (component_id, vulnerability_id, severity, fix_state) VALUES (${id}, 'CVE-2099-2003', 'low', 'not-fixed')`);
      expect(await row(b, "acl")).toMatchObject({ findings: 1, highestSeverity: "low" });
    });

    it("is all or none", async () => {
      const b = await lab.buildPackages("example-shop", EXAMPLE);
      const other = await lab.buildPackages("example-other", [ubuntu, deb("libacl1", "2.3.1-1", "acl")]);
      const elsewhere = (await lab.one(sql`SELECT component_id AS id FROM scan_component sc JOIN component c ON c.id = sc.component_id WHERE scan_id = ${other.scanId}::uuid AND c.name = 'libacl1'`)).id;
      await lab.db.execute(sql`INSERT INTO component_vulnerability (component_id, vulnerability_id, severity, fix_state) VALUES (${elsewhere}, 'CVE-2099-2001', 'medium', 'wont-fix')`);
      const findings = pairs(await covered(b, (await row(b, "acl"))!));
      const send = (body: object) => lab.send("POST", `/projects/${b.projectId}/accepted-risks/batch`, body);
      // A package of another project only, a vulnerability this package does not have, and an end date in the past.
      expect((await send(accepting([...findings, { vulnerabilityId: "CVE-2099-2001", componentId: Number(elsewhere) }]))).statusCode).toBe(409);
      expect((await send(accepting([...findings, { ...findings[0]!, vulnerabilityId: "CVE-2099-4001" }]))).statusCode).toBe(409);
      expect((await send(accepting(findings, { expiresAt: "2020-01-01T00:00:00.000Z" }))).statusCode).toBe(400);
      expect((await send(accepting([]))).statusCode).toBe(400);
      expect(await stored()).toBe(0);
    });

    it("is for administrators and the project's leads", async () => {
      const b = await lab.buildPackages("example-shop", EXAMPLE);
      const other = await lab.buildPackages("example-other", EXAMPLE);
      const findings = pairs(await covered(b, (await row(b, "acl"))!));
      const lead = await signIn("row-lead@example.com", []);
      const member = await signIn("row-member@example.com", [b.projectId]);
      const stranger = await signIn("row-stranger@example.com", [other.projectId]);
      const squad = await lab.one(sql`INSERT INTO squad (name) VALUES ('Row Squad') RETURNING id`);
      await lab.db.execute(sql`INSERT INTO squad_project (squad_id, project_id) VALUES (${squad.id}::uuid, ${b.projectId}::uuid)`);
      await lab.db.execute(sql`INSERT INTO squad_member (squad_id, user_id, is_lead) SELECT ${squad.id}::uuid, id, true FROM "user" WHERE email = 'row-lead@example.com'`);
      const at = async (who: Record<string, string>, projectId = b.projectId) =>
        (await lab.send("POST", `/projects/${projectId}/accepted-risks/batch`, accepting(findings), who)).statusCode;
      expect([await at(member), await at(stranger), await at(lead, other.projectId)]).toEqual([403, 404, 404]);
      expect(await stored()).toBe(0);
      expect(await at(lead)).toBe(201);
      expect(await lab.all(sql`SELECT DISTINCT created_by_email AS by FROM vulnerability_suppression`)).toEqual([{ by: "row-lead@example.com" }]);
      expect(await lab.all(sql`SELECT target_id, metadata->>'acceptedTogether' AS n FROM audit_log WHERE action = 'vuln.suppression_create' AND metadata->>'projectId' = ${b.projectId} ORDER BY 1 DESC`))
        .toEqual([{ target_id: "CVE-2099-2002", n: "2" }, { target_id: "CVE-2099-2001", n: "2" }]);
    });
  });

  it("names the same version as the action plan and the recommendations, for each installed version", async () => {
    lab.answers = (p) => {
      if (p.name === "semver" && p.version === "5.7.1") return [fixed("CVE-2099-6001", ["5.7.2", "7.5.2"])];
      if (p.name === "semver" && p.version === "7.5.1") return [fixed("CVE-2099-6001", ["5.7.2", "7.5.2"])];
      // Clears what is reported, but is itself affected: the check goes one further.
      if (p.name === "semver" && p.version === "7.5.2") return [fixed("CVE-2099-6002", ["7.5.4"])];
      if (p.name === "search-client" && p.version === "6.8.0") return [fixed("CVE-2099-6003", ["7.7.3", "8.19.2"]), fixed("CVE-2099-6004", ["8.0.0", "7.7.1"])];
      return [];
    };
    const b = await lab.buildPackages("example-shop", [ubuntu, npm("semver", "5.7.1"), npm("semver", "7.5.1"), npm("search-client", "6.8.0")]);
    // The first look may still be checking; a repeated one has the final versions.
    let rows = rowsOf(await table(b));
    await vi.waitFor(async () => { const r = await table(b); expect(r.checking).toBe(false); rows = rowsOf(r); }, { timeout: 20_000, interval: 200 });
    const inTable = Object.fromEntries(rows.map((r) => [`${r.name}@${r.version}`, r.target.version]));
    expect(inTable).toEqual({ "semver@5.7.1": "5.7.2", "semver@7.5.1": "7.5.4", "search-client@6.8.0": "7.7.3" });

    const at = `/projects/${b.projectId}/environments/${b.environmentId}`;
    const plan: ActionPlanResponse = await lab.get(`${at}/action-plan`);
    const inPlan = Object.fromEntries(
      plan.items.filter((i) => i.kind === "upgrade").flatMap((i) => (i.versions ?? [{ from: i.fromVersion!, to: i.toVersion! }]).map((v) => [`${i.packageName}@${v.from}`, v.to])),
    );
    expect(inPlan).toEqual(inTable);
    // Two installed versions are two rows, but one thing to do.
    expect(plan.items.filter((i) => i.packageName === "semver").map((i) => i.title)).toEqual(["Require semver 5.7.2 (now 5.7.1) and 7.5.4 (now 7.5.1) in the application"]);

    for (const verify of ["false", "true"]) {
      const report: FixRecommendationReport = await lab.get(`${at}/vulnerabilities/recommendations?scope=all&verify=${verify}`);
      const advised = Object.fromEntries(report.recommendations.flatMap((r) => r.targets!.map((t) => [`${r.name}@${t.installedVersion}`, t.recommendedVersion])));
      expect(advised, `verify=${verify}`).toEqual(inTable);
    }
  });

  it("counts for the status what the table counts, and accepting a KEV clears it", async () => {
    lab.answers = (p) =>
      p.name === "libacl1" ? [{ vulnerabilityId: "CVE-2099-7001", severity: "high", fixState: "not-fixed" }, refused("CVE-2099-7002")]
      : p.name === "libold" ? [{ vulnerabilityId: "CVE-2099-7003", severity: "high", fixState: "not-fixed" }]
      : p.name === "gate" ? [{ vulnerabilityId: "CVE-2099-7004", severity: "medium", fixState: "not-fixed" }, { vulnerabilityId: "CVE-2099-7005", severity: "high", fixState: "unknown" }]
      : [];
    const old = { ...deb("libold", "1.0-1"), purl: "pkg:deb/ubuntu/libold@1.0-1?arch=amd64&distro=ubuntu-20.04" };
    const b = await lab.buildPackages("example-shop", [ubuntu, deb("libacl1", "2.3.2-1", "acl"), old, npm("gate", "1.0.0")]);
    await lab.db.execute(sql`UPDATE vulnerability SET known_exploited = true WHERE id = 'CVE-2099-7004'`);
    const at = `/projects/${b.projectId}/environments/${b.environmentId}`;
    const look = async () => {
      const [{ shows }, plan] = await Promise.all([table(b), lab.get(`${at}/action-plan`) as Promise<ActionPlanResponse>]);
      expect(plan.counts.decision).toBe(shows.app.decision + shows.os.decision);
      expect(plan.counts.none).toBe(shows.app.decision + shows.os.decision + shows.app.waiting + shows.os.waiting);
      expect(plan.items.reduce((n, i) => n + Object.values(i.counts!).reduce((x, y) => x + y, 0), 0)).toBe(plan.counts.total);
      return plan;
    };
    const before = await look();
    expect([before.status, before.counts.decision, before.counts.kevWithoutFix, before.counts.waitingSerious]).toEqual(["kev-without-fix", 3, 1, 2]);
    // The search over projects uses the same rule.
    const search = async (nextStep: string) => ((await lab.get(`/vulnerabilities?environment=${b.environmentId}&scope=all&nextStep=${nextStep}`)).items as Array<{ vulnerabilityId: string }>).map((i) => i.vulnerabilityId).sort();
    expect(await search("decision")).toEqual(["CVE-2099-7002", "CVE-2099-7003", "CVE-2099-7004"]);
    expect(await search("waiting")).toEqual(["CVE-2099-7001", "CVE-2099-7005"]);

    await lab.call("POST", `/projects/${b.projectId}/accepted-risks/batch`, accepting(pairs((await covered(b, (await row(b, "gate"))!)).filter((f) => f.knownExploited))));
    const after = await look();
    expect([after.status, after.counts.kevWithoutFix]).toEqual(["nothing-to-do", 0]);
    expect(after.reason).toContain("2 vulnerabilities need a decision");
  });

  describe("packages from the lock file", () => {
    it("are rows of the application, marked when the image does not show them", async () => {
      lab.answers = (p) => (p.ecosystem === "npm" ? [fixed(`CVE-2099-5${p.name === "lodash" ? "1" : "2"}`, ["4.18.1", "9.0.0"])] : []);
      lab.gitlab.repository(REPO, "example/web");
      const first = await lab.build("example-web", { express: "4.0.0" });
      await lab.link(first.projectId, REPO);
      await lab.switchTo("all");
      lab.gitlab.push(REPO, commit(1), npmProject({ express: "4.0.0", lodash: "4.17.20" }));
      const b = await lab.build("example-web", { express: "4.0.0", lodash: "4.17.21" }, { commit_sha: commit(1) });
      const rows = rowsOf(await table(b));
      expect(rows.map((r) => [r.side, r.name, r.version, r.fromSource]).sort()).toEqual([
        ["app", "express", "4.0.0", false], ["app", "lodash", "4.17.20", true], ["app", "lodash", "4.17.21", false],
      ]);
      const only = rows.find((r) => r.fromSource)!;
      expect(only.step).toMatchObject({ title: "Upgrade the package, or the one that brings it in" });
      expect((await covered(b, only))[0]!.location).toMatchObject({ seenIn: "source", lockFiles: ["package-lock.json"] });
      expect((await lab.sourceOf(b)).status.state).toBe("read");
    });
  });

  it("stays complete and fast over many pages: 3,000 findings", async () => {
    const severities = ["critical", "high", "medium", "low"] as const;
    const app = Array.from({ length: 500 }, (_, i) => npm(`example-lib-${i}`, "2.0.0"));
    const os = Array.from({ length: 250 }, (_, i) => deb(`libexample${i}`, "1.0-1"));
    lab.answers = (p) => {
      const n = Number(/\d+$/.exec(p.name)?.[0]);
      if (!p.name.includes("example") || (p.ecosystem === "npm" && p.version !== "2.0.0" && p.version !== "2.0.4")) return [];
      if (p.version === "2.0.4") return n % 5 === 0 ? [fixed("CVE-2099-9000", ["2.1.0"])] : [];
      return severities.map((severity, i) =>
        p.ecosystem === "npm" ? fixed(`CVE-2099-${10_000 + n * 4 + i}`, [`2.0.${i + 1}`, "3.0.0"], severity)
        : i === 3 ? refused(`CVE-2099-${20_000 + n * 4 + i}`) : fixed(`CVE-2099-${20_000 + n * 4 + i}`, [`1.0-${i + 2}`], severity));
    };
    const b = await lab.buildPackages("example-large", [ubuntu, ...app, ...os]);

    const timed = async <T>(what: string, run: () => Promise<T>): Promise<T> => {
      const times = [];
      let answer!: T;
      for (let i = 0; i < (what.includes("first") ? 1 : 5); i++) {
        const from = performance.now();
        answer = await run();
        times.push(performance.now() - from);
      }
      times.sort((a, z) => a - z);
      const middle = times[Math.floor(times.length / 2)]!;
      if (process.env.TEST_TIMES) console.log(`${what}: ${Math.round(middle)} ms (slowest ${Math.round(times.at(-1)!)})`);
      // Generous, for a slow machine: this catches a query per row, not a slow afternoon.
      expect(middle, what).toBeLessThan(5000);
      return answer;
    };
    const page = (n: number) => lab.get(`${place(b)}/by-package?scope=all&pageSize=50&page=${n}&imagePage=${n}`);
    await timed("by package, first time", () => page(1));
    // The versions to upgrade to are checked behind the first answer.
    for (let i = 0; i < 200 && (await page(1)).report.checking; i++) await new Promise((r) => setTimeout(r, 50));
    const { report } = await timed("by package, a page of 50", () => page(1));
    expect(report).toMatchObject({ checking: false, shows: { app: { all: 2000 }, os: { all: 1000 } } });
    await timed("by package, last page", () => page(10));
    await timed("by package, filtered", () => lab.get(`${place(b)}/by-package?scope=all&show=decision&severity=medium`));
    const flat = await timed("every finding, a page of 50", () => lab.get(`${place(b)}?scope=all&pageSize=50`));
    expect(flat.total).toBe(3000);
    if (process.env.TEST_TIMES) {
      // The list without the rows behind it, as it was before the table by package.
      const plain = new VulnerabilityService({ db: lab.db });
      const query = findingsQuerySchema.parse({ scope: "all", pageSize: 50 });
      const everything = { environments: { all: true }, projects: { unrestricted: true } } as never;
      await timed("every finding, without next steps", () => Promise.all([plain.findingsForScan(b.scanId, query, everything), plain.breakdownForScan(b.scanId, everything)]));
    }
    const one = report.sections[0].rows.items[0] as PackageRow;
    expect(await timed("details of one row", () => covered(b, one))).toHaveLength(one.findings);

    const seen = { app: [] as PackageRow[], os: [] as PackageRow[] };
    for (let n = 1; n <= 10; n++) {
      for (const s of (await page(n)).report.sections) if (s.rows.page === n) seen[s.side as "app" | "os"].push(...s.rows.items);
    }
    for (const [side, rows, findings] of [["app", 500, 2000], ["os", 500, 1000]] as const) {
      expect(new Set(seen[side].map((r) => r.key)).size).toBe(rows);
      expect(seen[side].reduce((n, r) => n + r.findings, 0)).toBe(findings);
      const order = seen[side].map((r) => ["critical", "high", "medium", "low"].indexOf(r.highestSeverity));
      expect(order).toEqual([...order].sort((a, z) => a - z));
    }
    // Checked against the scanner: every fifth 2.0.4 has a vulnerability of its own.
    expect(new Set(seen.app.map((r) => r.target.version))).toEqual(new Set(["2.0.4", "2.1.0"]));
    // Past the end is the last page, not an empty one.
    expect((await page(99)).report.sections.map((s: { rows: { page: number } }) => s.rows.page)).toEqual([10, 10]);
  });
});
