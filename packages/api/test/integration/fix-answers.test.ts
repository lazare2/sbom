import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_TARGET_DATES, type FixState, type PackageRow, type VulnerabilityFinding } from "@sbom/shared";
import { EmailDataService } from "../../src/modules/automatic-emails/email-data.service.js";
import { advisoryStore } from "../../src/modules/vulnerabilities/fix-answers.js";
import { advisoryRecord, type AdvisoryRecord } from "../../src/services/scanner/advisories.js";
import type { ParsedFinding } from "../../src/services/scanner/grype-output.js";
import { withFix } from "../../src/services/scanner/fix-versions.js";
import { urgencyCountsFor } from "../../src/modules/vulnerabilities/project-urgency.js";
import { Lab, SERVER, type Build } from "./source-lab.js";

vi.setConfig({ testTimeout: 60_000 });

/** Fixes named for other packages of the same advisory, on a whole server. Packages and numbers are made up. */
const lab = new Lab();
const OSV = new Date("2026-12-01T00:00:00Z");

const maven = (artifact: string, version: string, group = "org.acme") => ({ type: "library", group, name: artifact, version, purl: `pkg:maven/${group}/${artifact}@${version}` });
/** "1.0..<2.0" ends before 2.0, "1.0..2.0" with it. */
function advisory(id: string, packages: Record<string, string[]>): AdvisoryRecord {
  return advisoryRecord({
    id, aliases: [], published: "2026-11-01T00:00:00Z",
    affected: Object.entries(packages).map(([name, ranges]) => ({
      package: { ecosystem: "Maven", name },
      ranges: ranges.map((r) => {
        const [from, to] = r.split("..") as [string, string];
        return { type: "ECOSYSTEM", events: [{ introduced: from || "0" }, to.startsWith("<") ? { fixed: to.slice(1) } : { last_affected: to }] };
      }),
    })),
  })!;
}
const POSSIBLE = advisory("CVE-2099-1", { "org.acme:boot-config": ["..2.7.18", "3.5.0..3.5.16"], "org.acme:boot-security": ["4.0.0..<4.0.10", "4.1.0..<4.1.3"] });
const MOVED = advisory("CVE-2099-2", { "org.acme:zip": ["..1.8.1"], "com.newhome:zip": ["..<1.10.1"] });
const ELSEWHERE = advisory("CVE-2099-3", { "org.acme:mini": ["..1.0"], "com.big:maxi": ["..<4.0"] });

type Said = { id: string; state?: FixState; versions?: string[]; description?: string; severity?: ParsedFinding["severity"]; kev?: boolean; advisories?: AdvisoryRecord[]; before?: boolean };
const SAID: Record<string, Said[]> = {
  "boot-config@3.5.14": [{ id: "CVE-2099-1", severity: "critical", advisories: [POSSIBLE] }],
  "zip@1.8.0": [{ id: "CVE-2099-2", severity: "high", kev: true, description: "All versions are affected. Upgrade to version 1.10.1.", advisories: [MOVED] }],
  "mini@1.0": [{ id: "CVE-2099-3", advisories: [ELSEWHERE] }],
  "none@1.0": [{ id: "CVE-2099-4" }],
  "known@1.0": [{ id: "CVE-2099-5", state: "fixed", versions: ["1.1"], severity: "high" }],
  "refused@1.0": [{ id: "CVE-2099-6", state: "wont-fix" }],
};
const ALL = Object.keys(SAID).map((k) => maven(...(k.split("@") as [string, string])));

/** Yesterday, which `night()` records. */
const DAY = new Date(Date.now() - 86_400_000).toISOString().slice(0, 10);
const MANAGEMENT = `/analytics/management?period=custom&from=${DAY}&to=${DAY}&environment=`;
const night = async () => {
  await lab.db.execute(sql`TRUNCATE vuln_finding_span, vuln_snapshot_day CASCADE`);
  await lab.db.execute(sql`UPDATE scan SET created_at = now() - interval '3 days'`);
  await lab.app.ctx.vulnHistory.record(DAY);
};

/** What the merging scanner hands over. `before`: as a server before 0.18.0 stored it. */
function answer(said: Said, version: string | null, purl: string | null): Partial<ParsedFinding> {
  const finding = {
    vulnerabilityId: said.id, severity: said.severity ?? "medium", knownExploited: said.kev ?? false, description: said.description ?? null,
    fixState: said.state ?? "not-fixed", fixVersions: said.versions ?? [],
  } as ParsedFinding;
  const { fixInput, ...old } = withFix(finding, version, purl, said.advisories ?? []);
  return said.before ? old : { ...old, fixInput };
}

const at = (b: Build) => `/projects/${b.projectId}/environments/${b.environmentId}/vulnerabilities`;
const list = async (b: Build, query = ""): Promise<VulnerabilityFinding[]> => (await lab.get(`${at(b)}?scope=all&pageSize=200${query}`)).items;
const table = async (b: Build): Promise<PackageRow[]> => (await lab.get(`${at(b)}/by-package?scope=all&pageSize=200`)).report.sections.flatMap((s: { rows: { items: PackageRow[] } }) => s.rows.items);
const groups = async (b: Build) => Object.fromEntries((await table(b)).map((r) => [r.name.replace(/^.*:/, ""), `${r.step.group}/${r.step.kind}`]));
const working = async () => (await lab.get("/admin/vuln/fix-sources")).working as boolean;
const idle = async () => { while (await working()) await new Promise((r) => setTimeout(r, 10)); };
const turn = async (otherPackages: boolean) => { await lab.call("PUT", "/admin/vuln/fix-sources", { otherPackages }); await idle(); };
/** Everything that is stored about findings and figures. */
const stored = async () => ({
  findings: await lab.all(sql`SELECT cv.* FROM component_vulnerability cv ORDER BY component_id, vulnerability_id`),
  summaries: await lab.all(sql`SELECT to_jsonb(s) - 'computed_at' AS s FROM scan_vuln_summary s ORDER BY scan_id`),
});
const answers = async () => Object.fromEntries((await lab.all(sql`
  SELECT c.name, cv.fix_answer AS answer, cv.fix_state AS state, cv.fix_versions AS versions FROM component_vulnerability cv JOIN component c ON c.id = cv.component_id`)).map((r) => [r.name, [r.answer, r.state, r.versions]]));
const again = () => lab.db.execute(sql`UPDATE component SET vuln_db_built_at = NULL`);

/** The pages, reports and exports that show findings, without the moment they were made. */
async function everywhere(b: Build): Promise<Record<string, unknown>> {
  const timeless = (v: unknown): unknown => Array.isArray(v) ? v.map(timeless) : v && typeof v === "object"
    ? Object.fromEntries(Object.entries(v).filter(([k]) => !/generatedAt|computedAt|dbAgeHours|timestamp|serialNumber|checkedAt|asOf|periodStart|previousVisitAt/i.test(k)).map(([k, x]) => [k, timeless(x)])) : v;
  const addresses: Record<string, string> = {
    findings: `${at(b)}?scope=all`, table: `${at(b)}/by-package?scope=all`, recommendations: `${at(b)}/recommendations?scope=all&verify=false`,
    advisory: `/vulnerabilities/CVE-2099-1?environment=${b.environmentId}`, advisories: `/vulnerabilities?environment=${b.environmentId}`, dashboard: `/dashboard/vulnerabilities?environment=${b.environmentId}`,
    analytics: `/analytics/report?environment=${b.environmentId}`, management: `${MANAGEMENT}${b.environmentId}`,
    export: `/exports/scans/${b.scanId}?flavour=enriched`, project: `/projects/${b.projectId}/environments/${b.environmentId}`, plan: `${at(b).replace(/vulnerabilities$/, "action-plan")}`,
  };
  const out: Record<string, unknown> = {};
  for (const [name, address] of Object.entries(addresses)) out[name] = timeless(await lab.get(address));
  return out;
}
const email = async (b: Build) => {
  const { ctx } = lab.app;
  const data = new EmailDataService({ db: lab.db, settings: ctx.settings, managementReport: ctx.managementReport, reports: {} as never, publicUrl: "", packageRows: ctx.packageRows });
  const scope = { id: b.environmentId, name: "Test", visibility: { unrestricted: true } } as never;
  return { data, scope };
};

describe.skipIf(!SERVER)("fixes named for other packages", () => {
  beforeAll(() => lab.open(), 60_000);
  afterAll(() => lab.close(), 60_000);
  let extra: Record<string, Said[]> = {};
  beforeEach(async () => {
    await lab.clean();
    extra = {};
    await advisoryStore(lab.db).write([POSSIBLE, MOVED, ELSEWHERE], OSV);
    lab.answers = (p) => (extra[`${p.name}@${p.version}`] ?? SAID[`${p.name}@${p.version}`] ?? []).map((s) => answer(s, p.version, p.purl));
  });

  it("moves findings to a decision, and back", async () => {
    const b = await lab.buildPackages("example-shop", ALL);
    const before = [await stored(), await everywhere(b)];
    expect(await answers()).toEqual({
      "boot-config": [null, "not-fixed", []], zip: [null, "not-fixed", []], mini: [null, "not-fixed", []],
      none: [null, "not-fixed", []], known: ["scanner", "fixed", ["1.1"]], refused: [null, "wont-fix", []],
    });
    await turn(true);
    expect(await answers()).toMatchObject({ "boot-config": ["possible", "not-fixed", []], zip: ["other-package", "not-fixed", []], mini: [null, "not-fixed", []], known: ["scanner", "fixed", ["1.1"]] });
    expect(await groups(b)).toMatchObject({ "boot-config": "decision/possible-fix", zip: "decision/limit-access", mini: "waiting/wait", none: "waiting/wait", known: "fixable/upgrade" });
    // The same words in the popup, and the counts agree with the rows.
    const found = await list(b);
    expect(found.find((f) => f.vulnerabilityId === "CVE-2099-1")).toMatchObject({ fixAnswer: "possible", fixVersions: [], fixDetails: { packages: [{ name: "org.acme:boot-security", versions: ["4.0.10", "4.1.3"] }] } });
    expect(found.find((f) => f.vulnerabilityId === "CVE-2099-3")!.fixDetails).toMatchObject({ packages: [{ name: "com.big:maxi" }] });
    expect((await list(b, "&show=decision")).map((f) => f.vulnerabilityId).sort()).toEqual(["CVE-2099-1", "CVE-2099-2", "CVE-2099-6"]);
    expect((await list(b, "&show=fixable")).map((f) => f.vulnerabilityId)).toEqual(["CVE-2099-5"]);
    await turn(false);
    expect([await stored(), await everywhere(b)]).toEqual(before);
  });

  it("says why a description's version is not offered, also with the switch off", async () => {
    const b = await lab.buildPackages("example-shop", ALL);
    const zip = (await list(b)).find((f) => f.vulnerabilityId === "CVE-2099-2")!;
    expect([zip.fixVersions, zip.fixDetails, zip.mentionedVersion]).toEqual([[], { described: { version: "1.10.1", packages: ["com.newhome:zip"] } }, undefined]);
  });

  it.each([true, false])("a scan that runs while the switch goes to %s stores answers for the new position", async (to) => {
    const b = await lab.buildPackages("example-shop", ALL);
    await turn(!to);
    await again();
    // Switched, and every stored finding worked out again, before this scan stores what it found.
    lab.during = () => turn(to);
    await lab.app.ctx.sweep.sweep({ reason: "test" });
    await idle();
    const after = await stored();
    expect((await answers())["boot-config"]![0]).toBe(to ? "possible" : null);
    // As if it had been in that position all along.
    await turn(!to);
    await turn(to);
    expect(await stored()).toEqual(after);
    expect(b.scanId).toBeTruthy();
  });

  it("agrees with the switch when both happen at once, many times", async () => {
    await lab.buildPackages("example-shop", ALL);
    for (let i = 0; i < 12; i++) {
      await again();
      const on = i % 2 === 0;
      await Promise.all([lab.app.ctx.sweep.sweep({ reason: "test" }), lab.call("PUT", "/admin/vuln/fix-sources", { otherPackages: on })]);
      await idle();
      expect((await answers())["boot-config"]![0], `round ${i}`).toBe(on ? "possible" : null);
    }
  });

  it("keeps the answer when the same packages are checked again", async () => {
    await lab.buildPackages("example-shop", ALL);
    await turn(true);
    const before = await answers();
    await again();
    await lab.app.ctx.sweep.sweep({ reason: "test" });
    expect(await answers()).toEqual(before);
  });

  it("goes on after a restart in the middle", async () => {
    await lab.buildPackages("example-shop", ALL);
    // The setting and the mark are stored together; the server stops before it worked anything out.
    await lab.app.ctx.settings.setFixSources({ otherPackages: true });
    await lab.db.execute(sql`INSERT INTO setting (key, value) VALUES ('vulnerabilities.fixes', '"x"') ON CONFLICT (key) DO NOTHING`);
    await lab.app.close();
    await lab.start();
    await lab.app.ctx.sweep.workOutFixes();
    expect((await answers())["boot-config"]![0]).toBe("possible");
    expect(await working()).toBe(false);
  });

  it("does not touch findings OSV has not answered for since the upgrade", async () => {
    extra = Object.fromEntries(Object.entries(SAID).map(([k, v]) => [k, v.map((s) => ({ ...s, before: true, advisories: [] }))]));
    const b = await lab.buildPackages("example-shop", ALL);
    const before = [await stored(), await everywhere(b)];
    await turn(true);
    expect([await stored(), await everywhere(b)]).toEqual(before);
    expect(before[0]!.findings.every((f) => f.base_fix_state === null && f.fix_answer === null)).toBe(true);
    await turn(false);
    expect([await stored(), await everywhere(b)]).toEqual(before);
  });

  it("uses nothing while OSV is switched off", async () => {
    await lab.buildPackages("example-shop", ALL);
    const { settings } = lab.app.ctx;
    const scanners = await settings.vulnScanners();
    await settings.setVulnScanners({ ...scanners, osv: false });
    try {
      await turn(true);
      expect((await answers())["boot-config"]![0]).toBeNull();
      expect((await lab.get("/admin/vuln/fix-sources"))).toMatchObject({ otherPackages: true, osvOn: false });
    } finally {
      await settings.setVulnScanners(scanners);
    }
  });

  it("never names a package on the malicious list", async () => {
    await lab.db.execute(sql`INSERT INTO malicious_package (id, ecosystem, package_name, normalized_name, match_mode, summary) VALUES ('MAL-2099-1', 'maven', 'org.acme:boot-security', 'org.acme:boot-security', 'all_versions', 'made up')`);
    await lab.buildPackages("example-shop", ALL);
    await turn(true);
    expect((await answers())["boot-config"]![0]).toBeNull();
  });

  it("a KEV with a new answer still says to limit access", async () => {
    const b = await lab.buildPackages("example-shop", ALL);
    await turn(true);
    const kev = (await list(b)).find((f) => f.vulnerabilityId === "CVE-2099-2")!;
    expect([kev.fixAnswer, kev.nextStep!.kind, kev.nextStep!.title]).toEqual(["other-package", "limit-access", "Limit access or replace it"]);
    expect(kev.nextStep!.text).toMatch(/no fix is confirmed.*com\.newhome:zip.*limit access/);
    const plan = await lab.get(at(b).replace(/vulnerabilities$/, "action-plan"));
    expect(JSON.stringify(plan)).toContain("Limit access, replace it, or accept the risk.");
  });

  it("hands on names with HTML or a leading = as plain text", async () => {
    const name = '=HYPERLINK("x")<img src=x onerror=alert(1)>';
    const strange = advisory("CVE-2099-1", { "org.acme:boot-config": ["..2.7.18", "3.5.0..3.5.16"], [`org.acme:${name}`]: ["4.0.0..<4.0.10"] });
    extra = { "boot-config@3.5.14": [{ id: "CVE-2099-1", severity: "critical", advisories: [strange] }] };
    await advisoryStore(lab.db).write([strange], OSV);
    const b = await lab.buildPackages("example-shop", [maven("boot-config", "3.5.14")]);
    await turn(true);
    const [f] = await list(b);
    expect(f!.nextStep!.text).toContain(name);
    const res = await lab.send("GET", `/exports/scans/${b.scanId}?flavour=enriched`);
    expect(res.headers["content-type"]).toContain("json");
    expect(JSON.stringify(JSON.parse(res.payload))).toContain("onerror=alert(1)");
    const pdf = await lab.send("GET", `/analytics/report.pdf?environment=${b.environmentId}`);
    expect(pdf.statusCode).toBe(200);
  });

  it("sends no email about an old finding", async () => {
    const b = await lab.buildPackages("example-shop", ALL);
    const { data, scope } = await email(b);
    const before = await data.problems("exploited_vulnerability" as never, scope);
    await turn(true);
    expect(await data.problems("exploited_vulnerability" as never, scope)).toEqual(before);
    expect(before).toHaveLength(1);
  });

  /** The third copy of the rule: the counts behind the project's status. One finding per package here. */
  async function sameInStatus(b: Build, groups: string[]) {
    const counts = (await urgencyCountsFor(lab.db, [(await lab.all(sql`SELECT instance_id AS id FROM scan WHERE id = ${b.scanId}::uuid`))[0]!.id as string], DEFAULT_TARGET_DATES)).values().next().value!;
    const n = (g: string) => groups.filter((x) => x === g).length;
    expect({ fixable: counts.now + counts.soon + counts.later, decision: counts.decision, waiting: counts.none - counts.decision }).toEqual({ fixable: n("fixable"), decision: n("decision"), waiting: n("waiting") });
  }

  it("puts every combination in the same group in all three places", async () => {
    const states: FixState[] = ["fixed", "not-fixed", "unknown", "wont-fix"];
    const combos = states.flatMap((state) => [false, true].flatMap((kev) => [null, "scanner", "possible", "other-package", "description", "not-released", "no-release", "not-public"].map((a) => ({ state, kev, a }))));
    extra = Object.fromEntries(combos.map((c, i) => [`p${i}@1.0`, [{ id: `CVE-2099-${100 + i}`, state: c.state, versions: c.state === "fixed" ? ["1.1"] : [], kev: c.kev, severity: "critical" }]]));
    const b = await lab.buildPackages("example-shop", combos.map((_, i) => maven(`p${i}`, "1.0")));
    for (const [i, c] of combos.entries()) await lab.db.execute(sql`UPDATE component_vulnerability SET fix_answer = ${c.a} WHERE vulnerability_id = ${`CVE-2099-${100 + i}`}`);
    const inTable = Object.fromEntries((await table(b)).flatMap((r) => [[r.name.replace(/^.*:/, ""), r.step.group]]));
    for (const show of ["fixable", "decision", "waiting"] as const) {
      const listed = (await list(b, `&show=${show}`)).map((f) => f.componentName.replace(/^.*:/, "")).sort();
      expect(listed, show).toEqual(Object.keys(inTable).filter((k) => inTable[k] === show).sort());
    }
    expect(Object.keys(inTable)).toHaveLength(combos.length);
    await sameInStatus(b, Object.values(inTable));
  });

  it("and for packages of a tool the image brings", async () => {
    const states: FixState[] = ["fixed", "not-fixed", "unknown", "wont-fix"];
    const combos = states.flatMap((state) => [false, true].flatMap((kev) => [null, "possible", "other-package", "not-released", "no-release", "not-public"].map((a) => ({ state, kev, a }))));
    extra = Object.fromEntries(combos.map((c, i) => [`t${i}@1.0.0`, [{ id: `CVE-2099-${200 + i}`, state: c.state, versions: c.state === "fixed" ? ["1.0.1"] : [], kev: c.kev, severity: "critical" }]]));
    const inTool = (n: string) => ({ type: "library", name: n, version: "1.0.0", purl: `pkg:npm/${n}@1.0.0`, properties: [{ name: "syft:location:0:path", value: `/usr/local/lib/node_modules/npm/node_modules/${n}/package.json` }] });
    const b = await lab.buildPackages("example-shop", combos.map((_, i) => inTool(`t${i}`)));
    for (const [i, c] of combos.entries()) await lab.db.execute(sql`UPDATE component_vulnerability SET fix_answer = ${c.a} WHERE vulnerability_id = ${`CVE-2099-${200 + i}`}`);
    const rows = await table(b);
    expect(rows.some((r) => r.step.text.includes("npm"))).toBe(true);
    const inTable = Object.fromEntries((await list(b)).map((f) => [f.componentName, f.nextStep!.group]));
    for (const show of ["fixable", "decision", "waiting"] as const) {
      expect((await list(b, `&show=${show}`)).map((f) => f.componentName).sort(), show).toEqual(Object.keys(inTable).filter((k) => inTable[k] === show).sort());
      expect(rows.filter((r) => r.step.group === show).reduce((n, r) => n + r.findings, 0), show).toBe(Object.values(inTable).filter((g) => g === show).length);
    }
    expect(Object.keys(inTable)).toHaveLength(combos.length);
    await sameInStatus(b, Object.values(inTable));
  });
});

describe.skipIf(!SERVER)("every place that recommends a version", () => {
  beforeAll(() => lab.open(), 60_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(() => lab.clean());

  /** What each place says for one package of one build. */
  async function places(b: Build, name: string) {
    const env = b.environmentId;
    await night();
    const own = <T extends { name: string }>(items: T[]) => items.find((i) => i.name === name || i.name.endsWith(`:${name}`));
    const { data, scope } = await email(b);
    const mail = await data.load({ type: "exploited_vulnerability", scope, accessKey: "all", recipientName: "x", day: "2026-12-26", period: null, now: new Date() } as never);
    const recommendations = await lab.get(`${at(b)}/recommendations?scope=all&verify=false`);
    const dashboard = await lab.get(`/dashboard/vulnerabilities?environment=${env}`);
    const management = await lab.get(`${MANAGEMENT}${env}`);
    const analytics = await lab.get(`/analytics/report?environment=${env}`);
    const plan = JSON.stringify(await lab.get(`${at(b).replace(/vulnerabilities$/, "action-plan")}`));
    return {
      table: own(await table(b))?.target?.version ?? null,
      advisory: (own((await lab.get(`/vulnerabilities/CVE-2099-1?environment=${env}`)).projects[0].packages) as any)?.upgradeTo ?? null,
      recommendations: (own(recommendations.recommendations as any[]) as any)?.recommendedVersion ?? null,
      plan,
      page: (await lab.get(`/packages/recommendation?environment=${env}&ecosystem=maven&name=${encodeURIComponent((await list(b)).find((f) => f.componentName.endsWith(name))!.componentName)}`)).recommendedVersion,
      dashboard: (own(dashboard.vulnerabilities.topVulnerablePackages) as any)?.nearestFix ?? null,
      management: (own(management.topPackages) as any)?.fixVersions ?? null,
      analytics: (own(analytics.attention.packages) as any)?.fixVersions ?? null,
      email: (await (mail as any).exploited())?.[0]?.projects?.[0]?.fix ?? null,
    };
  }
  /** How many findings each place says the version leaves. */
  async function open(b: Build, name: string, installed = "1.8.0") {
    const env = b.environmentId;
    await night();
    const own = (items: any[]) => items.find((i) => i.name === name || i.name.endsWith(`:${name}`));
    const { data, scope } = await email(b);
    const mail = await data.load({ type: "exploited_vulnerability", scope, accessKey: "all", recipientName: "x", day: "2026-12-26", period: null, now: new Date() } as never);
    const full = (await list(b)).find((f) => f.componentName.endsWith(name))!.componentName;
    const query = `environment=${env}&ecosystem=maven&name=${encodeURIComponent(full)}`;
    const pkg = await lab.get(`/packages/recommendation?${query}`);
    return {
      table: (await table(b)).find((r) => r.step.kind === "upgrade")!.target.staysOpen,
      popup: (await list(b)).find((f) => f.vulnerabilityId === "CVE-2099-1")!.nextStep!.text.match(/(\d+) more/)?.[1],
      plan: JSON.stringify(await lab.get(at(b).replace(/vulnerabilities$/, "action-plan"))).match(/(\d+) more (?:has|have) no fix in this package/)?.[1],
      recommendations: own((await lab.get(`${at(b)}/recommendations?scope=all&verify=false`)).recommendations).targets[0].staysOpen,
      checkedRecommendations: own((await lab.get(`${at(b)}/recommendations?scope=all&verify=true`)).recommendations).targets[0].staysOpen,
      page: pkg.staysOpen,
      safeToAdd: (await lab.get(`/packages/check?${query}&version=${installed}`)).recommendedLeavesOpen,
      advisory: own((await lab.get(`/vulnerabilities/CVE-2099-1?environment=${env}`)).projects[0].packages).staysOpen,
      dashboard: own((await lab.get(`/dashboard/vulnerabilities?environment=${env}`)).vulnerabilities.topVulnerablePackages).staysOpen,
      analytics: own((await lab.get(`/analytics/report?environment=${env}`)).attention.packages).staysOpen,
      management: own((await lab.get(`${MANAGEMENT}${env}`)).topPackages).staysOpen,
      email: (await (mail as any).exploited())[0].projects[0].staysOpen,
    };
  }
  const EIGHT: Said[] = [{ id: "CVE-2099-1", state: "fixed", versions: ["1.8.1"], severity: "critical", kev: true }, ...[2, 3, 4, 5, 6, 7, 8].map((i): Said => ({ id: `CVE-2099-${i}`, severity: "high" }))];

  /** The check of a version runs behind the first answer. */
  const checked = async (b: Build) => {
    for (let i = 0; i < 100 && (await lab.get(`${at(b)}/by-package?scope=all&pageSize=200`)).report.checking; i++) await new Promise((r) => setTimeout(r, 50));
  };
  it.each([
    [7, 7, false, "the scanners still report all"],
    [7, 5, false, "the scanners no longer report two, and nothing says why"],
    [5, 5, true, "the scanners no longer report two, and it is outside their ranges"],
  ])("says that %i stay open, with %i reported and known ranges %s: %4$s", async (left, reported, known) => {
    const name = `lib${left}${reported}`;
    const outside = (id: string) => ({ advisories: [advisory(id, { [`org.acme:${name}`]: ["..1.8.0"], "org.acme:sister": ["..<1.8.1"] })] });
    const said8 = EIGHT.map((s, i) => (known && (i === 1 || i === 2) ? { ...s, ...outside(s.id) } : s));
    lab.answers = (p) => (!p.name.endsWith(name) ? [] : (p.version === "1.8.0" ? said8 : EIGHT.slice(8 - reported)).map((s) => answer(s, p.version, p.purl)));
    // A name of its own: a finished check is not repeated for the same package at once.
    const b = await lab.buildPackages("example-shop", [maven(name, "1.8.0")]);
    await checked(b);
    const said = await open(b, name);
    expect(said).toEqual(Object.fromEntries(Object.keys(said).map((k) => [k, k === "popup" || k === "plan" ? String(left) : left])));
  });

  it.each([["3.5.17", 1], ["4.0.5", 1], ["4.0.10", 0]])("%s leaves %i open: no scanner reports it there, and that proves nothing", async (version, left) => {
    const name = `boot${version.replace(/\D/g, "")}`;
    const example = advisory("CVE-2099-4", { [`org.acme:${name}`]: ["..2.7.18", "3.5.0..3.5.16"], "org.acme:boot-security": ["4.0.0..<4.0.10", "4.1.0..<4.1.3"] });
    lab.answers = (p) => (!p.name.endsWith(name) || p.version !== "3.5.14" ? [] : [
      { id: "CVE-2099-1", state: "fixed", versions: [version], severity: "critical", kev: true } satisfies Said, { id: "CVE-2099-4", severity: "critical", advisories: [example] } satisfies Said,
    ].map((s) => answer(s, p.version, p.purl)));
    const b = await lab.buildPackages("example-shop", [maven(name, "3.5.14")]);
    await checked(b);
    const said = await open(b, name, "3.5.14");
    expect(Object.fromEntries(Object.entries(said).map(([k, v]) => [k, Number(v ?? 0)]))).toEqual(Object.fromEntries(Object.keys(said).map((k) => [k, left])));
  });

  it("names the version the scanner's check ended at everywhere, not one that is affected itself", async () => {
    lab.answers = (p) => (!p.name.endsWith("moved") ? [] : p.version === "1.8.2" ? [] : [answer({ id: p.version === "1.8.0" ? "CVE-2099-1" : "CVE-2099-9", state: "fixed", versions: [p.version === "1.8.0" ? "1.8.1" : "1.8.2"], severity: "critical", kev: true }, p.version, p.purl)]);
    const b = await lab.buildPackages("example-shop", [maven("moved", "1.8.0")]);
    for (let i = 0; i < 100 && (await lab.get(`${at(b)}/by-package?scope=all&pageSize=200`)).report.checking; i++) await new Promise((r) => setTimeout(r, 50));
    expect(await places(b, "moved")).toMatchObject({ table: "1.8.2", advisory: "1.8.2", page: "1.8.2", dashboard: "1.8.2", management: ["1.8.2"], analytics: ["1.8.2"], email: "1.8.2" });
  });
  const twice = (a: Said[], name = "lib") => { lab.answers = (p) => (p.name.endsWith(name) ? a.map((s) => answer({ severity: "critical", kev: true, state: "fixed", ...s }, p.version, p.purl)) : []); };

  it("the check of a version never leads on to one that belongs to another package", async () => {
    const both = [{ id: "CVE-2099-1", state: "fixed", versions: ["1.8.1"], severity: "critical", kev: true }, { id: "CVE-2099-2", severity: "high", description: "All versions are affected. Upgrade to version 1.10.1.", advisories: [MOVED] }] satisfies Said[];
    lab.answers = (p) => (!p.name.endsWith("zip") ? [] : (p.version === "1.8.0" ? both : both.slice(1)).map((s) => answer(s, p.version, p.purl)));
    const b = await lab.buildPackages("example-shop", [maven("zip", "1.8.0")]);
    for (let i = 0; i < 100 && (await lab.get(`${at(b)}/by-package?scope=all&pageSize=200`)).report.checking; i++) await new Promise((r) => setTimeout(r, 50));
    const said = await places(b, "zip");
    expect(said).toMatchObject({ table: "1.8.1", advisory: "1.8.1", page: "1.8.1", email: "1.8.1" });
    expect(JSON.stringify(said)).not.toContain("1.10.1");
  });

  it("4.1.3 when one is fixed in 4.0.10 and 4.1.3, and another in 4.1.0", async () => {
    twice([{ id: "CVE-2099-1", versions: ["4.0.10", "4.1.3"] }, { id: "CVE-2099-2", versions: ["4.1.0"] }]);
    const b = await lab.buildPackages("example-shop", [maven("lib", "3.5.14")]);
    const p = await places(b, "lib");
    expect(p).toMatchObject({ table: "4.1.3", advisory: "4.1.3", recommendations: "4.1.3", page: "4.1.3", dashboard: "4.1.3", management: ["4.1.3"], analytics: ["4.1.3"], email: "4.1.3" });
    expect(p.plan).not.toMatch(/to 4\.0\.|to 4\.1\.0/);
  });

  it("none when no version is known to clear both", async () => {
    const own = advisory("CVE-2099-1", { "org.acme:lib": ["..2.7.18", "3.5.0..3.5.16"], "org.acme:sister": ["4.0.0..<4.0.10", "4.1.0..<4.1.3"] });
    twice([{ id: "CVE-2099-1", versions: ["3.5.18"], advisories: [own] }, { id: "CVE-2099-2", versions: ["4.0.0"] }]);
    const b = await lab.buildPackages("example-shop", [maven("lib", "3.5.14")]);
    const p = await places(b, "lib");
    expect(p).toMatchObject({ table: null, advisory: null, recommendations: null, page: null, dashboard: null, management: [], analytics: [], email: null });
    expect(p.plan).not.toMatch(/to 4\.0\.0|to 3\.5\.18/);
    expect((await table(b))[0]!.step.group).toBe("fixable");
    const said = await everywhere(b);
    expect(JSON.stringify(said.dashboard)).toContain("No common version");
    expect(JSON.stringify(said.management)).toContain("No common version");
  });

  it("a possible fix is named as one, and never as a version to take", async () => {
    await advisoryStore(lab.db).write([POSSIBLE], OSV);
    lab.answers = (p) => (p.name.endsWith("boot-config") ? [answer({ id: "CVE-2099-1", severity: "critical", kev: true, advisories: [POSSIBLE] }, p.version, p.purl)] : []);
    const b = await lab.buildPackages("example-shop", [maven("boot-config", "3.5.14")]);
    await turn(true);
    const p = await places(b, "boot-config");
    expect({ ...p, plan: "" }).toEqual({ table: null, advisory: null, recommendations: null, page: null, dashboard: null, management: [], analytics: null, email: null, plan: "" });
    expect(p.plan).not.toMatch(/Upgrade .* to 4\./);
    const sbom = JSON.stringify((await everywhere(b)).export);
    expect(sbom).toContain("sbom:fix-answer");
    expect(sbom).toContain("Not confirmed for this package.");
    for (const pdf of [`/analytics/management.pdf?environment=${b.environmentId}`, `/analytics/report.pdf?environment=${b.environmentId}`]) {
      const res = await lab.send("GET", pdf);
      expect([res.statusCode, res.rawPayload.subarray(0, 5).toString()]).toEqual([200, "%PDF-"]);
    }
  });
});
