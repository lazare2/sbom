import http from "node:http";
import type { AddressInfo } from "node:net";
import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_TARGET_DATES, type FixSourcesStatus, type PackageRow, type VulnerabilityFinding } from "@sbom/shared";
import { advisoryStore } from "../../src/modules/vulnerabilities/fix-answers.js";
import { urgencyCountsFor } from "../../src/modules/vulnerabilities/project-urgency.js";
import { advisoryRecord, type AdvisoryRecord } from "../../src/services/scanner/advisories.js";
import { withFix } from "../../src/services/scanner/fix-versions.js";
import type { ParsedFinding } from "../../src/services/scanner/grype-output.js";
import { Lab, SERVER, type Build } from "./source-lab.js";

vi.setConfig({ testTimeout: 60_000 });

/** Published versions, on a whole server. The registries are made up, and note what they are asked. */
const lab = new Lab();
type Answer = string[] | number | "page";
let lists: Record<string, Answer> = {};
let ownLists: Record<string, Answer> = {};
let asked: Array<{ url: string; auth: string | undefined; all: string }> = [];
const registry = http.createServer((req, res) => {
  asked.push({ url: decodeURIComponent(req.url!), auth: req.headers.authorization, all: JSON.stringify([req.url, req.rawHeaders]) });
  const own = req.url!.startsWith("/own/");
  const name = own ? decodeURIComponent(req.url!.slice("/own/".length)) : decodeURIComponent(/packages\/(.+)$/.exec(req.url!)?.[1] ?? "");
  const answer = (own ? ownLists : lists)[name] ?? 404;
  const json = (body: object) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(body)); };
  if (answer === "page") { res.setHeader("content-type", "text/html"); res.end("<html><a href='x'>blocked</a></html>"); }
  else if (typeof answer === "number") { res.statusCode = answer; res.end("no"); }
  else if (own) json({ name, versions: Object.fromEntries(answer.map((v) => [v, {}])) });
  else json({ packageKey: { name }, versions: answer.map((version) => ({ versionKey: { version }, publishedAt: "2026-01-01T00:00:00Z" })) });
});
const OWN_URL = () => `${lab.registryUrl}/own`;
const TOKEN = ["made", "up", "secret"].join("-");

const LATELY = new Date(Date.now() - 5 * 86_400_000).toISOString();
const npm = (name: string, version: string) => ({ type: "library", name, version, purl: `pkg:npm/${name.replace("@", "%40")}@${version}` });
function advisory(n: number, name: string, ranges: string[], published = LATELY): AdvisoryRecord {
  return advisoryRecord({
    id: `CVE-2099-${n}`, aliases: [], published,
    affected: [{ package: { ecosystem: "npm", name }, ranges: ranges.map((r) => {
      const [from, to] = r.split("..") as [string, string];
      return { type: "ECOSYSTEM", events: [{ introduced: from || "0" }, to.startsWith("<") ? { fixed: to.slice(1) } : { last_affected: to }] };
    }) }],
  })!;
}
const LONG_AGO = "2025-01-01T00:00:00Z";
const ADVISORIES = [
  advisory(1, "later", ["0..<1.0.1"]), advisory(2, "coming", ["0..<2.0.0"]), advisory(3, "ended", ["0..<3.0.0"], LONG_AGO),
  advisory(4, "paid", ["0..<1.0.9", "2.0.0..2.5.0"]), advisory(5, "there", ["0..<1.1.0"]),
];
/** Fixed in, as the scanner says. */
const FIXES: Record<string, string> = { later: "1.0.1", coming: "2.0.0", ended: "3.0.0", paid: "1.0.9", there: "1.1.0" };
const ALL = Object.keys(FIXES).map((n) => npm(n, "1.0.0"));
const PUBLIC: Record<string, Answer> = { later: ["1.0.0", "1.0.2-canary.1", "1.0.2"], coming: ["1.0.0", "1.5.0"], ended: ["1.0.0", "1.1.0"], paid: ["1.0.0", "2.0.0", "2.5.0"], there: ["1.0.0", "1.1.0"] };

type Said = Partial<ParsedFinding> & { withAdvisories?: AdvisoryRecord[] };
let extra: Record<string, Said[]> = {};
const service = () => lab.app.ctx.packageVersions;
const status = (): Promise<FixSourcesStatus> => lab.get("/admin/vuln/fix-sources");
/** Everything that is under way ends, and then one whole round. */
const round = async () => { await service().idle(); service().soon(); await settled(); };
const settled = async () => { await service().idle(); while ((await status()).working) await lab.app.ctx.sweep.workOutFixes(); };
const turn = async (body: object) => { await lab.call("PUT", "/admin/vuln/fix-sources", body); await settled(); };
const answers = async () => Object.fromEntries((await lab.all(sql`
  SELECT c.name, cv.fix_answer AS answer, cv.fix_state AS state, cv.fix_versions AS versions, cv.fix_details->'availability'->0->>'state' AS there
  FROM component_vulnerability cv JOIN component c ON c.id = cv.component_id`)).map((r) => [r.name, [r.answer, r.state, r.versions.join(), r.there]]));
const stored = async () => ({
  findings: await lab.all(sql`SELECT cv.* FROM component_vulnerability cv ORDER BY component_id, vulnerability_id`),
  summaries: await lab.all(sql`SELECT to_jsonb(s) - 'computed_at' AS s FROM scan_vuln_summary s ORDER BY scan_id`),
});
const at = (b: Build) => `/projects/${b.projectId}/environments/${b.environmentId}/vulnerabilities`;
const list = async (b: Build, query = ""): Promise<VulnerabilityFinding[]> => (await lab.get(`${at(b)}?scope=all&pageSize=200${query}`)).items;
const table = async (b: Build): Promise<PackageRow[]> => (await lab.get(`${at(b)}/by-package?scope=all&pageSize=200`)).report.sections.flatMap((s: { rows: { items: PackageRow[] } }) => s.rows.items);
const NOT_CHECKED = { later: ["scanner", "fixed", "1.0.1"], coming: ["scanner", "fixed", "2.0.0"], ended: ["scanner", "fixed", "3.0.0"], paid: ["scanner", "fixed", "1.0.9"], there: ["scanner", "fixed", "1.1.0"] };
const without = (a: Record<string, unknown[]>) => Object.fromEntries(Object.entries(a).map(([k, v]) => [k, v.slice(0, 3)]));

describe.skipIf(!SERVER)("published versions", () => {
  beforeAll(async () => {
    await new Promise<void>((r) => registry.listen(0, "127.0.0.1", r));
    lab.registryUrl = `http://127.0.0.1:${(registry.address() as AddressInfo).port}`;
    await lab.open();
  }, 60_000);
  afterAll(async () => { registry.closeAllConnections(); registry.close(); await lab.close(); }, 60_000);
  beforeEach(async () => {
    await service().idle();
    service().resetPauses();
    await lab.clean();
    lists = { ...PUBLIC };
    ownLists = {};
    asked = [];
    extra = {};
    await advisoryStore(lab.db).write(ADVISORIES, new Date("2026-12-01T00:00:00Z"));
    lab.answers = (p) => (extra[p.name] ?? (FIXES[p.name] ? [{}] : [])).map((said) => {
      const { withAdvisories, ...more } = said;
      const known = withAdvisories ?? ADVISORIES.filter((a) => a.affected[0]!.name === p.name);
      const finding = { vulnerabilityId: known[0]?.id ?? "CVE-2099-99", severity: "high", knownExploited: false, description: null, matchType: "exact-direct-match", fixState: "fixed", fixVersions: [FIXES[p.name] ?? "9.9.9"], ...more } as unknown as ParsedFinding;
      return withFix(finding, p.version, p.purl, known);
    });
  });

  it("nobody is asked while it is off; on, the answers change; off again, everything is as before", async () => {
    const b = await lab.buildPackages("example-shop", ALL);
    const before = await stored();
    await round();
    expect(asked).toEqual([]);
    await turn({ publicVersions: true });
    expect(await answers()).toEqual({
      later: ["scanner", "fixed", "1.0.2", "not-public"], coming: ["not-released", "not-fixed", "", "not-public"], ended: ["no-release", "not-fixed", "", "not-public"],
      paid: ["not-public", "not-fixed", "", "not-public"], there: ["scanner", "fixed", "1.1.0", "public"],
    });
    expect(asked.map((a) => a.url).sort()).toEqual(Object.keys(FIXES).map((n) => `/v3/systems/npm/packages/${n}`).sort());
    const rows = await table(b);
    expect(Object.fromEntries(rows.map((r) => [r.name, `${r.step.group}/${r.step.kind}`]))).toEqual({
      later: "fixable/upgrade", coming: "waiting/not-released", ended: "decision/no-release", paid: "decision/not-public", there: "fixable/upgrade",
    });
    expect(rows.find((r) => r.name === "later")!.step.text).toContain("1.0.2");
    expect(rows.find((r) => r.name === "coming")!.step.text).toBe("Fixed in 2.0.0, which does not seem to be released yet.");
    // The filters, the counts over projects and the stored figures say the same.
    expect((await list(b, "&show=decision")).map((f) => f.componentName).sort()).toEqual(["ended", "paid"]);
    expect((await list(b, "&show=waiting")).map((f) => f.componentName)).toEqual(["coming"]);
    const counts = (await urgencyCountsFor(lab.db, [(await lab.one(sql`SELECT instance_id AS id FROM scan WHERE id = ${b.scanId}::uuid`)).id], DEFAULT_TARGET_DATES)).values().next().value!;
    expect([counts.now + counts.soon + counts.later, counts.decision, counts.none - counts.decision]).toEqual([2, 2, 1]);
    const summary = (await lab.one(sql`SELECT to_jsonb(s) AS s FROM scan_vuln_summary s`)).s;
    expect(Object.entries(summary).filter(([k]) => /fixable/.test(k)).reduce((n, [, v]) => n + Number(v), 0)).toBeGreaterThan(0);
    // What the scanner said stays.
    expect((await lab.all(sql`SELECT base_fix_versions AS v FROM component_vulnerability ORDER BY vulnerability_id`)).map((r) => r.v)).toEqual([["1.0.1"], ["2.0.0"], ["3.0.0"], ["1.0.9"], ["1.1.0"]]);
    await turn({ publicVersions: false });
    expect(await stored()).toEqual(before);
  });

  it("the table says that a fix in the installed major version is not public", async () => {
    const versions = ["1.0.9", "2.0.1"];
    extra = { ended: [{ fixVersions: versions, withAdvisories: [advisory(3, "ended", ["0..<1.0.9", "2.0.0..<2.0.1"], LONG_AGO)] }] };
    lists.ended = ["1.0.0", "2.0.0", "2.0.1"];
    const b = await lab.buildPackages("example-shop", [npm("ended", "1.0.0")]);
    await turn({ publicVersions: true });
    const row = (await table(b))[0]!;
    expect([row.target.version, row.step.text]).toEqual(["2.0.1", "No public fix exists in 1.x. Check for breaking changes and test."]);
    expect((await list(b))[0]!.nextStep!.text).toBe(row.step.text);
    await turn({ publicVersions: false });
    expect((await list(b))[0]!.fixVersions).toEqual(versions);
    expect((await table(b))[0]!.step.text).not.toContain("exists in 1.x");
  });

  it("a KEV that cannot be installed yet needs a decision", async () => {
    extra = { coming: [{ knownExploited: true }] };
    const b = await lab.buildPackages("example-shop", [npm("coming", "1.0.0")]);
    await turn({ publicVersions: true });
    expect((await table(b))[0]!.step).toMatchObject({ group: "decision", kind: "limit-access", text: expect.stringContaining("Fixed in 2.0.0, which does not seem to be released yet.") });
    expect((await list(b, "&show=decision")).length).toBe(1);
  });

  it("a new build uses the stored lists, and asks nobody", async () => {
    await lab.buildPackages("example-shop", ALL);
    await turn({ publicVersions: true });
    const now = await answers();
    asked = [];
    await lab.db.execute(sql`UPDATE component SET vuln_db_built_at = NULL`);
    await lab.app.ctx.sweep.sweep({ reason: "test" });
    expect(await answers()).toEqual(now);
    await round();
    expect(asked).toEqual([]);
  });

  it("the answer changes when the version appears, and when the 30 days are over", async () => {
    await lab.buildPackages("example-shop", [npm("coming", "1.0.0")]);
    await turn({ publicVersions: true });
    // Asked again after a day, not after a week.
    const next = new Date((await lab.one(sql`SELECT next_at FROM package_versions`)).next_at).getTime() - Date.now();
    expect(next).toBeLessThan(25 * 3_600_000);
    await lab.db.execute(sql`UPDATE advisory_affected SET published_at = now() - interval '31 days'`);
    await turn({ cveRecordsEvery: "week", otherPackages: true });
    expect((await answers()).coming![0]).toBe("no-release");
    lists.coming = ["1.0.0", "1.5.0", "2.0.0"];
    await lab.db.execute(sql`UPDATE package_versions SET next_at = now()`);
    await round();
    expect((await answers()).coming).toEqual(["scanner", "fixed", "2.0.0", "public"]);
    expect(new Date((await lab.one(sql`SELECT next_at FROM package_versions`)).next_at).getTime() - Date.now()).toBeGreaterThan(6 * 86_400_000);
  });

  it("a version named after the list was read is not missing, and is asked for soon", async () => {
    await lab.buildPackages("example-shop", [npm("there", "1.0.0")]);
    await turn({ publicVersions: true });
    extra = { there: [{ fixVersions: ["1.2.0"] }] };
    lists.there = ["1.0.0", "1.1.0", "1.2.0"];
    await lab.db.execute(sql`UPDATE component SET vuln_db_built_at = NULL`);
    await lab.app.ctx.sweep.sweep({ reason: "test" });
    expect((await answers()).there).toEqual(["scanner", "fixed", "1.2.0", "not-checked"]);
    await lab.db.execute(sql`UPDATE package_versions SET tried_at = now() - interval '2 hours'`);
    asked = [];
    await round();
    expect([asked.length, (await answers()).there]).toEqual([1, ["scanner", "fixed", "1.2.0", "public"]]);
  });

  it.each([401, 403, 404, 429, 500, "page"] as const)("an answer %s changes nothing", async (answer) => {
    await lab.buildPackages("example-shop", ALL);
    lists = Object.fromEntries(Object.keys(FIXES).map((n) => [n, answer]));
    await turn({ publicVersions: true });
    const now = await answers();
    expect(without(now)).toEqual(NOT_CHECKED);
    expect(new Set(Object.values(now).map((a) => a[3]))).toEqual(new Set(["not-checked"]));
    // A server that says no several times in a row, or "slow down" once, is left alone.
    expect(asked.length).toBe(answer === 404 ? 5 : answer === 429 ? 1 : 3);
    const s = (await status()).versions.public;
    expect([s.read, answer === 404 ? s.unknown : s.failed]).toEqual([0, asked.length]);
    if (answer !== 404) expect(s.lastError!.message).toMatch(/HTTP|proxy/);
  });

  it("the last good list stays when the source fails later", async () => {
    await lab.buildPackages("example-shop", ALL);
    await turn({ publicVersions: true });
    const now = await answers();
    lists = Object.fromEntries(Object.keys(FIXES).map((n) => [n, "page" as const]));
    await lab.db.execute(sql`UPDATE package_versions SET next_at = now()`);
    await round();
    expect(await answers()).toEqual(now);
    // After two weeks without a list, a missing version says nothing any more.
    await lab.db.execute(sql`UPDATE package_versions SET read_at = now() - interval '15 days'`);
    await turn({ otherPackages: true });
    expect(without(await answers())).toEqual(NOT_CHECKED);
  });

  it("an in-house name never leaves: neither from Xray alone, nor by a product's name, nor from a lock file", async () => {
    extra = {
      "secret-xray": [{ foundBy: ["xray"], source: "xray", matchType: null, withAdvisories: [] } as Said],
      "secret-cpe": [{ foundBy: ["grype"], matchType: "cpe-match", withAdvisories: [] } as Said],
      "secret-unsure": [{ foundBy: ["grype", "xray"], matchType: null, withAdvisories: [] } as Said],
      "open-trivy": [{ foundBy: ["trivy", "xray"], matchType: null, withAdvisories: [] } as Said],
    };
    ownLists = { "secret-xray": ["1.0.0", "9.9.9"] };
    await lab.buildPackages("secret-project", [...Object.keys(extra), "secret-clean"].map((n) => npm(n, "1.0.0")));
    await turn({ publicVersions: true });
    expect(asked.map((a) => a.url)).toEqual(["/v3/systems/npm/packages/open-trivy"]);
    // Only the name: no version, no project, no environment.
    expect(asked.map((a) => a.all).join()).not.toMatch(/secret|1\.0\.0|9\.9\.9/);
    // The own repository may be asked about all of them.
    asked = [];
    await lab.call("PUT", "/admin/vuln/package-repository", { repositories: { npm: { url: OWN_URL(), token: TOKEN } } });
    await turn({ publicVersions: false, ownVersions: true });
    expect(asked.map((a) => a.url).sort()).toEqual(["/own/open-trivy", "/own/secret-cpe", "/own/secret-unsure", "/own/secret-xray"]);
    expect((await answers())["secret-xray"]).toEqual(["scanner", "fixed", "9.9.9", "own"]);
  });

  it("an own repository: what it has counts, what it lacks says little, and its failure stops every conclusion", async () => {
    await lab.buildPackages("example-shop", ALL);
    await lab.call("PUT", "/admin/vuln/package-repository", { repositories: { npm: { url: OWN_URL(), token: TOKEN } } });
    ownLists = { later: ["1.0.0", "1.0.1"], coming: ["1.0.0"], paid: 500, ended: ["1.0.0"], there: ["1.0.0"] };
    await turn({ ownVersions: true });
    expect(await answers()).toMatchObject({ later: ["scanner", "fixed", "1.0.1", "own"], coming: ["scanner", "fixed", "2.0.0", "not-in-own"], paid: ["scanner", "fixed", "1.0.9", "not-checked"] });
    await turn({ publicVersions: true });
    expect(await answers()).toEqual({
      later: ["scanner", "fixed", "1.0.1", "own"], coming: ["not-released", "not-fixed", "", "not-public"], ended: ["no-release", "not-fixed", "", "not-public"],
      paid: ["scanner", "fixed", "1.0.9", "not-public"], there: ["scanner", "fixed", "1.1.0", "public-not-own"],
    });
  });

  it("the token is never shown, never sent to another server, and has to be typed again for one", async () => {
    await lab.buildPackages("example-shop", ALL);
    const put = (body: object) => lab.send("PUT", "/admin/vuln/package-repository", body);
    const saved = await put({ repositories: { npm: { url: `${OWN_URL()}/`, user: "reader", token: TOKEN }, Maven: { url: "https://repo.example.com/maven" } } });
    expect(saved.json().versions.repositories).toEqual([{ kind: "Maven", url: "https://repo.example.com/maven", user: null, tokenConfigured: false }, { kind: "npm", url: OWN_URL(), user: "reader", tokenConfigured: true }]);
    expect((await put({ repositories: { npm: { url: "http://127.0.0.1:9/other" } } })).statusCode).toBe(400);
    expect((await lab.send("POST", "/admin/vuln/package-versions/test", { source: "own", kind: "npm", url: "http://127.0.0.1:9/other" })).statusCode).toBe(400);
    ownLists = { lodash: ["1.0.0", "2.0.0"] };
    const test = (body: object) => lab.call("POST", "/admin/vuln/package-versions/test", body);
    expect(await test({ source: "own", kind: "npm", url: OWN_URL(), user: "reader" })).toMatchObject({ results: [{ ok: true, message: "The list of lodash was read: 2 versions." }] });
    ownLists = { lodash: 401 };
    expect(await test({ source: "own", kind: "npm", url: OWN_URL(), user: "reader" })).toMatchObject({ results: [{ ok: false, message: expect.stringContaining("HTTP 401") }] });
    expect(new Set(asked.map((a) => a.auth))).toEqual(new Set([`Basic ${Buffer.from(`reader:${TOKEN}`).toString("base64")}`]));
    asked = [];
    await turn({ publicVersions: true, ownVersions: true });
    // The public source is on the same made-up server, and gets no token.
    expect(asked.filter((a) => a.url.startsWith("/v3/")).every((a) => a.auth === undefined)).toBe(true);
    const everything = JSON.stringify([await status(), (await lab.all(sql`SELECT value FROM setting`)), await lab.all(sql`SELECT * FROM audit_log`), await lab.all(sql`SELECT * FROM package_versions`), saved.body]);
    expect(everything).not.toContain(TOKEN);
    expect(everything).not.toContain(Buffer.from(`reader:${TOKEN}`).toString("base64"));
    for (const url of ["ftp://x.example", "https://user:pw@x.example", "https://x.example/?a=1", "x"]) expect((await put({ repositories: { npm: { url } } })).statusCode).toBe(400);
    // Taken away: its lists go too.
    await put({ repositories: { npm: null } });
    await round();
    expect((await lab.all(sql`SELECT 1 FROM package_versions WHERE source = 'own' AND ecosystem = 'npm'`)).length).toBe(0);
  });

  it("only administrators see or change it", async () => {
    const viewer = await lab.signIn(`viewer-${Date.now()}@example.com`, "viewer");
    for (const [method, address, body] of [["PUT", "/admin/vuln/package-repository", { repositories: { npm: null } }], ["POST", "/admin/vuln/package-versions/test", { source: "public" }], ["GET", "/admin/vuln/fix-sources", undefined]] as const) {
      expect((await lab.send(method, address, body, viewer)).statusCode).toBe(403);
    }
    expect(asked).toEqual([]);
  });

  it("goes on after a restart in the middle", async () => {
    await lab.buildPackages("example-shop", ALL);
    await turn({ publicVersions: true });
    const now = await answers();
    // The lists changed, and the server stopped before the findings were worked out.
    await lab.db.execute(sql`UPDATE component_vulnerability SET fix_answer = 'scanner', fix_state = 'fixed', fix_versions = base_fix_versions`);
    await lab.db.execute(sql`UPDATE package_versions SET changed_at = now()`);
    await lab.app.close();
    await lab.start();
    expect((await status()).working).toBe(true);
    await lab.app.ctx.sweep.workOutFixes();
    expect(await answers()).toEqual(now);
    expect((await status()).working).toBe(false);
  });

  it("stops asking when the switch goes off in the middle", async () => {
    await lab.buildPackages("example-shop", ALL);
    await lab.call("PUT", "/admin/vuln/fix-sources", { publicVersions: true });
    while (asked.length === 0) await new Promise((r) => setTimeout(r, 1));
    await lab.call("PUT", "/admin/vuln/fix-sources", { publicVersions: false });
    const sent = asked.length;
    await service().idle();
    await lab.app.ctx.sweep.workOutFixes();
    expect(asked.length).toBeLessThanOrEqual(sent + 1);
    expect(without(await answers())).toEqual(NOT_CHECKED);
  });
});
