import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

// A test here walks several builds through the whole server.
vi.setConfig({ testTimeout: 60_000 });
import { UNRESTRICTED_READ } from "../../src/modules/environments/environment.service.js";
import { commit, Lab, npmProject, SERVER, type Build } from "./source-lab.js";

/**
 * A build whose source was not checked, beside builds whose source was: nothing may look fixed,
 * removed, introduced or new because of that alone.
 */
const lab = new Lab();
const REPO = 21;
const VULNERABLE = {
  "in-image": { id: "CVE-0000-0001", severity: "high" },
  "in-source": { id: "CVE-0000-0002", severity: "critical", fix: "9.0.0" },
  moved: { id: "CVE-0000-0003", severity: "critical" },
  "really-new": { id: "CVE-0000-0004", severity: "high" },
} as const;

/** Uploads one build. `source`: what its lock file lists; left out, an old pipeline without a commit. */
async function build(n: number, image: Record<string, string>, source?: Record<string, string>): Promise<Build> {
  if (source) lab.gitlab.push(REPO, commit(n), npmProject(source));
  const b = await lab.build("example-web", image, { build_number: String(n), ...(source ? { commit_sha: commit(n) } : {}) });
  if (source) expect((await lab.sourceOf(b)).status.state).toBe("read");
  return b;
}
const night = (day: string) => lab.app.ctx.vulnHistory.record(day);
const place = (b: Build) => `/projects/${b.projectId}/environments/${b.environmentId}`;
const diff = async (from: Build, to: Build) => {
  const d = await lab.get(`${place(to)}/diff?fromScanId=${from.scanId}&toScanId=${to.scanId}`);
  const names = (l: any[]) => l.map((c) => c.name);
  return { added: names(d.added), removed: names(d.removed), changed: names(d.changed), newlyVisible: names(d.newlyVisible), notChecked: d.notChecked };
};
const SAME = { added: [], removed: [], changed: [], newlyVisible: [], notChecked: 0 };
const movement = async () => {
  const report = await lab.get(`/analytics/report?environment=${lab.environmentId}&periodDays=30`);
  const { fixed, introduced } = report.progress.projects[0].vulnerabilities;
  return { fixed, introduced, velocity: report.velocity, last: report.buildDeltas.projects[0].last?.app, report };
};
const flow = async (from: string, to: string) => {
  const scope = await lab.app.ctx.environments.resolve(lab.environmentId, UNRESTRICTED_READ);
  const { flow: f } = await lab.app.ctx.managementReport.summary({ scope, from, to });
  const sum = (s: Record<string, number>) => Object.values(s).reduce((a, b) => a + b, 0);
  const out = { start: sum(f.start), added: sum(f.added), visible: sum(f.newlyVisible), fixed: sum(f.fixed), unchecked: sum(f.notChecked), end: sum(f.end), paused: f.sourceNotChecked };
  expect(out.start + out.added + out.visible - out.fixed - out.unchecked).toBe(out.end);
  const [line] = await lab.app.ctx.managementReport.projectFlows({ scope, from, to });
  expect([sum(line!.introduced), sum(line!.fixed)]).toEqual([out.added, out.fixed]);
  return out;
};

describe.skipIf(!SERVER)("comparing builds with and without checked source", () => {
  beforeAll(() => lab.open(), 60_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(async () => {
    await lab.clean();
    lab.known = VULNERABLE;
    lab.gitlab.repository(REPO, "example/web");
    await lab.switchTo("all");
    const project = await lab.one(sql`INSERT INTO project (name) VALUES ('example-web') RETURNING id`);
    await lab.link(project.id, REPO);
  });

  it("old, new, old, new: nothing is fixed or introduced by the change of method", async () => {
    const image = { "in-image": "1.0.0" };
    const source = { "in-image": "1.0.0", "in-source": "1.0.0", harmless: "1.0.0" };
    const one = await build(1, image);
    await night("2026-12-01");
    const two = await build(2, image, source);
    await night("2026-12-02");
    expect(await diff(one, two)).toEqual({ ...SAME, newlyVisible: ["harmless", "in-source"] });
    expect(await flow("2026-12-02", "2026-12-02")).toEqual({ start: 1, added: 0, visible: 1, fixed: 0, unchecked: 0, end: 2, paused: 0 });

    // A different image, with something that is really new.
    const three = await build(3, { ...image, "really-new": "1.0.0" });
    await night("2026-12-03");
    expect(await diff(two, three)).toEqual({ ...SAME, added: ["really-new"], notChecked: 2 });
    expect(await flow("2026-12-03", "2026-12-03")).toEqual({ start: 2, added: 1, visible: 0, fixed: 0, unchecked: 1, end: 2, paused: 1 });
    expect((await lab.sourceOf(three)).gap).toEqual({ buildNumber: "2", scanId: two.scanId, packages: 2 });
    expect((await lab.get(`${place(three)}/removed-components`)).items).toEqual([]);

    const four = await build(4, { ...image, "really-new": "1.0.0" }, source);
    await night("2026-12-04");
    expect(await diff(three, four)).toEqual(SAME);
    expect(await flow("2026-12-04", "2026-12-04")).toEqual({ start: 2, added: 0, visible: 1, fixed: 0, unchecked: 0, end: 3, paused: 0 });
    expect(await flow("2026-12-02", "2026-12-04")).toEqual({ start: 1, added: 1, visible: 1, fixed: 0, unchecked: 0, end: 3, paused: 0 });
    expect(await flow("2026-12-03", "2026-12-04")).toEqual({ start: 2, added: 1, visible: 0, fixed: 0, unchecked: 0, end: 3, paused: 0 });

    const m = await movement();
    expect(m).toMatchObject({ fixed: 0, introduced: 1 });
    expect(m.last).toMatchObject({ fixed: { total: 0 }, introduced: { total: 0 }, unchanged: { total: 3 }, newlyVisible: { total: 0 }, notChecked: { total: 0 } });

    // Really fixed while nobody could see it: counted when the source is read again.
    const five = await build(5, image);
    await night("2026-12-05");
    const six = await build(6, image, { "in-image": "1.0.0", "in-source": "9.0.0", harmless: "1.0.0" });
    lab.known = { ...VULNERABLE, "in-source@9.0.0": undefined as never };
    await night("2026-12-06");
    expect(await diff(four, five)).toEqual({ ...SAME, removed: ["really-new"], notChecked: 2 });
    expect(await diff(five, six)).toEqual({ ...SAME, changed: ["in-source"] });
  });

  it("counts a fix made while builds went unchecked once the source is read again", async () => {
    await build(1, {}, { "in-source": "1.0.0", a: "1.0.0" });
    await night("2026-12-01");
    await build(2, {});
    await night("2026-12-02");
    await build(3, {}, { a: "1.0.0" });
    await night("2026-12-03");
    expect(await flow("2026-12-02", "2026-12-02")).toMatchObject({ fixed: 0, unchecked: 1, end: 0, paused: 1 });
    expect(await flow("2026-12-02", "2026-12-03")).toMatchObject({ fixed: 1, unchecked: 0, end: 0, paused: 0 });
    expect(await movement()).toMatchObject({ fixed: 1, introduced: 0 });
    expect((await lab.get(`/projects/${(await lab.one(sql`SELECT id FROM project`)).id}/environments/${lab.environmentId}/removed-components`)).items).toMatchObject([{ name: "in-source" }]);
  });

  it("keeps a package that was in the image and is now only in the source", async () => {
    const one = await build(1, { moved: "1.0.0", other: "1.0.0" });
    await night("2026-12-01");
    const two = await build(2, { other: "1.0.0" }, { moved: "1.0.0" });
    await night("2026-12-02");
    expect(await diff(one, two)).toEqual(SAME);
    expect(await movement()).toMatchObject({ fixed: 0, introduced: 0, velocity: { packagesAdded: 0, packagesRemoved: 0 } });
    expect(await flow("2026-12-02", "2026-12-02")).toEqual({ start: 1, added: 0, visible: 0, fixed: 0, unchecked: 0, end: 1, paused: 0 });
    expect((await lab.get(`${place(two)}/removed-components`)).items).toEqual([]);
  });

  it("does not call a package new that was only in the source and is now in the image", async () => {
    const one = await build(1, { other: "1.0.0" }, { moved: "1.0.0" });
    await night("2026-12-01");
    const two = await build(2, { other: "1.0.0", moved: "1.0.0" });
    await night("2026-12-02");
    expect(await diff(one, two)).toEqual(SAME);
    expect(await movement()).toMatchObject({ fixed: 0, introduced: 0 });
    expect(await flow("2026-12-02", "2026-12-02")).toMatchObject({ start: 1, added: 0, visible: 0, fixed: 0, unchecked: 0, end: 1 });
    // Out of the image again, and still in the lock file for all anybody knows.
    const three = await build(3, { other: "1.0.0" });
    await night("2026-12-03");
    expect(await diff(two, three)).toEqual({ ...SAME, notChecked: 1 });
    expect(await flow("2026-12-03", "2026-12-03")).toMatchObject({ added: 0, fixed: 0, unchecked: 1, end: 0 });
    expect(await movement()).toMatchObject({ fixed: 0, introduced: 0 });
  });

  it("compares two checked builds as ever, also when only the lock file changed", async () => {
    const one = await build(1, { other: "1.0.0" }, { "in-source": "1.0.0" });
    await night("2026-12-01");
    const two = await build(2, { other: "1.0.0" }, { "really-new": "1.0.0" });
    await night("2026-12-02");
    expect(await diff(one, two)).toEqual({ ...SAME, added: ["really-new"], removed: ["in-source"] });
    expect(await movement()).toMatchObject({ fixed: 1, introduced: 1 });
    expect(await flow("2026-12-02", "2026-12-02")).toEqual({ start: 1, added: 1, visible: 0, fixed: 1, unchecked: 0, end: 1, paused: 0 });
  });

  it("does not compare source parts read from other lock files than before", async () => {
    const one = await build(1, {}, { "in-source": "1.0.0" });
    await night("2026-12-01");
    lab.gitlab.push(REPO, commit(2), { ...npmProject({ "in-source": "1.0.0" }), ...npmProject({ "really-new": "1.0.0" }, {}, "admin") });
    const two = await lab.build("example-web", { other: "1.0.0" }, { commit_sha: commit(2) });
    await lab.call("PUT", `${place(two)}/source/choice`, { paths: ["admin/package-lock.json"] });
    await lab.settled();
    await night("2026-12-02");
    expect(await diff(one, two)).toEqual({ ...SAME, added: ["other"], newlyVisible: ["really-new"], notChecked: 1 });
    expect(await movement()).toMatchObject({ fixed: 0, introduced: 0 });
    expect(await flow("2026-12-02", "2026-12-02")).toMatchObject({ added: 0, visible: 1, fixed: 0, unchecked: 1 });
  });

  it("keeps first-seen and target dates through a pause", async () => {
    await build(1, {}, { "in-source": "1.0.0" });
    await lab.db.execute(sql`UPDATE scan SET created_at = created_at - interval '40 days'`);
    await lab.db.execute(sql`UPDATE scan_component SET created_at = created_at - interval '40 days'`);
    await lab.db.execute(sql`UPDATE component_vulnerability SET first_seen_at = first_seen_at - interval '40 days'`);
    const list = async (b: Build) => (await lab.get(`${place(b)}/action-plan`));
    const one = { projectId: (await lab.one(sql`SELECT id FROM project`)).id, environmentId: lab.environmentId, scanId: "" };
    const before = JSON.stringify((await list(one)).items.map((i: any) => [i.title, i.startedAt ?? i.since, i.targetDate ?? i.dueOn]));
    await build(2, { other: "1.0.0" });
    const three = await build(3, { other: "2.0.0" }, { "in-source": "1.0.0" });
    const after = JSON.stringify((await list(three)).items.map((i: any) => [i.title, i.startedAt ?? i.since, i.targetDate ?? i.dueOn]));
    expect(after).toBe(before);
    expect(before).toContain("in-source");
    const urgency = await import("../../src/modules/vulnerabilities/project-urgency.js");
    const id = (await lab.one(sql`SELECT id FROM project_instance WHERE environment_id = ${lab.environmentId}::uuid`)).id;
    const counts = await urgency.urgencyCountsFor(lab.db, [id], { usedInAttacksDays: 7, criticalDays: 30, highDays: 60 } as never, new Map([[id, new Date(Date.now() - 86_400_000)]]));
    expect(counts.get(id)).toMatchObject({ late: 1, newSinceVisit: 0 });
  });

  it("rebuilds an empty history the way the nights would have recorded it", async () => {
    const image = { "in-image": "1.0.0" };
    const all = { "in-image": "1.0.0", "in-source": "1.0.0" };
    const steps = [undefined, all, undefined, all, undefined, { "in-image": "1.0.0" }];
    for (const [i, s] of steps.entries()) {
      const b = await build(i + 1, { ...image, [`filler-${i}`]: "1.0.0" }, s);
      await lab.db.execute(sql`UPDATE scan SET created_at = ${`2026-11-0${i + 1}T12:00:00Z`}::timestamptz WHERE id = ${b.scanId}::uuid`);
      await night(`2026-11-0${i + 1}`);
    }
    await lab.db.execute(sql`UPDATE project_instance SET last_scan_at = '2026-11-06T12:00:00Z'`);
    const spans = () => lab.all(sql`SELECT vulnerability_id, opened_on::text, closed_on::text, closed_reason, in_source, came_into_view, fixed_unseen_on::text FROM vuln_finding_span ORDER BY 1, 2`);
    const days = () => lab.all(sql`SELECT snapshot_on::text, critical, high, source_method FROM vuln_snapshot_day ORDER BY 1`);
    const recorded = [await spans(), await days()];
    expect(recorded[0]!.filter((s) => s.vulnerability_id === "CVE-0000-0002").map((s) => [s.opened_on.slice(8), s.closed_on.slice(8), s.closed_reason, s.fixed_unseen_on])).toEqual([
      ["02", "03", "not_checked", null], ["04", "05", "not_checked", "2026-11-06"],
    ]);
    await lab.db.execute(sql`TRUNCATE vuln_finding_span, vuln_snapshot_day`);
    await lab.app.ctx.vulnHistory.backfill("2026-11-06");
    expect([await spans(), await days()]).toEqual(recorded);
  });

  it("leaves the open count of an old build without its source findings, and says for how many projects", async () => {
    await build(1, {}, { "in-source": "1.0.0" });
    await build(2, { "in-image": "1.0.0" });
    const m = await movement();
    expect(m.report.sourceCoverage).toEqual({ checked: 0, notChecked: 1, checkedBefore: 1 });
    expect(m.report.progress.projects[0].vulnerabilities).toMatchObject({ openCritical: 0, openHigh: 1, fixed: 0 });
  });

  it("promotion: the environment whose build was not checked neither fixes nor introduces", async () => {
    const other = await lab.one(sql`INSERT INTO environment (name, stage_order) VALUES ('Second', 2) RETURNING id`);
    const checked = await build(1, { "in-image": "1.0.0" }, { "in-source": "1.0.0" });
    const plain = await lab.build("example-web", { "in-image": "1.0.0" }, { environment: other.id });
    const compare = async (from: string, to: string) => (await lab.get(`/projects/${checked.projectId}/deploy-diff?from=${from}&to=${to}`));
    const up = await compare(checked.environmentId, plain.environmentId);
    expect(up.packages).toMatchObject({ added: [], removed: [], newlyVisible: [{ name: "in-source" }], notChecked: 0 });
    expect(up.findings).toMatchObject({ fixed: [], introduced: [], unchanged: 1, newlyVisible: [{ vulnerabilityId: "CVE-0000-0002" }], notChecked: 0 });
    const back = await compare(plain.environmentId, checked.environmentId);
    expect(back.packages).toMatchObject({ added: [], removed: [], newlyVisible: [], notChecked: 1 });
    expect(back.findings).toMatchObject({ fixed: [], introduced: [], unchanged: 1, newlyVisible: [], notChecked: 1 });
    await lab.db.execute(sql`DELETE FROM environment WHERE id = ${other.id}::uuid`);
  });
});
