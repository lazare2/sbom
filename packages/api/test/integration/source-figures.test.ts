import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { MailMessage } from "../../src/modules/reports/mailer.js";
import { commit, Lab, npmProject, SERVER, type Build } from "./source-lab.js";

vi.setConfig({ testTimeout: 60_000 });

/** Source packages in emails, exports, searches, totals and merged projects. */
const lab = new Lab();
const MONDAY = new Date("2026-12-21T07:00:00Z");
const hours = (n: number) => new Date(MONDAY.getTime() + n * 3_600_000);
let repo = 100;

/** A project with a linked repository of its own. */
async function project(name: string): Promise<{ id: string; repo: number }> {
  const { id } = await lab.one(sql`INSERT INTO project (name) VALUES (${name}) RETURNING id`);
  lab.gitlab.repository(++repo, `example/${name}`);
  await lab.link(id, repo);
  return { id, repo };
}
async function checked(name: string, on: { repo: number }, image: Record<string, string>, source: Record<string, string>, n = on.repo): Promise<Build> {
  lab.gitlab.push(on.repo, commit(n), npmProject(source));
  return lab.build(name, image, { commit_sha: commit(n), build_number: String(n) });
}

describe.skipIf(!SERVER)("source packages in figures, exports and emails", () => {
  const send = vi.fn(async (_settings: unknown, _message: MailMessage) => ({}));
  beforeAll(async () => {
    await lab.open();
    lab.app.ctx.mailer.send = send as never;
    lab.app.ctx.automaticEmailEngine.request = () => {};
    await lab.app.ctx.settings.updateMailServer(
      { smtpHost: "mail.example.com", smtpPort: 25, smtpEncryption: "auto", smtpFrom: "sbom@example.com", timeZone: "Europe/Berlin" }, null);
  }, 60_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(async () => {
    await lab.clean();
    await lab.db.execute(sql`DELETE FROM automatic_email`);
    await lab.db.execute(sql`DELETE FROM automatic_email_message`);
    send.mockClear();
    lab.known = {
      "kev-image": { id: "CVE-0000-0010", severity: "critical", kev: true },
      "kev-one": { id: "CVE-0000-0011", severity: "critical", kev: true },
      "kev-two": { id: "CVE-0000-0012", severity: "high", kev: true },
      flawed: { id: "CVE-0000-0013", severity: "high", fix: "2.0.0" },
    };
    await lab.switchTo("all");
  });

  async function kevAlert(): Promise<void> {
    const user = await lab.one(sql`
      INSERT INTO "user" (email, first_name, role, is_active, notification_email) VALUES ('kim-login@example.com', 'Kim', 'viewer', true, 'kim@example.com')
      ON CONFLICT DO NOTHING RETURNING id`) ?? await lab.one(sql`SELECT id FROM "user" WHERE email = 'kim-login@example.com'`);
    const template = (await lab.get("/admin/automatic-emails/templates")).items.find((t: any) => t.type === "exploited_vulnerability");
    const email = await lab.call("POST", "/admin/automatic-emails", {
      name: "KEV", templateId: template.id, environmentId: lab.environmentId, sendTime: "08:00", weekdaysOnly: true, recipients: { usersMode: "selected", userIds: [user.id] },
    });
    await lab.db.execute(sql`UPDATE automatic_email SET enabled_at = '2026-11-01' WHERE id = ${email.id}::uuid`);
  }
  /** What a pass at this time sends. */
  async function pass(at: Date): Promise<string[]> {
    send.mockClear();
    await lab.app.ctx.automaticEmailEngine.tick(at);
    return send.mock.calls.map((c) => c[1].text ?? "");
  }
  /** Reads finish now; the passes run in December. */
  const readAt = (at: Date) => lab.db.execute(sql`UPDATE scan_source SET finished_at = ${at.toISOString()}::timestamptz WHERE method IS NOT NULL`);

  it("holds a KEV alert of the first round only for source findings, then sends one email per person", async () => {
    const [one, two, late] = [await project("one"), await project("two"), await project("late")];
    await kevAlert();
    await checked("one", one, { "kev-image": "1.0.0" }, { "kev-one": "1.0.0" });
    // Another project cannot be read yet: the round is not over.
    lab.gitlab.mood = "down";
    await lab.build("late", { plain: "1.0.0" }, { commit_sha: commit(late.repo) });
    await readAt(MONDAY);
    const first = await pass(hours(0));
    expect(first).toHaveLength(1);
    expect(first[0]).toContain("CVE-0000-0010");
    expect(first[0]).not.toContain("CVE-0000-0011");

    lab.gitlab.mood = "well";
    await checked("two", two, { plain: "1.0.0" }, { "kev-two": "1.0.0" });
    await readAt(MONDAY);
    expect(await pass(hours(1))).toEqual([]);

    // Over: everything found together, once.
    lab.gitlab.push(late.repo, commit(late.repo), npmProject({ plain: "1.0.0" }));
    await lab.db.execute(sql`UPDATE scan_source SET next_attempt_at = now() WHERE state = 'checking'`);
    await lab.settled();
    await readAt(MONDAY);
    const grouped = await pass(hours(2));
    expect(grouped).toHaveLength(1);
    expect(grouped[0]).toMatch(/CVE-0000-0011[\s\S]*CVE-0000-0012|CVE-0000-0012[\s\S]*CVE-0000-0011/);
    expect(await pass(hours(3))).toEqual([]);
  });

  it("holds for a day at most, also while a project keeps failing", async () => {
    const [one, late] = [await project("one"), await project("late")];
    await kevAlert();
    await checked("one", one, {}, { "kev-one": "1.0.0" });
    lab.gitlab.mood = 500;
    await lab.build("late", {}, { commit_sha: commit(late.repo) });
    await readAt(MONDAY);
    expect(await pass(hours(23))).toEqual([]);
    const sent = await pass(hours(25));
    expect(sent).toHaveLength(1);
    expect(sent[0]).toContain("CVE-0000-0011");
  });

  it("does not announce a KEV finding again after a build whose source was not checked", async () => {
    const one = await project("one");
    await kevAlert();
    await checked("one", one, {}, { "kev-one": "1.0.0" }, 1);
    expect(await pass(hours(0))).toHaveLength(1);
    await lab.build("one", {});
    expect(await pass(hours(1))).toEqual([]);
    await checked("one", one, {}, { "kev-one": "1.0.0" }, 2);
    expect(await pass(hours(2))).toEqual([]);
  });

  it("exports say where a package was seen, and the uploaded SBOM stays as it was", async () => {
    const one = await project("one");
    const b = await checked("one", one, { both: "1.0.0", "only-image": "1.0.0" }, { both: "1.0.0", "only-source": "1.0.0" });
    const raw = async (address: string) => (await lab.send("GET", address)).body;
    const cdx = JSON.parse(await raw(`/exports/scans/${b.scanId}?format=cyclonedx`));
    const of = (name: string) => Object.fromEntries((cdx.components.find((c: any) => c.name === name).properties ?? []).map((p: any) => [p.name, p.value]));
    expect(of("only-source")).toMatchObject({ "sbom:seen-in": "source", "sbom:lock-file": "package-lock.json" });
    expect(of("both")["sbom:seen-in"]).toBe("image, source");
    // As in every export before: seen in the image unless it says otherwise.
    expect(of("only-image")["sbom:seen-in"]).toBeUndefined();
    expect(JSON.stringify(cdx)).toContain("Source: 2 packages from package-lock.json");
    const spdx = await raw(`/exports/scans/${b.scanId}?format=spdx`);
    expect(spdx).toContain("Seen in: ");
    expect(await raw(`/scans/${b.scanId}/raw`)).not.toContain("only-source");
  });

  it("findings, searches and recommendations carry source packages, marked", async () => {
    const one = await project("one");
    const b = await checked("one", one, { plain: "1.0.0" }, { flawed: "1.0.0" });
    const findings = await lab.get(`/scans/${b.scanId}/vulnerabilities`);
    const list = findings.items ?? findings.findings ?? findings.vulnerabilities;
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ componentName: "flawed", location: { origin: "application", seenIn: "source", lockFiles: ["package-lock.json"] } });
    const hits = await lab.get(`/components/search?name=flawed&match=exact&environments=${lab.environmentId}`);
    expect(hits.items[0]).toMatchObject({ seenIn: "source", sourceNotChecked: false });
    const advice = await lab.get(`/packages/recommendation?environment=${lab.environmentId}&ecosystem=npm&name=flawed`);
    expect(advice.recommendedVersion).toBe("2.0.0");
    await lab.build("one", { plain: "1.0.0" });
    const later = await lab.get(`/components/search?name=flawed&match=exact&scope=all&environments=${lab.environmentId}`);
    expect(later.items.every((i: any) => i.sourceNotChecked === true)).toBe(true);
  });

  it("totals say for how many projects the source was checked, and nothing while it was for none", async () => {
    const one = await project("one");
    const plain = await lab.build("plain", { flawed: "1.0.0" });
    const group = await lab.call("POST", "/admin/groups", { name: `Everything ${repo}`, projectIds: [one.id, plain.projectId] });
    const read = async () => [
      (await lab.get(`/dashboard/vulnerabilities?environment=${lab.environmentId}`)).vulnerabilities.sourceCoverage ?? null,
      (await lab.get(`/inventory/report?environment=${lab.environmentId}`)).sourceCoverage ?? null,
      (await lab.get(`/analytics/report?environment=${lab.environmentId}&periodDays=30`)).sourceCoverage ?? null,
      (await lab.get(`/groups/${group.group.id}?environment=${lab.environmentId}`)).group.sourceCoverage ?? null,
    ];
    expect(await read()).toEqual([null, null, null, null]);
    await checked("one", one, {}, { flawed: "1.0.0" });
    const said = { checked: 1, notChecked: 1, checkedBefore: 0 };
    expect(await read()).toEqual([said, said, said, said]);
  });

  it("a merged project keeps the choice of lock file and its place among the chosen projects", async () => {
    const one = await project("one");
    lab.gitlab.push(one.repo, commit(1), { ...npmProject({ a: "1.0.0" }, {}, "web"), ...npmProject({ b: "1.0.0" }, {}, "tools") });
    const b = await lab.build("one", {}, { commit_sha: commit(1) });
    await lab.call("PUT", `/projects/${b.projectId}/environments/${b.environmentId}/source/choice`, { paths: ["web/package-lock.json"] });
    await lab.switchTo("chosen", [b.projectId]);
    const target = await lab.build("other", {});
    await lab.call("POST", `/admin/projects/${target.projectId}/confirm`, {});
    await lab.call("POST", `/admin/projects/${b.projectId}/merge`, { targetProjectId: target.projectId, always: true });
    expect(await lab.all(sql`SELECT project_id FROM source_choice`)).toEqual([{ project_id: target.projectId }]);
    expect(await lab.all(sql`SELECT project_id FROM source_project`)).toEqual([{ project_id: target.projectId }]);
  });
});
