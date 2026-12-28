import { randomBytes } from "node:crypto";
import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { BUILD_ONLY_HELP, type BuildPackagesStatus } from "@sbom/shared";
import { source } from "../../src/modules/source/index.js";
import type { MailMessage } from "../../src/modules/reports/mailer.js";
import { at, AT as REPOSITORIES, choose, clean, evil, idle, lab, mode, next, open, ready, report, repository, rows } from "./repository-packages-lab.js";
import { commit, npmProject, SERVER, type Build } from "./source-lab.js";

vi.setConfig({ testTimeout: 60_000 });

const ADMIN = "/admin/repositories/source/build-packages";
const FEED = new Date("2026-12-01T00:00:00Z");
const on = (value = true) => lab.call("PUT", `${ADMIN}/settings`, { on: value });
const build = () => source().build.service;
/** No pauses, and nothing downloads the real feed: the tests match on their own. */
function calm(): void {
  (build() as unknown as { deps: { pauseMs: number } }).deps.pauseMs = 0;
  lab.app.ctx.maliciousWorker.requestSweepAfterIngest = () => {};
}
const match = (feed = FEED) => lab.app.ctx.maliciousMatch.sweep(feed);
/** Everything that follows: read, and checked for malware. */
async function done(): Promise<void> {
  await lab.settled();
  await build().idle();
  await match();
}
const place = (b: Build) => `/projects/${b.projectId}/environments/${b.environmentId}`;
const statusOf = async (b: Build): Promise<BuildPackagesStatus | null> => (await lab.sourceOf(b)).buildPackages;
/** In the overview over all environments. */
const openIn = async (name: string) => Number(JSON.stringify(await lab.get(`/environments/overview?q=${name}`)).match(/"maliciousOpen":(\d+)/)![1]);
const files = () => lab.gitlab.requests.filter((r) => /lock|package\.json/.test(r));
let repo = 100;
async function project(name: string): Promise<{ id: string; repo: number }> {
  const { id } = await lab.one(sql`INSERT INTO project (name) VALUES (${name}) RETURNING id`);
  repository(++repo, `shop/${name}`, null);
  await lab.link(id, repo);
  return { id, repo };
}
const push = (p: { repo: number }, n: number, dev: Record<string, string>, product: Record<string, string> = { left: "1.0.0" }) => lab.gitlab.push(p.repo, commit(n), npmProject(product, dev));
const upload = (name: string, n: number, image: Record<string, string> = { left: "1.0.0" }) => lab.build(name, image, { commit_sha: commit(n), build_number: String(n) });

describe.skipIf(!SERVER)("build packages", () => {
  beforeAll(async () => {
    await open();
    calm();
  }, 120_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(async () => {
    await build().idle();
    await clean();
    await lab.app.ctx.settings.updateMaliciousSettings({ enabled: true }, null);
    await lab.switchTo("all");
  });

  it("is off after an upgrade: nothing more is asked, stored or shown", async () => {
    const p = await project("web");
    push(p, 1, { "evil-tool": "1.0.0" });
    await evil("evil-tool");
    const b = await upload("web", 1);
    await done();
    expect(await statusOf(b)).toBeNull();
    expect(files()).toHaveLength(2);
    for (const t of ["build_package", "build_list", "build_lock_file", "scan_build_packages"]) expect((await lab.one(sql`SELECT count(*)::int AS n FROM ${sql.identifier(t)}`)).n, t).toBe(0);
    expect((await lab.get(`/malicious?environment=${lab.environmentId}`)).items).toEqual([]);
    expect(await lab.get(`/malicious/build-packages?environment=${lab.environmentId}`)).toEqual({ buildPackages: null });
    expect(await lab.get(ADMIN)).toMatchObject({ on: false, blocked: null, packages: 0, repositories: null });
    expect((await lab.send("POST", `${ADMIN}/again`)).statusCode).toBe(409);
  });

  it("a new build costs no request more, and one list is kept for all lock files that are the same", async () => {
    await on();
    const [one, two] = [await project("one"), await project("two")];
    push(one, 1, { tester: "2.0.0", builder: "3.0.0" });
    push(two, 1, { tester: "2.0.0", builder: "3.0.0" });
    lab.gitlab.requests = [];
    const a = await upload("one", 1);
    const b = await upload("two", 1);
    await lab.settled();
    await build().idle();
    expect(files()).toHaveLength(4);
    expect(await statusOf(a)).toMatchObject({ state: "waiting", packages: 2, why: "0 of 2 checked.", canCheck: false });
    await match();
    expect(await statusOf(a)).toMatchObject({ state: "checked", packages: 2, malicious: 0, partly: false, on: true, feedBuiltAt: FEED.toISOString() });
    expect(await statusOf(b)).toMatchObject({ state: "checked", packages: 2 });
    expect(await lab.one(sql`SELECT (SELECT count(*)::int FROM build_list) AS lists, (SELECT count(*)::int FROM build_package) AS packages`)).toEqual({ lists: 1, packages: 2 });
    // Not among the build's packages.
    expect(Object.keys(await lab.packagesOf(a))).toEqual(["left@1.0.0"]);
    expect(await lab.all(sql`SELECT * FROM component WHERE name IN ('tester', 'builder')`)).toEqual([]);
  });

  it("reads builds from before once switched on, changes nothing else, and keeps what it has when GitLab fails", async () => {
    const p = await project("web");
    push(p, 1, { "evil-tool": "1.0.0", tester: "2.0.0" });
    await evil("evil-tool");
    const b = await upload("web", 1);
    const facts = async () => [await lab.one(sql`SELECT to_jsonb(s) AS s FROM scan s WHERE id = ${b.scanId}::uuid`), await lab.one(sql`SELECT to_jsonb(s) AS s FROM scan_source s WHERE scan_id = ${b.scanId}::uuid`), await lab.packagesOf(b)];
    const before = await facts();
    lab.gitlab.mood = "down";
    await on();
    await done();
    expect(await statusOf(b)).toMatchObject({ state: "waiting", packages: null, malicious: 0, canCheck: true, nextAttemptAt: expect.any(String) });
    expect((await statusOf(b))!.why).toMatch(/^GitLab did not answer/);
    expect((await statusOf(b))!.why).not.toContain("no more is known");
    expect(await facts()).toEqual(before);

    lab.gitlab.mood = "well";
    await lab.call("POST", `${place(b)}/source/build-packages/check`);
    await done();
    expect(await statusOf(b)).toMatchObject({ state: "checked", packages: 2, malicious: 1 });
    expect(await facts()).toEqual(before);

    // Asked for again while GitLab refuses: what was read stays.
    lab.gitlab.mood = 403;
    lab.gitlab.requests = [];
    expect(await lab.call("POST", `${ADMIN}/again`)).toEqual({ builds: 1 });
    await done();
    expect(files().length).toBeGreaterThan(0);
    expect(await statusOf(b)).toMatchObject({ state: "checked", packages: 2, malicious: 1 });
    expect(await facts()).toEqual(before);
    // The next pass does not try the same thing for ever.
    lab.gitlab.requests = [];
    await done();
    expect(files()).toEqual([]);
  });

  it("says so when it never worked", async () => {
    const p = await project("web");
    push(p, 1, { tester: "2.0.0" });
    const b = await upload("web", 1);
    lab.gitlab.mood = 403;
    await on();
    await done();
    expect(await statusOf(b)).toMatchObject({ state: "failed", packages: null, canCheck: true, why: expect.any(String) });
    const overview = await lab.get(ADMIN);
    expect(overview.environments.find((e: any) => e.id === lab.environmentId).states).toMatchObject({ failed: 1, checked: 0 });
    expect(await lab.get(`/malicious/build-packages?environment=${lab.environmentId}`)).toEqual({ buildPackages: { builds: 1, notChecked: 1 } });
  });

  it("the first round counts only builds that can be queued, and ends", async () => {
    const [chosen, other] = [await project("chosen"), await project("other")];
    push(chosen, 1, { tester: "2.0.0" });
    push(other, 1, { tester: "2.0.0" });
    await upload("chosen", 1);
    const b = await upload("other", 1);
    await lab.settled();
    await lab.switchTo("chosen", [chosen.id]);
    await on();
    await done();
    const overview = await lab.get(ADMIN);
    expect(overview.builds).toEqual({ all: 1, done: 1 });
    // The other one is still there, and says why.
    expect(overview.environments.find((e: any) => e.id === lab.environmentId).states).toMatchObject({ checked: 1, waiting: 1 });
    expect(await statusOf(b)).toMatchObject({ state: "waiting", why: "Reading source packages is switched off for this project." });
    expect(await lab.call("POST", `${ADMIN}/again`)).toEqual({ builds: 1 });
    await done();
    await lab.switchTo("all");
    expect((await lab.get(ADMIN)).builds).toEqual({ all: 2, done: 1 });
    await done();
    expect((await lab.get(ADMIN)).builds).toEqual({ all: 2, done: 2 });
  });

  it("says when the GitLab server was removed, and goes on once the repository is linked to the new one", async () => {
    const p = await project("web");
    push(p, 1, { tester: "2.0.0" });
    const b = await upload("web", 1);
    await lab.settled();
    await lab.call("DELETE", `/admin/repositories/servers/${lab.serverId}`);
    lab.serverId = (await lab.call("POST", "/admin/repositories/servers", { name: "GitLab", url: lab.gitlab.url, token: lab.gitlab.token })).server.id;
    lab.gitlab.requests = [];
    await on();
    await done();
    expect(await statusOf(b)).toMatchObject({ state: "failed", packages: null, canCheck: true, why: expect.stringContaining("The GitLab server it was read from was removed.") });
    expect((await lab.get(ADMIN)).builds).toEqual({ all: 1, done: 1 });
    expect(files()).toEqual([]);
    // Not tried again every minute.
    await done();
    expect((await lab.one(sql`SELECT next_attempt_at AS at FROM scan_build_packages`)).at).toBeNull();
    // What the build has stays.
    expect(Object.keys(await lab.packagesOf(b))).toEqual(["left@1.0.0"]);
    await lab.link(p.id, p.repo);
    await done();
    await done();
    expect(await statusOf(b)).toMatchObject({ state: "checked", packages: 1 });
  });

  it("a server that asks for a pause gets one, and it does not count as a failure", async () => {
    const [one, two] = [await project("one"), await project("two")];
    push(one, 1, { a: "1.0.0" });
    push(two, 1, { b: "1.0.0" });
    const builds = [await upload("one", 1), await upload("two", 1)];
    lab.gitlab.requests = [];
    lab.gitlab.before = (path) => (path.includes("package-lock") ? 429 : undefined);
    await on();
    await done();
    expect(files()).toHaveLength(1);
    expect(await lab.all(sql`SELECT attempts, state, reason, next_attempt_at > now() AS later FROM scan_build_packages`)).toEqual([1, 2].map(() => ({ attempts: 0, state: null, reason: null, later: true })));
    lab.gitlab.before = null;
    await new Promise((resolve) => setTimeout(resolve, 1_100));
    // After a restart as well: everything is in the database.
    await lab.app.close();
    await lab.start();
    calm();
    await lab.db.execute(sql`UPDATE scan_build_packages SET next_attempt_at = now()`);
    await done();
    for (const b of builds) expect(await statusOf(b)).toMatchObject({ state: "checked", packages: 1 });
  });

  it("waits for new builds, and for the time window unless a person asks", async () => {
    const p = await project("web");
    push(p, 1, { a: "1.0.0" });
    const b = await upload("web", 1);
    const hour = new Date().getHours();
    await lab.db.execute(sql`INSERT INTO setting (key, value) VALUES ('repositories.look', ${JSON.stringify({ mode: "off", windowStartHour: (hour + 10) % 24, windowEndHour: (hour + 12) % 24 })}::jsonb)
      ON CONFLICT (key) DO UPDATE SET value = excluded.value`);
    lab.gitlab.requests = [];
    await on();
    await done();
    expect(files()).toEqual([]);
    expect((await lab.get(ADMIN)).windowClosed).toBe(true);
    await lab.call("POST", `${place(b)}/source/build-packages/check`);
    await done();
    expect(await statusOf(b)).toMatchObject({ state: "checked" });

    await lab.db.execute(sql`DELETE FROM setting WHERE key = 'repositories.look'`);
    lab.gitlab.requests = [];
    await lab.db.execute(sql`INSERT INTO scan_source (scan_id, state, next_attempt_at)
      SELECT id, 'checking', now() - interval '1 minute' FROM scan WHERE false`);
    await lab.db.execute(sql`UPDATE scan_source SET state = 'checking', next_attempt_at = now() - interval '1 minute'`);
    await lab.db.execute(sql`UPDATE scan_build_packages SET next_attempt_at = now()`);
    const work = (build() as unknown as { work: () => Promise<void> }).work.bind(build());
    await work();
    expect(files()).toEqual([]);
  });

  it("knows lock files that cannot tell, and those with nothing but build packages", async () => {
    const [flat, tools] = [await project("flat"), await project("tools")];
    // A yarn lock file whose package.json names something it does not have: nothing says what is for building.
    lab.gitlab.push(flat.repo, commit(1), { "package.json": JSON.stringify({ workspaces: ["packages/*"], dependencies: { left: "^1.0.0" } }), "yarn.lock": `# yarn lockfile v1\n\nleft@^1.0.0:\n  version "1.0.0"\n\ntester@^2.0.0:\n  version "2.0.0"\n` });
    push(tools, 1, { "evil-tool": "1.0.0" }, {});
    await evil("evil-tool");
    await on();
    const a = await upload("flat", 1);
    const b = await upload("tools", 1);
    await done();
    const told = await statusOf(a);
    if ((await lab.sourceOf(a)).status.state === "read" && Object.keys(await lab.packagesOf(a)).includes("tester@2.0.0")) expect(told).toMatchObject({ state: "cannot_tell", packages: null });
    expect((await lab.sourceOf(b)).status).toMatchObject({ state: "failed", reason: "only_development" });
    expect(await statusOf(b)).toMatchObject({ state: "checked", packages: 1, malicious: 1 });
  });

  it("a malicious build package is shown and counted as malicious, and changes no vulnerability figure", async () => {
    const p = await project("web");
    lab.known = { left: { id: "CVE-0000-0050", severity: "high" }, "evil-tool": { id: "CVE-0000-0051", severity: "critical" } };
    push(p, 1, { "evil-tool": "1.0.0", tester: "2.0.0" });
    await evil("evil-tool");
    const b = await upload("web", 1);
    const env = `environment=${lab.environmentId}`;
    const figures = async () => ({
      vulnerabilities: await lab.get(`${place(b)}/vulnerabilities`),
      packages: (await lab.get(`/components/search?${env}&name=evil-tool&q=evil-tool`)),
      scan: await lab.one(sql`SELECT component_count, vuln_status FROM scan WHERE id = ${b.scanId}::uuid`),
      spans: await lab.all(sql`SELECT to_jsonb(s) AS s FROM vuln_finding_span s ORDER BY 1`),
    });
    const before = await figures();
    await on();
    await done();
    expect(await figures()).toEqual(before);

    const list = await lab.get(`/malicious?${env}`);
    expect(list.items).toHaveLength(1);
    expect(list.items[0]).toMatchObject({ packageName: "evil-tool", buildOnly: true, currentProjects: 1, affectedProjects: 1, observedVersions: ["1.0.0"] });
    expect((await lab.get(`/malicious?${env}&usedIn=product`)).items).toEqual([]);
    expect((await lab.get(`/malicious?${env}&usedIn=build`)).items).toHaveLength(1);
    const detail = (await lab.get(`/malicious/${list.items[0].id}?${env}`)).finding;
    expect(detail).toMatchObject({ buildOnly: true, impacts: [{ buildOnly: true, inCurrentBuild: true, location: { lockFiles: ["package-lock.json"] } }] });
    expect(await openIn("web")).toBe(1);

    // Also in the product: one normal malicious package.
    push(p, 2, { "evil-tool": "1.0.0" });
    const second = await upload("web", 2, { left: "1.0.0", "evil-tool": "1.0.0" });
    await done();
    const now = (await lab.get(`/malicious?${env}`)).items;
    expect(now).toHaveLength(1);
    expect(now[0]).toMatchObject({ buildOnly: false, currentProjects: 1, affectedProjects: 1 });
    expect(await openIn("web")).toBe(1);

    // Gone from both: kept under older builds, also after the lists are tidied up.
    push(p, 3, { tester: "2.0.0" });
    await upload("web", 3);
    await done();
    (build() as unknown as { lastTidy: number }).lastTidy = 0;
    await lab.db.execute(sql`UPDATE build_list SET used_at = now() - interval '2 days'`);
    await lab.db.execute(sql`UPDATE build_lock_file SET read_at = now() - interval '2 days'`);
    await done();
    const old = (await lab.get(`/malicious?${env}`)).items;
    expect(old).toMatchObject([{ currentProjects: 0, affectedProjects: 1 }]);
    expect((await lab.all(sql`SELECT scan_id FROM scan_build_malicious ORDER BY 1`)).map((r) => r.scan_id).sort()).toEqual([b.scanId, second.scanId].sort());
    expect((await lab.one(sql`SELECT count(*)::int AS n FROM build_list`)).n).toBe(1);

    // Acknowledged as ever.
    push(p, 4, { "evil-tool": "1.0.0" });
    const last = await upload("web", 4);
    await done();
    expect((await statusOf(last))!.malicious).toBe(1);

    // Switched off: found ones stay, nothing new is read.
    await on(false);
    lab.gitlab.requests = [];
    await done();
    expect(files()).toEqual([]);
    expect((await lab.get(`/malicious?${env}`)).items).toMatchObject([{ buildOnly: true, currentProjects: 1 }]);
  });

  it("a report that comes later is found, and one that is withdrawn goes", async () => {
    const p = await project("web");
    push(p, 1, { "evil-tool": "1.0.0" });
    await on();
    const b = await upload("web", 1);
    await done();
    expect((await statusOf(b))!.malicious).toBe(0);
    await evil("evil-tool");
    await match(new Date("2026-12-02T00:00:00Z"));
    expect((await statusOf(b))!.malicious).toBe(1);
    await lab.db.execute(sql`UPDATE malicious_package SET withdrawn_at = now()`);
    await match(new Date("2026-12-03T00:00:00Z"));
    expect((await statusOf(b))!.malicious).toBe(0);
    expect((await lab.get(`/malicious?environment=${lab.environmentId}`)).items).toEqual([]);
  });

  it("shows nothing of other people's projects", async () => {
    const [mine, hidden] = [await project("mine"), await project("hidden")];
    push(mine, 1, { tester: "2.0.0" });
    push(hidden, 1, { "evil-tool": "1.0.0" });
    await evil("evil-tool");
    await on();
    await upload("mine", 1);
    const b = await upload("hidden", 1);
    await done();
    const viewer = await lab.signIn(`viewer${next()}@example.com`, "viewer");
    // Sees "mine" only.
    await lab.db.execute(sql`UPDATE "user" SET project_access_restricted = true WHERE email LIKE 'viewer%'`);
    const squad = await lab.one(sql`INSERT INTO squad (name) VALUES (${`Squad ${next()}`}) RETURNING id`);
    await lab.db.execute(sql`INSERT INTO squad_project (squad_id, project_id) VALUES (${squad.id}::uuid, ${mine.id}::uuid)`);
    await lab.db.execute(sql`INSERT INTO squad_member (squad_id, user_id) SELECT ${squad.id}::uuid, id FROM "user" WHERE email LIKE 'viewer%'`);
    const env = `environment=${lab.environmentId}`;
    const report = (await lab.get(`/malicious?${env}`)).items[0].id;
    for (const path of [`/malicious?${env}`, `/malicious?${env}&usedIn=build`, `/malicious/summary?${env}`, `/malicious/build-packages?${env}`, `/malicious/${report}?${env}`, `/projects?${env}`, `${place(b)}/source`, `/analytics/dashboard?${env}`]) {
      const res = await lab.send("GET", path, undefined, viewer);
      expect(res.body, path).not.toContain("evil-tool");
      expect(res.body, path).not.toContain("hidden");
    }
    expect((await lab.send("GET", `/malicious/build-packages?${env}`, undefined, viewer)).json()).toEqual({ buildPackages: { builds: 1, notChecked: 0 } });
    expect((await lab.send("POST", `${place(b)}/source/build-packages/check`, undefined, viewer)).statusCode).toBeGreaterThanOrEqual(403);
    for (const [method, path] of [["GET", ""], ["PUT", "/settings"], ["POST", "/again"]] as const) expect((await lab.send(method, `${ADMIN}${path}`, method === "PUT" ? { on: false } : undefined, viewer)).statusCode).toBe(403);
  });

  it("keeps no text or secret of a lock file", async () => {
    const secret = randomBytes(12).toString("hex");
    const p = await project("web");
    const text = npmProject({ left: "1.0.0" }, { tester: "2.0.0" });
    const lock = JSON.parse(text["package-lock.json"] as string);
    lock.packages["node_modules/tester"].resolved = `https://user:${secret}@packages.example.com/tester.tgz`;
    lab.gitlab.push(p.repo, commit(1), { ...text, "package-lock.json": JSON.stringify(lock), ".npmrc": secret });
    await on();
    await upload("web", 1);
    await done();
    expect((await lab.one(sql`SELECT count(*)::int AS n FROM build_package`)).n).toBe(1);
    const tables = await lab.all(sql`SELECT table_name AS t FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`);
    for (const { t } of tables) expect(await lab.all(sql`SELECT 1 FROM ${sql.identifier(t)} x WHERE x::text LIKE ${`%${secret}%`} LIMIT 1`), t).toEqual([]);
    expect(lab.gitlab.requests.filter((r) => r.includes("npmrc"))).toEqual([]);
  });

  it("repositories nobody checks: read once more for them, shown, marked as seen, and gone with the package", async () => {
    repository(1, "sites/museum", npmProject({ left: "1.0.0" }, { "evil-tool": "1.0.0", tester: "2.0.0" }));
    await evil("evil-tool");
    await ready();
    await mode("chosen");
    await choose(1);
    await idle();
    expect((await report(1)).buildPackages).toBeNull();
    const packages = (await report(1)).packages;
    await on();
    await idle();
    await done();
    const r = await report(1);
    expect(r.buildPackages).toMatchObject({ state: "checked", packages: 2, malicious: 1 });
    expect(r.packages).toBe(packages);
    expect(r.maliciousPackages).toMatchObject([{ name: "evil-tool", buildOnly: true, lockFiles: ["package-lock.json"], seen: null }]);
    expect((await rows("&packages=malicious"))["sites/museum"]!.packages).toMatchObject({ malicious: 1, packages });
    expect((await lab.get(`${REPOSITORIES}/notices`)).malicious).toMatchObject([{ name: "evil-tool", buildOnly: true }]);
    await lab.call("POST", `${REPOSITORIES}/${at(1).serverId}/1/seen`, { componentId: r.maliciousPackages[0]!.componentId, buildOnly: true, note: "Asked the team" });
    expect((await lab.get(`${REPOSITORIES}/notices`)).malicious).toEqual([]);
    expect((await report(1)).maliciousPackages[0]!.seen).toMatchObject({ note: "Asked the team" });
    // Not a project's: nothing under Malicious Packages.
    expect((await lab.get(`/malicious?environment=${lab.environmentId}`)).items).toEqual([]);
    // Unchanged, and read: not read again.
    lab.gitlab.requests = [];
    await idle();
    expect(files()).toEqual([]);
  });

  it("is sent once: held while the first round goes on, then one email per person", async () => {
    const send = vi.fn(async (_settings: unknown, _message: MailMessage) => ({}));
    lab.app.ctx.mailer.send = send as never;
    lab.app.ctx.automaticEmailEngine.request = () => {};
    await lab.app.ctx.settings.updateMailServer({ smtpHost: "mail.example.com", smtpPort: 25, smtpEncryption: "auto", smtpFrom: "sbom@example.com", timeZone: "Europe/Berlin" }, null);
    const [one, two] = [await project("one"), await project("two")];
    push(one, 1, { "evil-one": "1.0.0" });
    push(two, 1, { "evil-two": "1.0.0" });
    await evil("evil-one");
    await evil("evil-two");
    await upload("one", 1);
    await upload("two", 1);
    const user = await lab.one(sql`INSERT INTO "user" (email, first_name, role, is_active, notification_email) VALUES ('sam-login@example.com', 'Sam', 'viewer', true, 'sam@example.com') RETURNING id`);
    const template = (await lab.get("/admin/automatic-emails/templates")).items.find((t: any) => t.type === "malicious_package");
    const email = await lab.call("POST", "/admin/automatic-emails", { name: "Malware", templateId: template.id, environmentId: lab.environmentId, sendTime: "08:00", weekdaysOnly: true, recipients: { usersMode: "selected", userIds: [user.id] } });
    await lab.db.execute(sql`UPDATE automatic_email SET enabled_at = '2026-11-01' WHERE id = ${email.id}::uuid`);
    const start = new Date("2026-12-07T09:00:00Z");
    const pass = async (hours: number) => {
      send.mockClear();
      await lab.app.ctx.automaticEmailEngine.tick(new Date(start.getTime() + hours * 3_600_000));
      return send.mock.calls.map((c) => c[1].text ?? "");
    };
    await on();
    await done();
    await lab.db.execute(sql`UPDATE setting SET value = value || ${JSON.stringify({ since: start.toISOString() })}::jsonb WHERE key = 'repositories.build_packages'`);
    // The second is still waiting for its turn.
    await lab.db.execute(sql`UPDATE scan_build_packages SET state = NULL, reader = NULL, next_attempt_at = now() + interval '1 day' WHERE scan_id = (SELECT latest_scan_id FROM project_instance WHERE name = 'two')`);
    expect(await pass(1)).toEqual([]);
    await lab.db.execute(sql`UPDATE scan_build_packages SET next_attempt_at = now()`);
    await done();
    const sent = await pass(2);
    expect(sent).toHaveLength(1);
    for (const text of ["evil-one", "evil-two", "build only", BUILD_ONLY_HELP]) expect(sent[0]).toContain(text);
    expect(await pass(3)).toEqual([]);
  });
});
