import { randomBytes } from "node:crypto";
import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { look } from "../../src/modules/repositories/look/index.js";
import { AT, at, checked, choose, clean, evil, idle, lab, listed, mode, next, noPause, open, php, push, ready, report, repository, round, rows } from "./repository-packages-lab.js";
import { npmProject, SERVER } from "./source-lab.js";

vi.setConfig({ testTimeout: 60_000 });

/** Packages of repositories no project checks: choosing, reading, showing and letting go. */
describe.skipIf(!SERVER)("packages of repositories no project checks", () => {
  beforeAll(open, 120_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(clean);

  it("is off after an upgrade: the look reads no lock file, and nothing can be chosen", async () => {
    repository(1, "sites/museum", php({ "twig/twig": "v2.12.0" }));
    await ready();
    expect(await lab.get(AT)).toMatchObject({ settings: { mode: "off" }, on: false, packages: 0, repositories: 0 });
    expect(lab.gitlab.requests.filter((r) => r.includes("lock"))).toEqual([]);
    expect((await lab.send("POST", `${AT}/choose`, { action: "read", items: [at(1)] })).statusCode).toBe(409);
    expect((await rows())["sites/museum"]!.packages).toBeNull();
    expect(await lab.all(sql`SELECT * FROM component`)).toEqual([]);
  });

  it("needs the look at repositories", async () => {
    expect((await lab.send("PUT", `${AT}/settings`, { mode: "chosen" })).statusCode).toBe(409);
  });

  it("reads chosen repositories: npm and PHP, per lock file, without development packages", async () => {
    repository(1, "sites/museum", { ...php({ "guzzlehttp/guzzle": "6.5.0", "twig/twig": "v2.12.0", "example/main": "dev-main" }, { "phpunit/phpunit": "9.6.0" }), ...npmProject({ left: "1.0.0" }, { tester: "2.0.0" }, "web") });
    repository(2, "sites/other", php({ "a/b": "1.0.0" }));
    repository(3, "events/fair", { "composer.json": "{}" });
    repository(4, "mobile/app", { "Podfile.lock": "x" });
    repository(5, "tools/half", { ...npmProject({ left: "1.0.0" }), "x/package.json": "{}", "x/pnpm-lock.yaml": "lockfileVersion: '99.0'\n", "composer.json": "{}" });
    repository(6, "tools/broken", { "package.json": "{}", "package-lock.json": "{" });
    repository(7, "tools/empty", null);
    lab.known = { "guzzlehttp/guzzle": { id: "CVE-0000-0001", severity: "high", fix: "6.5.8" }, "twig/twig": { id: "CVE-0000-0002", severity: "critical", fix: "v2.16.1" } };
    await ready();
    await mode("chosen");
    expect(await choose(1, 3, 4, 5, 6, 7)).toEqual({ changed: 6, refused: [] });
    expect((await rows())["sites/museum"]!.packages).toMatchObject({ reading: true });
    await checked();
    const all = await rows();
    expect(all["sites/museum"]!.packages).toMatchObject({ reading: true, state: "read", packages: 3, critical: 1, high: 1, malicious: 0, notChecked: 0, maliciousNotChecked: 0, end: null });
    expect(all["sites/other"]!.packages).toBeNull();
    expect(["events/fair", "mobile/app", "tools/half", "tools/broken", "tools/empty"].map((p) => all[p]!.packages!.state)).toEqual(["no_lock_file", "none", "incomplete", "not_read", "none"]);
    expect(await listed(1)).toEqual(["guzzlehttp/guzzle@6.5.0", "left@1.0.0", "twig/twig@v2.12.0"]);
    const museum = await report(1);
    expect(museum.lockFiles).toEqual([
      { path: "composer.lock", manager: "composer", problem: null, failed: false, packages: 2, mayIncludeDev: false, leftOut: { development: 1, own: 0, local: 0, noVersion: 1 } },
      { path: "web/package-lock.json", manager: "npm", problem: null, failed: false, packages: 1, mayIncludeDev: false, leftOut: { development: 1, own: 0, local: 0, noVersion: 0 } },
    ]);
    const half = await report(5);
    expect(half.why).toHaveLength(2);
    expect(half.lockFiles.map((f) => [f.path, f.failed])).toEqual([["package-lock.json", false], ["x/pnpm-lock.yaml", true]]);
    expect(await lab.get(`${AT}/notices`)).toEqual({ malicious: [], unreadable: 2 });
    expect(Object.keys(await rows("&packages=vulnerable"))).toEqual(["sites/museum"]);
    expect(Object.keys(await rows("&packages=no_lock_file"))).toEqual(["events/fair"]);
    expect(Object.keys(await rows("&packages=not_read")).sort()).toEqual(["tools/broken", "tools/half"]);
    expect(Object.keys(await rows("&packages=not_chosen"))).toEqual(["sites/other"]);

    // The same table as a project's: rows and findings agree.
    const table = (await lab.get(`${AT}/${lab.serverId}/1/vulnerabilities/by-package?scope=app`)).report;
    expect(table.sections[0].rows.items.map((r: any) => [r.name, r.findings, r.target.version])).toEqual([["twig/twig", 1, "2.16.1"], ["guzzlehttp/guzzle", 1, "6.5.8"]]);
    const flat = await lab.get(`${AT}/${lab.serverId}/1/vulnerabilities`);
    expect(flat.items.map((f: any) => [f.vulnerabilityId, f.location.sourcePaths ?? f.sourcePaths ?? null, f.suppressed])).toHaveLength(2);

    // Nothing changed: the next round asks for no lock file.
    lab.gitlab.requests = [];
    await round();
    expect(lab.gitlab.requests.filter((r) => /tree|files/.test(r) && r.startsWith("/projects/1/"))).toEqual([]);
    // A new commit: read again, and what is gone from the file is gone here.
    push(1, php({ "twig/twig": "v3.0.0" }));
    await round();
    expect(await listed(1)).toEqual(["twig/twig@v3.0.0"]);
    // Asked for by a person: read again without a new commit.
    lab.gitlab.requests = [];
    await lab.call("POST", `${AT}/${lab.serverId}/1/again`, {});
    await idle();
    expect(lab.gitlab.requests.filter((r) => r.includes("composer.lock"))).toHaveLength(1);
  });

  it("a build that brings such a package is treated as if no repository ever had it", async () => {
    repository(2, "sites/museum", npmProject({ late: "1.0.0" }));
    lab.known = { late: { id: "CVE-0000-0020", severity: "high" } };
    await ready();
    await mode("chosen");
    await choose(2);
    await checked();
    await lab.db.execute(sql`UPDATE component_vulnerability SET first_matched_at = now() - interval '90 days'`).catch(() => undefined);
    await evil("late");
    await lab.db.execute(sql`UPDATE component SET mal_scanned_at = NULL, mal_feed_built_at = NULL`);
    await lab.app.ctx.maliciousMatch.sweep(new Date("2026-12-01T00:00:00Z"));
    expect((await report(2)).maliciousPackages).toHaveLength(1);
    await lab.db.execute(sql`UPDATE component_malicious SET matched_at = now() - interval '90 days'`);

    const build = await lab.build("late-shop", { late: "1.0.0" });
    await checked();
    expect(await lab.all(sql`SELECT * FROM repository_component`)).toEqual([]);
    expect(Number((await lab.one(sql`SELECT count(*) AS n FROM component_malicious WHERE matched_at < now() - interval '1 day'`)).n)).toBe(0);
    const found = await lab.get(`/projects/${build.projectId}/environments/${build.environmentId}/vulnerabilities`);
    expect(found.breakdown.notChecked).toBe(0);
    expect((await lab.one(sql`SELECT vuln_status FROM scan WHERE id = ${build.scanId}::uuid`)).vuln_status).toBe("scanned");
    // The repository still shows it.
    expect(await listed(2)).toEqual(["late@1.0.0"]);
    expect((await lab.get(AT)).onlyInRepositories).toBe(0);
  });

  it("new builds are checked before repositories, and what nobody has any more is not checked again", async () => {
    repository(2, "sites/museum", npmProject({ first: "1.0.0", second: "1.0.0" }));
    await ready();
    await mode("chosen");
    await choose(2);
    await idle();
    await lab.app.ctx.sweep.sweepNew("test");
    expect((await report(2)).notChecked).toBe(2);
    expect((await lab.get("/vuln-status")).coverage?.pending ?? 0).toBe(0);
    await checked();
    expect((await report(2)).notChecked).toBe(0);

    push(2, npmProject({ first: "1.0.0" }));
    await round();
    await checked();
    const left = await lab.one(sql`SELECT vuln_scanned_at, mal_scanned_at FROM component WHERE name = 'second'`);
    expect(left).toEqual({ vuln_scanned_at: null, mal_scanned_at: null });
    expect(await lab.get(AT)).toMatchObject({ onlyInRepositories: 1, checked: 1, packages: 1 });
  });

  it("takes every repository with no sign of a check, and leaves out linked, probable and stopped ones", async () => {
    const { id } = await lab.one(sql`INSERT INTO project (name) VALUES ('checkout') RETURNING id`);
    repository(1, "shop/checkout", npmProject({ a: "1.0.0" }));
    repository(2, "sites/one", npmProject({ b: "1.0.0" }));
    repository(3, "sites/two", npmProject({ c: "1.0.0" }));
    await lab.link(id, 1);
    await ready();
    expect(await lab.call("PUT", `${AT}/settings`, { mode: "all" })).toMatchObject({ repositories: 2, canChoose: 0 });
    await idle();
    expect(await listed(2)).toEqual(["b@1.0.0"]);
    expect((await rows())["shop/checkout"]!.packages).toBeNull();
    expect(await choose(1)).toEqual({ changed: 0, refused: ["shop/checkout"] });

    // Stopped by a person: the setting does not take it again.
    await lab.call("POST", `${AT}/choose`, { action: "stop", items: [at(3)] });
    await round();
    expect((await rows())["sites/two"]!.packages).toMatchObject({ reading: false, packages: 1, end: { why: "stopped" } });
    // Linked: not read any more, and the result goes after 30 days.
    await lab.link(id, 2);
    await look().packages.tidy(new Date(), true);
    lab.gitlab.requests = [];
    push(2, npmProject({ z: "1.0.0" }));
    await round();
    expect(lab.gitlab.requests.filter((r) => r.includes("package-lock"))).toEqual([]);
    const linked = (await rows())["sites/one"]!.packages!;
    expect(linked).toMatchObject({ reading: false, packages: 1, end: { why: "linked" } });
    expect(Math.round((Date.parse(linked.end!.removedOn) - Date.now()) / 86_400_000)).toBe(30);
    await lab.db.execute(sql`UPDATE repository_packages SET ended_at = now() - interval '31 days' WHERE ended_at IS NOT NULL`);
    await look().packages.tidy(new Date(), true);
    expect((await rows())["sites/one"]!.packages).toBeNull();
    expect(await lab.all(sql`SELECT repo_id::int AS id, choice FROM repository_packages ORDER BY 1`)).toEqual([{ id: 3, choice: "stopped" }]);
    expect(await lab.all(sql`SELECT * FROM repository_package`)).toEqual([]);
  });

  it("switched off: nothing is read, and what was found stays and is still checked", async () => {
    repository(2, "sites/one", npmProject({ b: "1.0.0" }));
    await ready();
    await mode("chosen");
    await choose(2);
    await checked();
    await mode("off");
    push(2, npmProject({ c: "1.0.0" }));
    lab.gitlab.requests = [];
    await round();
    expect(lab.gitlab.requests.filter((r) => r.includes("package-lock"))).toEqual([]);
    lab.known = { b: { id: "CVE-0000-0030", severity: "critical" } };
    await lab.db.execute(sql`UPDATE component SET vuln_db_built_at = '2026-01-01'`);
    await checked();
    expect(await report(2)).toMatchObject({ on: false, state: "read", packages: 1, critical: 1 });
  });

  it("a malicious package needs somebody until it is seen or gone", async () => {
    repository(2, "sites/one", npmProject({ "evil-log": "1.4.2" }));
    await evil("evil-log");
    await ready();
    await mode("chosen");
    await choose(2);
    await checked();
    const notices = await lab.get(`${AT}/notices`);
    expect(notices.malicious).toMatchObject([{ repoId: 2, path: "sites/one", name: "evil-log", version: "1.4.2" }]);
    const [found] = (await report(2)).maliciousPackages;
    await lab.call("POST", `${AT}/${lab.serverId}/2/seen`, { componentId: found!.componentId, note: "Told the team" });
    expect((await lab.get(`${AT}/notices`)).malicious).toEqual([]);
    expect((await report(2)).maliciousPackages[0]!.seen).toMatchObject({ by: "admin@example.com", note: "Told the team" });
    expect((await lab.send("POST", `${AT}/${lab.serverId}/2/seen`, { componentId: 1 })).statusCode).toBe(404);
  });

  it("downloads only lock files and manifests, and keeps no text, address or secret of them", async () => {
    const planted = randomBytes(12).toString("hex");
    repository(2, "sites/leaky", {
      ...Object.fromEntries(Object.entries({ ...npmProject({ left: "1.0.0" }), ...php({ "a/b": "1.0.0" }) }).map(([f, text]) => [f, String(text).replaceAll("hidden", planted)])),
      ".env": planted, ".npmrc": planted, "auth.json": planted, "web/yarn.lock": { link: "../../etc/passwd" }, "web/package.json": "{}",
      "bad/package.json": "{}", "bad/package-lock.json": `{"${planted}`,
    });
    await ready();
    await mode("chosen");
    await choose(2);
    await checked();
    const files = lab.gitlab.requests.filter((r) => r.includes("/files/")).map((r) => r.replace(/.*\/files\/(.*)\/raw$/, "$1"));
    expect([...new Set(files)].sort()).toEqual(["bad/package-lock.json", "bad/package.json", "composer.json", "composer.lock", "package-lock.json", "package.json"]);
    const tables = await lab.all(sql`SELECT table_name AS t FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`);
    for (const { t } of tables) {
      const hit = await lab.one(sql`SELECT count(*) AS n FROM ${sql.identifier(t)} x WHERE x::text LIKE ${`%${planted}%`}`);
      expect(Number(hit.n), t).toBe(0);
    }
    expect(JSON.stringify([await report(2), await rows()])).not.toContain(planted);
  });

  it("a person who is no administrator sees no trace", async () => {
    repository(2, "sites/secret-site", npmProject({ "evil-log": "1.4.2" }));
    lab.known = { "evil-log": { id: "CVE-0000-0040", severity: "critical" } };
    await evil("evil-log");
    await lab.build("web-shop", { other: "1.0.0" });
    await ready();
    await mode("chosen");
    await choose(2);
    await checked();
    const viewer = await lab.signIn(`viewer${next()}@example.com`, "viewer");
    for (const path of ["", "/notices", `/${lab.serverId}/2`, `/${lab.serverId}/2/list`, `/${lab.serverId}/2/vulnerabilities`, `/${lab.serverId}/2/vulnerabilities/by-package`]) {
      expect((await lab.send("GET", `${AT}${path}`, undefined, viewer)).statusCode, path).toBe(403);
    }
    expect((await lab.send("POST", `${AT}/choose`, { action: "read", items: [at(2)] }, viewer)).statusCode).toBe(403);
    expect((await lab.send("GET", `/vulnerabilities/CVE-0000-0040?environment=${lab.environmentId}`, undefined, viewer)).statusCode).toBe(404);
  });

  it("goes on after a pause and a restart, and a new build's source goes first", async () => {
    for (let id = 1; id <= 6; id++) repository(id, `sites/s${id}`, npmProject({ [`p${id}`]: "1.0.0" }));
    await ready();
    await mode("chosen");
    let files = 0;
    lab.gitlab.before = (path) => (path.includes("package-lock") && ++files === 3 ? 429 : undefined);
    await choose(1, 2, 3, 4, 5, 6);
    await idle();
    expect(Number((await lab.one(sql`SELECT count(*) AS n FROM repository_packages WHERE state = 'read'`)).n)).toBe(2);
    expect((await lab.get("/admin/repositories/look")).rounds[0].problem).toBe("rate_limited");
    lab.gitlab.before = null;
    await lab.app.close();
    await lab.start();
    noPause();
    await lab.db.execute(sql`UPDATE repository_round SET paused_until = NULL`);
    await new Promise((resolve) => setTimeout(resolve, 1_100));
    await look().rounds.tick();
    await idle();
    expect(Number((await lab.one(sql`SELECT count(*) AS n FROM repository_packages WHERE state = 'read'`)).n)).toBe(6);
  });
});
