import { randomBytes } from "node:crypto";
import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { RepositoryListRow, RepositoryLookStatus } from "@sbom/shared";
import { resetGitlabPoliteness } from "../../src/modules/repositories/gitlab-client.js";
import { look } from "../../src/modules/repositories/look/index.js";
import { commit, Lab, SERVER, type Files } from "./source-lab.js";

const lab = new Lab();
const AT = "/admin/repositories/look";
let serial = 0;

/** A repository with these files at its newest commit. */
function repository(id: number, path: string, files: Files | null = {}, more: object = {}): void {
  lab.gitlab.repositories.set(id, { path, commits: new Map(files ? [[commit(1000 + ++serial), files]] : []), ...more });
}
const push = (id: number, files: Files, activity: string) => {
  const repo = lab.gitlab.repositories.get(id)!;
  repo.commits.set(commit(1000 + ++serial), files);
  repo.activity = activity;
};
const settings = (more: object = {}) => lab.call("PUT", `${AT}/settings`, { mode: "all", ...more });
async function round(): Promise<void> {
  await lab.call("POST", `${AT}/run`, {});
  await look().rounds.idle();
}
const status = (): Promise<RepositoryLookStatus> => lab.get(AT);
const list = async (query = ""): Promise<Record<string, RepositoryListRow>> => {
  const { items } = await lab.get(`${AT}/list?pageSize=200${query}`);
  return Object.fromEntries(items.map((r: RepositoryListRow) => [r.path, r]));
};
const details = async (id: number) => lab.get(`${AT}/list/${lab.serverId}/${id}`);
/** GitLab lists again at the next round. */
const listAgain = () => lab.db.execute(sql`UPDATE repository_server SET listed_at = NULL`);
const looked = () => lab.gitlab.requests.filter((r) => /\/(repository|languages)/.test(r));

describe.skipIf(!SERVER)("looking at repositories", { timeout: 60_000 }, () => {
  beforeAll(async () => {
    await lab.open();
    (look().rounds as unknown as { deps: { pauseMs: number } }).deps.pauseMs = 0;
  }, 120_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(async () => {
    await look().rounds.idle();
    await lab.clean();
    lab.gitlab.folders = true;
  });

  it("is off after an upgrade: no request, nothing to see, and no round to start", async () => {
    repository(1, "sites/museum", { Dockerfile: "FROM php:8.1" });
    await look().rounds.tick();
    await look().rounds.idle();
    expect(lab.gitlab.requests).toEqual([]);
    expect((await status()).tiles.total).toBe(0);
    expect((await lab.send("POST", `${AT}/run`, {})).statusCode).toBe(409);
  });

  it("reads languages, base images and PHP, and says what it could not", async () => {
    repository(1, "shop/web", { "package.json": "{}", "web/Dockerfile": "FROM node:20 AS b\nFROM nginx:1.25" }, { languages: { TypeScript: 90, CSS: 10 } });
    repository(2, "sites/old", { "composer.json": '{"require":{"php":"^7.4"}}', "vendor/x/Dockerfile": "FROM evil:1" });
    repository(3, "sites/empty", null);
    repository(4, "sites/closed", {}, { closed: true });
    repository(5, "sites/off", {}, { closed: true, about: { repository_access_level: "disabled" } });
    repository(6, "sites/nobranch", {}, { branch: null });
    repository(7, "sites/php", { Dockerfile: "FROM php:8.1-fpm", "composer.json": '{"require":{"php":"^8.0"}}' });
    repository(8, "anna/notes", { Dockerfile: "FROM php:8.1" }, { personal: true });
    repository(9, "sites/archive", {}, { archived: true });
    await settings();
    await round();
    const rows = await list();
    expect(Object.keys(rows)).toHaveLength(7);
    expect(rows["shop/web"]).toMatchObject({ state: "read", languages: ["JavaScript"], dockerfiles: 1, php: [] });
    expect(rows["shop/web"]!.baseImages.map((i) => [i.image, i.ships, i.product, i.support?.ended ?? null, i.versionUnknown])).toEqual([
      ["node:20", false, "Node.js 20", true, false], ["nginx:1.25", true, null, null, false],
    ]);
    expect(rows["sites/old"]).toMatchObject({ state: "read", languages: ["PHP"], dockerfiles: 0, php: [{ text: "^7.4", from: "composer" }] });
    expect(rows["sites/php"]!.php).toEqual([{ text: "8.1", from: "dockerfile" }]);
    expect([rows["sites/empty"]!.state, rows["sites/closed"]!.state, rows["sites/off"]!.state, rows["sites/nobranch"]!.state]).toEqual(["empty", "no_access", "code_off", "no_branch"]);
    expect(await details(1)).toMatchObject({ branch: "main", gitlabLanguages: [{ name: "TypeScript", percent: 90 }, { name: "CSS", percent: 10 }] });
    expect((await details(2)).skippedFolders).toEqual(["vendor"]);
    const now = await status();
    expect(now).toMatchObject({ personal: 1, rounds: [{ running: false, left: 0, looked: 7, archived: 1, problem: null }] });
    expect(Object.keys(await list("&ended=true")).sort()).toEqual(["shop/web", "sites/php"]);
    expect(Object.keys(await list("&language=PHP&group=sites")).sort()).toEqual(["sites/old", "sites/php"]);
    expect(Object.keys(await list("&q=MUSEUM"))).toEqual([]);
  });

  it("asks nothing about an unchanged repository, and reads a changed one again", async () => {
    repository(1, "a/one", { Dockerfile: "FROM php:8.1" });
    repository(2, "a/two", { Dockerfile: "FROM php:8.1" });
    await settings();
    await round();
    lab.gitlab.requests = [];
    await listAgain();
    await round();
    expect(looked()).toEqual([]);

    push(2, { Dockerfile: "FROM php:8.4" }, "2026-11-20T00:00:00Z");
    await listAgain();
    await round();
    expect(new Set(looked().map((r) => r.split("/")[2]))).toEqual(new Set(["2"]));
    expect((await list())["a/two"]!.php).toEqual([{ text: "8.4", from: "dockerfile" }]);

    // The same commit, but activity (an issue): one request.
    lab.gitlab.requests = [];
    lab.gitlab.repositories.get(1)!.activity = "2026-11-21T00:00:00Z";
    await listAgain();
    await round();
    expect(looked()).toEqual(["/projects/1/repository/commits"]);

    // A month later it is looked at once more.
    await lab.db.execute(sql`UPDATE repository_look SET looked_at = now() - interval '31 days'`);
    lab.gitlab.requests = [];
    await round();
    expect(looked()).toHaveLength(2);
  });

  it("goes around vendor instead of through it, and stops at the limit", async () => {
    const many = (folder: string, n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`${folder}/f${i}.php`, "x"]));
    repository(1, "a/vendored", { "app/Dockerfile": "FROM php:8.4", ...many("vendor/lib", 9_000), "deep/node_modules/x/Dockerfile": "FROM evil:1", ...many("deep/node_modules/y", 900) });
    repository(2, "a/huge", Object.assign({}, ...Array.from({ length: 80 }, (_, i) => many(`dir${i}`, 120)), { "zz/Dockerfile": "FROM php:8.4" }));
    repository(3, "a/images", Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`i${i}/Dockerfile`, "FROM alpine:3.22"])));
    await settings();
    await round();
    const rows = await list();
    expect(rows["a/vendored"]).toMatchObject({ state: "read", dockerfiles: 1 });
    expect((await details(1)).skippedFolders).toEqual(["vendor", "deep/node_modules"]);
    expect(lab.gitlab.asked.filter((r) => r.startsWith("/projects/1/") && r.includes("path=vendor"))).toEqual([]);
    expect(rows["a/huge"]!.state).toBe("incomplete");
    expect((await details(2)).why[0]).toMatch(/too large/);
    expect(rows["a/images"]).toMatchObject({ state: "incomplete", dockerfiles: 12 });
    expect(rows["a/images"]!.baseImages).toHaveLength(10);
    for (const id of [1, 2, 3]) expect(lab.gitlab.requests.filter((r) => r.startsWith(`/projects/${id}/`)).length).toBeLessThanOrEqual(60);
  });

  it("downloads only Dockerfiles and composer.json, and keeps no text or secret of them", async () => {
    const planted = randomBytes(12).toString("hex");
    const token = ["glpat", planted].join("-");
    repository(1, "a/leaky", {
      Dockerfile: `# ${planted}\nARG P="x ${planted}"\nARG T=${token}\nFROM user:${planted}@host/x:1 AS a\nFROM php:$T\nFROM php:8.4\nENV TOKEN=${planted}\nRUN echo ${planted}`,
      "composer.json": JSON.stringify({ require: { php: planted }, config: { "http-basic": { host: planted } } }),
      ".env": planted, ".npmrc": planted, "auth.json": planted, "settings.xml": planted, "key.pem": planted,
      link: { link: "/etc/passwd" }, "x.Dockerfile": { link: ".env" }, "package.json": planted,
    });
    await settings();
    await round();
    expect(lab.gitlab.requests.filter((r) => r.includes("/files/")).sort()).toEqual(["/projects/1/repository/files/Dockerfile/raw", "/projects/1/repository/files/composer.json/raw"]);
    expect((await list())["a/leaky"]).toMatchObject({ state: "incomplete", php: [{ text: "8.4", from: "dockerfile" }] });
    const tables = await lab.all(sql`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`);
    for (const { table_name } of tables) {
      const hit = await lab.all(sql`SELECT 1 FROM ${sql.identifier(table_name)} t WHERE t::text LIKE ${`%${planted}%`} LIMIT 1`);
      expect(hit, table_name).toEqual([]);
    }
    for (const address of [AT, `${AT}/list`, `${AT}/list/${lab.serverId}/1`]) expect((await lab.send("GET", address)).body).not.toContain(planted);
  });

  it("says who checks a repository, and nothing before links were looked for", async () => {
    repository(1, "shop/web", {});
    repository(2, "shop/api", {});
    repository(3, "shop/named", {});
    repository(4, "shop/planned", {});
    repository(5, "shop/other", {});
    const web = await lab.build("web-app", {});
    await lab.build("api", {});
    await lab.build("sends-its-url", {}, { repository_url: `${lab.gitlab.url}/shop/named.git` });
    const planned = (await lab.one(sql`INSERT INTO project (name) VALUES ('planned-one') RETURNING id`)).id;
    await lab.link(web.projectId, 1);
    await lab.link(planned, 4);
    await settings();
    await round();
    let rows = await list();
    expect(rows["shop/web"]).toMatchObject({ checked: "checked", noRecentBuild: false, projects: [{ name: "web-app", withSource: false }] });
    expect(rows["shop/web"]!.projects[0]!.environments).toHaveLength(1);
    expect(rows["shop/planned"]!.checked).toBe("linked");
    expect(rows["shop/named"]).toMatchObject({ checked: "probably", probably: [{ name: "sends-its-url", reason: "ci" }] });
    expect([rows["shop/api"]!.checked, rows["shop/other"]!.checked]).toEqual(["unknown", "unknown"]);
    expect((await status()).links).toMatchObject({ known: false, why: "never" });

    await lab.call("POST", "/admin/repositories/suggestions/scan", {});
    for (let i = 0; i < 200 && (await lab.get("/admin/repositories/suggestions")).scan.finishedAt === null; i++) await new Promise((r) => setTimeout(r, 25));
    rows = await list();
    expect(rows["shop/api"]).toMatchObject({ checked: "probably", probably: [{ name: "api", reason: "name", match: "exact" }] });
    expect(rows["shop/other"]!.checked).toBe("none");
    expect((await status()).links.known).toBe(true);

    // Remembered in the database, and a failed or switched-off look takes the answer back.
    await lab.db.execute(sql`UPDATE setting SET value = value || '{"error":"GitLab did not answer"}' WHERE key = 'repositories.suggestions'`);
    expect((await status()).links).toMatchObject({ known: false, why: "failed" });
    expect((await list())["shop/other"]!.checked).toBe("unknown");
    await lab.db.execute(sql`UPDATE setting SET value = value || '{"error":null}' WHERE key = 'repositories.suggestions'`);
    await lab.call("PUT", "/admin/repositories/check/settings", { enabled: true, everyHours: 24, lookForSuggestions: false });
    expect((await status()).links).toMatchObject({ known: false, why: "off" });
    await lab.call("PUT", "/admin/repositories/check/settings", { enabled: true, everyHours: 24, lookForSuggestions: true });

    // An old build stays "checked", with a mark.
    await lab.db.execute(sql`UPDATE project_instance SET last_scan_at = now() - interval '400 days' WHERE project_id = ${web.projectId}::uuid`);
    expect((await list())["shop/web"]).toMatchObject({ checked: "checked", noRecentBuild: true });

    // Linking what is probable, and saying it is not this project.
    const [named, api] = [rows["shop/named"]!, rows["shop/api"]!];
    expect(await lab.call("POST", `${AT}/link`, { items: [{ projectId: named.probably[0]!.id, serverId: lab.serverId, repoId: 3 }] })).toEqual({ linked: 1, failed: [] });
    await lab.call("POST", `${AT}/not-this`, { projectId: api.probably[0]!.id, serverId: lab.serverId, repoId: 2 });
    rows = await list();
    expect([rows["shop/named"]!.checked, rows["shop/api"]!.checked]).toEqual(["checked", "none"]);
    // A new repository after the look for links: not known yet.
    repository(6, "shop/new", {});
    await lab.db.execute(sql`UPDATE setting SET value = value || jsonb_build_object('startedAt', now() - interval '2 hours') WHERE key = 'repositories.suggestions'`);
    await listAgain();
    await round();
    expect((await list())["shop/new"]!.checked).toBe("unknown");
  });

  it("looks at the chosen groups, linked repositories wherever they are, and follows a renamed group", async () => {
    lab.gitlab.groups.set(70, "shop");
    repository(1, "shop/web", {});
    repository(2, "shop/sub/api", {});
    repository(3, "shopping/list", {});
    repository(4, "else/linked", {});
    repository(5, "anna/linked", {}, { personal: true });
    const b = await lab.build("one", {});
    await lab.link(b.projectId, 4);
    await lab.link(b.projectId, 5);
    await settings({ mode: "groups", groups: [{ serverId: lab.serverId, id: 70, path: "shop" }] });
    await round();
    expect(Object.keys(await list()).sort()).toEqual(["anna/linked", "else/linked", "shop/sub/api", "shop/web"]);
    expect((await status()).linkedOutside).toEqual({ count: 2, paths: ["anna/linked", "else/linked"] });
    lab.gitlab.groups.set(70, "store");
    for (const r of lab.gitlab.repositories.values()) r.path = r.path.replace(/^shop\//, "store/");
    await listAgain();
    await round();
    expect(Object.keys(await list()).sort()).toEqual(["anna/linked", "else/linked", "store/sub/api", "store/web"]);
    // Taken out of the settings: the last result stays, apart.
    await settings({ mode: "groups", groups: [] });
    expect(Object.keys(await list()).sort()).toEqual(["anna/linked", "else/linked"]);
    expect((await list("&show=gone"))["store/web"]).toMatchObject({ gone: "outside", state: "read" });
    // Switched off: nothing new is read, everything stays.
    await settings({ mode: "off" });
    lab.gitlab.requests = [];
    await look().rounds.tick();
    await look().rounds.idle();
    expect(lab.gitlab.requests).toEqual([]);
    expect(Object.keys(await list())).toHaveLength(4);
  });

  it("says what became of a repository that is gone, unless many vanish at once", async () => {
    for (let i = 1; i <= 8; i++) repository(i, `a/r${i}`, { Dockerfile: "FROM php:8.1" });
    await settings();
    await round();
    lab.gitlab.repositories.get(1)!.archived = true;
    lab.gitlab.repositories.delete(2);
    await listAgain();
    await round();
    const gone = await list("&show=gone");
    expect([gone["a/r1"]!.gone, gone["a/r2"]!.gone]).toEqual(["archived", "missing"]);
    expect(gone["a/r2"]!.php).toEqual([{ text: "8.1", from: "dockerfile" }]);
    expect((await status()).tiles).toMatchObject({ total: 6, gone: 2 });
    // The token suddenly sees half: nothing is marked, and it is said.
    const kept = new Map([3, 4, 5].map((i) => [i, lab.gitlab.repositories.get(i)!]));
    for (const i of kept.keys()) lab.gitlab.repositories.delete(i);
    await listAgain();
    await round();
    expect((await status()).rounds[0]).toMatchObject({ problem: "held", problemText: expect.stringContaining("3 of 6") });
    expect((await list())["a/r3"]).toMatchObject({ gone: null, notListed: true });
    for (const [i, r] of kept) lab.gitlab.repositories.set(i, r);
    lab.gitlab.repositories.get(1)!.archived = false;
    await listAgain();
    await round();
    expect((await status()).rounds[0]!.problem).toBeNull();
    expect((await status()).tiles).toMatchObject({ total: 7, gone: 1 });
  });

  it.each([[401, "token"], [429, "rate_limited"], ["down", "unreachable"], [500, "unreachable"], [403, "token"]] as const)("stops at %s and goes on where it was", async (mood, problem) => {
    for (let i = 1; i <= 6; i++) repository(i, `a/r${i}`, { Dockerfile: "FROM php:8.1" });
    // 403 on the list itself means the token may not read; on one repository it is that repository's.
    lab.gitlab.before = (path) => {
      if (mood === 403) return path === "/projects" ? 403 : undefined;
      return lab.gitlab.requests.filter((r) => r.endsWith("/commits")).length > 2 && path.startsWith("/projects/") ? mood : undefined;
    };
    await settings();
    await look().rounds.idle();
    let now = await status();
    expect(now.rounds[0]).toMatchObject({ problem, running: false, waiting: true });
    if (mood !== 403) expect(now.rounds[0]!.looked).toBeGreaterThanOrEqual(2);
    if (mood !== 403) expect(now.rounds[0]!.left).toBeGreaterThan(0);
    const before = lab.gitlab.requests.length;
    await look().rounds.tick();
    await look().rounds.idle();
    expect(lab.gitlab.requests.length, "left alone during the pause").toBe(before);
    lab.gitlab.before = null;
    resetGitlabPoliteness();
    const tokens = (await lab.get(`${AT}/tokens`)).tokens;
    expect(tokens.map((t: { kind: string }) => t.kind)).toEqual(problem === "token" ? ["refused"] : []);
    if (problem === "token") {
      // As after a good test of the connection.
      await look().rounds.connectionWorks(lab.serverId);
    } else await lab.db.execute(sql`UPDATE repository_round SET paused_until = now() - interval '1 minute'`);
    await look().rounds.tick();
    await look().rounds.idle();
    now = await status();
    expect(now.rounds[0]).toMatchObject({ problem: null, left: 0 });
    expect(Object.values(await list()).filter((r) => r.state === "read")).toHaveLength(6);
  });

  it("goes on after a restart, and reads nothing twice", async () => {
    for (let i = 1; i <= 5; i++) repository(i, `a/r${i}`, { Dockerfile: "FROM php:8.1" });
    await settings();
    lab.gitlab.before = () => {
      if (lab.gitlab.requests.filter((r) => r.endsWith("/commits")).length === 3) look().rounds.stop();
    };
    await round();
    expect((await status()).rounds[0]!.left).toBeGreaterThan(0);
    lab.gitlab.before = null;
    await lab.app.close();
    await lab.start();
    (look().rounds as unknown as { deps: { pauseMs: number } }).deps.pauseMs = 0;
    await look().rounds.tick();
    await look().rounds.idle();
    expect((await status()).rounds[0]).toMatchObject({ left: 0, looked: 5 });
    expect(lab.gitlab.requests.filter((r) => r.endsWith("/commits"))).toHaveLength(5);
  }, 60_000);

  it("survives a lost database in the middle of a round", async () => {
    for (let i = 1; i <= 5; i++) repository(i, `a/r${i}`, { Dockerfile: "FROM php:8.1" });
    await settings();
    const db = lab.db as unknown as { execute: unknown };
    const real = db.execute;
    lab.gitlab.before = () => {
      if (lab.gitlab.requests.filter((r) => r.endsWith("/commits")).length === 3) db.execute = async () => Promise.reject(new Error("the database is away"));
    };
    await lab.call("POST", `${AT}/run`, {});
    await look().rounds.idle();
    await look().rounds.tick();
    db.execute = real;
    lab.gitlab.before = null;
    await look().rounds.tick();
    await look().rounds.idle();
    expect((await status()).rounds[0]).toMatchObject({ left: 0, looked: 5 });
  });

  it("works only inside its time window, unless asked", async () => {
    repository(1, "a/one", {});
    const hour = new Date().getHours();
    await lab.db.execute(sql`INSERT INTO setting (key, value) VALUES ('repositories.look', ${JSON.stringify({ mode: "all", windowStartHour: (hour + 2) % 24, windowEndHour: (hour + 3) % 24 })}::jsonb)`);
    await look().rounds.tick();
    await look().rounds.idle();
    expect(lab.gitlab.requests).toEqual([]);
    await round();
    expect((await list())["a/one"]!.state).toBe("read");
  });

  it("lets a new build's lock file go first", async () => {
    for (let i = 1; i <= 3; i++) repository(i, `a/r${i}`, {});
    await settings();
    await look().rounds.idle();
    await lab.db.execute(sql`UPDATE repository_look SET looked_at = NULL`);
    const b = await lab.build("one", {});
    await lab.db.execute(sql`INSERT INTO scan_source (scan_id, state, next_attempt_at) VALUES (${b.scanId}::uuid, 'checking', now())`);
    lab.gitlab.requests = [];
    await lab.call("POST", `${AT}/run`, {});
    await new Promise((r) => setTimeout(r, 300));
    expect(looked()).toEqual([]);
    await lab.db.execute(sql`DELETE FROM scan_source`);
    await look().rounds.idle();
    expect(looked().length).toBeGreaterThan(0);
  });

  it("shows nobody else anything, but the Dockerfile of a project's own repository", async () => {
    repository(1, "shop/web", { Dockerfile: "FROM php:8.2-fpm" });
    repository(2, "secret/other-thing", { Dockerfile: "FROM node:20" });
    repository(3, "shop/closed", {}, { closed: true });
    const b = await lab.build("web", {});
    await lab.link(b.projectId, 1);
    await lab.link(b.projectId, 3);
    await settings();
    await round();
    const cookies = await lab.signIn(`viewer${serial}@example.com`, "viewer");
    for (const [method, address] of [["GET", AT], ["GET", `${AT}/list`], ["GET", `${AT}/list/${lab.serverId}/2`], ["GET", `${AT}/tokens`], ["POST", `${AT}/run`], ["PUT", `${AT}/settings`]] as const) {
      const res = await lab.send(method, address, method === "GET" ? undefined : {}, cookies);
      expect(res.statusCode, address).toBe(403);
      expect(res.body).not.toContain("other-thing");
    }
    const project = `/projects/${b.projectId}/environments/${b.environmentId}`;
    const own = await lab.send("GET", `${project}/dockerfiles`, undefined, cookies);
    if (own.statusCode === 200) {
      expect(own.json().repositories).toMatchObject([{ path: "shop/closed", state: "not_read" }, { path: "shop/web", state: "read", baseImages: [{ image: "php:8.2-fpm" }] }]);
      expect(own.body).not.toMatch(/other-thing|403|Reporter|requests/);
    } else expect(own.statusCode).toBe(404);
    expect((await lab.get(`${project}/dockerfiles`)).repositories).toHaveLength(2);
    for (const address of [project, `/environments/${b.environmentId}/projects`, `/components/search?q=secret&environment=${b.environmentId}`, `/find?q=secret%2Fother&environment=${b.environmentId}`]) {
      expect((await lab.send("GET", address, undefined, cookies)).body).not.toContain("other-thing");
    }
  });

  it("changes no figure of any project", async () => {
    repository(1, "shop/web", { Dockerfile: "FROM php:8.1", "package.json": "{}" });
    const b = await lab.build("web", { express: "4.19.2" });
    await lab.link(b.projectId, 1);
    const figures = async () =>
      lab.all(sql`SELECT (SELECT count(*) FROM component) AS c, (SELECT count(*) FROM scan_component) AS sc, (SELECT count(*) FROM scan) AS s, (SELECT count(*) FROM project) AS p,
                         (SELECT count(*) FROM vuln_snapshot_day) AS d, (SELECT count(*) FROM scan_source) AS src`);
    const before = await figures();
    await settings();
    await round();
    expect(await figures()).toEqual(before);
  });
});
