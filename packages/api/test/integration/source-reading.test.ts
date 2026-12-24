import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

// A test here walks several builds through the whole server.
vi.setConfig({ testTimeout: 60_000 });
import { source } from "../../src/modules/source/index.js";
import { commit, Lab, npmProject, SERVER, type Mood } from "./source-lab.js";

const lab = new Lab();
const REPO = 11;

/** A project linked to the repository, by an upload from before anything was switched on. */
async function linked(name = "example-web"): Promise<string> {
  lab.gitlab.repository(REPO, "example/web");
  const first = await lab.build(name, { express: "4.0.0" });
  await lab.link(first.projectId, REPO);
  await lab.switchTo("all");
  return first.projectId;
}

describe.skipIf(!SERVER)("reading a build's source", () => {
  beforeAll(() => lab.open(), 60_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(() => lab.clean());

  it("answers uploads as before, whatever is sent with them", async () => {
    const small = (await lab.upload("example-small", { lodash: "4.17.21" })).json();
    expect(Object.keys(small).sort()).toEqual([
      "applicationCreated", "applicationId", "applicationName", "applicationStatus", "componentCount", "environmentId",
      "projectId", "redirectedFrom", "scanId", "skippedByReason", "skippedComponents",
    ]);
    expect(small).toMatchObject({ applicationName: "example-small", applicationCreated: true, componentCount: 2, skippedComponents: 0 });

    const digest = `sha256:${"ab".repeat(32)}`;
    const full = await lab.upload("example-full", { lodash: "4.17.21" }, {
      commit_sha: commit(1), build_number: "7", pipeline_id: "70", image_ref: "registry.example.com/web:7", branch: "main", repository_id: "11",
      repository_url: "https://ci:hidden@gitlab.example.com/example/web.git?x=hidden#hidden", something_else: "is ignored",
      image_digest: digest.toUpperCase().replace("SHA256", "sha256"), version_tag: " v1.4.0 ", build_url: "https://ci:hidden@ci.example.com/job/7/?token=hidden#hidden",
    });
    expect(full.statusCode).toBe(201);
    expect(Object.keys(full.json()).sort()).toEqual(Object.keys(small).sort());
    const stored = await lab.one(sql`SELECT * FROM scan WHERE id = ${full.json().scanId}::uuid`);
    expect(stored).toMatchObject({
      commit_sha: commit(1), build_number: "7", repository_id: "11", repository_url: "https://gitlab.example.com/example/web.git",
      image_digest: digest, version_tag: "v1.4.0", build_url: "https://ci.example.com/job/7/",
    });
    expect(JSON.stringify(stored)).not.toContain("hidden");

    const bad = await lab.upload("example-bad", {}, { image_digest: "sha256:123", version_tag: "x".repeat(300), build_url: "javascript:alert(1)", repository_url: "" });
    expect(bad.statusCode).toBe(201);
    expect(await lab.one(sql`SELECT image_digest, version_tag, build_url, repository_url FROM scan WHERE id = ${bad.json().scanId}::uuid`))
      .toEqual({ image_digest: null, version_tag: null, build_url: null, repository_url: null });
    await lab.settled();
    expect(lab.gitlab.requests).toEqual([]);
    expect(await lab.one(sql`SELECT count(*)::int AS n FROM scan_source`)).toEqual({ n: 0 });
  });

  it("adds the lock file's packages, each once, and keeps the uploaded SBOM as it was", async () => {
    await linked();
    lab.gitlab.push(REPO, commit(1), npmProject({ express: "4.0.0", react: "18.2.0", "@example/kit": "1.0.0" }, { jest: "29.0.0" }));
    const b = await lab.build("example-web", { express: "4.0.0", "left-pad": "1.0.0" }, { commit_sha: commit(1) });
    expect(await lab.packagesOf(b)).toEqual({ "@example/kit@1.0.0": "source", "express@4.0.0": "both", "left-pad@1.0.0": "image", "react@18.2.0": "source" });
    const { status } = await lab.sourceOf(b);
    expect(status).toMatchObject({
      state: "read", lockFiles: ["package-lock.json"], packageCount: 3, sourceOnlyCount: 2, repository: "example/web",
      mayIncludeDev: false, leftOut: { development: 1, own: 0, local: 0, noVersion: 0 },
    });
    expect((await lab.get(`/scans/${b.scanId}`)).componentCount).toBe(5);
    const original = await lab.get(`/scans/${b.scanId}/raw`);
    expect(original.components.map((c: any) => c.name)).toEqual(["base-files", "express", "left-pad"]);
    // The kept list names no address a package was downloaded from.
    const kept = await lab.one(sql`SELECT blob_key FROM source_lock_file`);
    expect((await lab.app.ctx.blobStore.get(kept.blob_key)).toString()).not.toMatch(/hidden|packages\.example/);
  });

  it("reads a file at a commit once, for every build and environment", async () => {
    await linked();
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.2.0" }));
    const other = await lab.one(sql`INSERT INTO environment (name, stage_order) VALUES ('Second', 2) RETURNING id`);
    await lab.build("example-web", {}, { commit_sha: commit(1) });
    const b = await lab.build("example-web", {}, { commit_sha: commit(1), environment: other.id });
    expect(await lab.packagesOf(b)).toEqual({ "react@18.2.0": "source" });
    expect(lab.gitlab.requests.filter((r) => r.includes("/files/"))).toHaveLength(2);
    await lab.db.execute(sql`DELETE FROM environment WHERE id = ${other.id}::uuid`);
  });

  it.each([
    ["nothing to read", { "main.go": "package main" }, { state: "no_front_end", reason: null }],
    ["package.json without a lock file", { "package.json": "{}" }, { state: "no_lock_file", reason: "no_lock_file" }],
    ["only in skipped folders", { ...npmProject({ a: "1.0.0" }, {}, "node_modules/a"), ...npmProject({ a: "1.0.0" }, {}, ".github/x"), ...npmProject({ a: "1.0.0" }, {}, "web/dist") }, { state: "no_front_end" }],
    ["a link instead of a file", { "package.json": "{}", "package-lock.json": { link: "/etc/passwd" } }, { state: "no_lock_file" }],
    ["two folders", { ...npmProject({ a: "1.0.0" }), ...npmProject({ b: "1.0.0" }, {}, "admin") }, { state: "choose", reason: "several_folders" }],
    ["two package managers, undecided", { ...npmProject({ a: "1.0.0" }), "yarn.lock": "# yarn lockfile v1\n" }, { state: "choose", reason: "two_managers" }],
    ["two package managers, decided", { ...npmProject({ a: "1.0.0" }), "yarn.lock": "# yarn lockfile v1\n", "package.json": `{"packageManager":"npm@10.0.0"}` }, { state: "read", lockFiles: ["package-lock.json"] }],
    ["a damaged lock file", { "package.json": "{}", "package-lock.json": `{"lockfileVersion": 3, "packages": {` }, { state: "failed", reason: "damaged" }],
    ["an empty file", { "package.json": "{}", "package-lock.json": "" }, { state: "failed", reason: "damaged" }],
    ["an unknown version", { "package.json": "{}", "package-lock.json": `{"lockfileVersion": 4, "packages": {"node_modules/a": {"version": "1.0.0"}}}` }, { state: "failed", reason: "unknown_version" }],
    ["no packages", { "package.json": "{}", "package-lock.json": `{"lockfileVersion": 3, "packages": {"": {}}}` }, { state: "failed", reason: "no_packages" }],
  ] as const)("says what it found: %s", async (_name, files, expected) => {
    await linked();
    lab.gitlab.push(REPO, commit(1), files as never);
    const b = await lab.build("example-web", { express: "4.0.0" }, { commit_sha: commit(1) });
    const { status } = await lab.sourceOf(b);
    expect(status).toMatchObject(expected);
    if (status.state !== "read") {
      expect(status.packageCount).toBeNull();
      expect(await lab.packagesOf(b)).toEqual({ "express@4.0.0": "image" });
    }
  });

  it("reads a lock file above the usual limit, refuses one above its own, and says when a repository is too long", async () => {
    await linked();
    const big = npmProject({ react: "18.2.0" });
    big["package-lock.json"] = (big["package-lock.json"] as string) + " ".repeat(5_000_000);
    lab.gitlab.push(REPO, commit(1), big);
    expect((await lab.sourceOf(await lab.build("example-web", {}, { commit_sha: commit(1) }))).status.state).toBe("read");
    lab.gitlab.push(REPO, commit(2), { ...big, "package-lock.json": " ".repeat(31_000_000) });
    expect((await lab.sourceOf(await lab.build("example-web", {}, { commit_sha: commit(2) }))).status).toMatchObject({ state: "failed", reason: "too_large", why: "The lock file is larger than 30 MB." });
    const many = Object.fromEntries(Array.from({ length: 10_050 }, (_, i) => [`src/${i}.txt`, "x"]));
    lab.gitlab.push(REPO, commit(3), many);
    expect((await lab.sourceOf(await lab.build("example-web", {}, { commit_sha: commit(3) }))).status).toMatchObject({ state: "failed", reason: "too_many_files", incomplete: true });
    // The top folder is looked at first, so its lock file is found; the search still says it stopped.
    lab.gitlab.push(REPO, commit(4), { ...many, ...npmProject({ react: "18.2.0" }) });
    expect((await lab.sourceOf(await lab.build("example-web", {}, { commit_sha: commit(4) }))).status).toMatchObject({ state: "read", incomplete: true });
  }, 60_000);

  it("reads only the exact commit", async () => {
    await linked();
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.2.0" }));
    const state = async (fields: Record<string, string>) => (await lab.sourceOf(await lab.build("example-web", {}, fields))).status;
    expect(await state({})).toMatchObject({ state: "not_checked", reason: "no_commit" });
    expect(await state({ commit_sha: commit(1).slice(0, 8) })).toMatchObject({ state: "not_checked", reason: "short_commit" });
    expect(await state({ commit_sha: "main" })).toMatchObject({ state: "not_checked", reason: "short_commit" });
    expect(await state({ commit_sha: commit(9) })).toMatchObject({ state: "failed", reason: "commit_missing" });
    lab.gitlab.otherCommit = commit(2);
    expect(await state({ commit_sha: commit(1) })).toMatchObject({ state: "failed", reason: "commit_missing" });
    expect(lab.gitlab.requests.filter((r) => r.includes("/tree") || r.includes("/files/"))).toEqual([]);
  });

  it("reads only linked repositories on connected servers, and proposes the link", async () => {
    lab.gitlab.repository(REPO, "example/web");
    lab.gitlab.repository(12, "example/other");
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.2.0" }));
    await lab.switchTo("all");
    const from = (repository_url: string) => ({ commit_sha: commit(1), repository_url });

    let b = await lab.build("example-web", {}, from(`${lab.gitlab.url}/example/web.git`));
    expect((await lab.sourceOf(b)).status).toMatchObject({ state: "not_checked", reason: "not_linked" });
    const waiting = await lab.get("/admin/repositories/source/not-linked");
    expect(waiting.projects).toMatchObject([{ projectName: "example-web", suggestion: { path: "example/web", reason: "ci" } }]);

    b = await lab.build("example-web", {}, from("https://elsewhere.example.net/example/web.git"));
    expect((await lab.sourceOf(b)).status).toMatchObject({ state: "not_checked", reason: "other_server" });
    // Neither was read: at most the repository's own details were asked for.
    expect(lab.gitlab.requests.filter((r) => r.includes("/repository/"))).toEqual([]);

    // Accepting the proposal reads the current build at once.
    b = await lab.build("example-web", {}, from(`ssh://git@127.0.0.1:2222/example/web.git`));
    expect(await lab.call("POST", "/admin/repositories/source/accept-links", { ids: [waiting.projects[0].suggestion.id] })).toEqual({ linked: 1, failed: [] });
    await lab.settled();
    expect((await lab.sourceOf(b)).status).toMatchObject({ state: "read" });
    expect((await lab.sourceOf(await lab.build("example-web", {}, from("git@127.0.0.1:example/web.git")))).status.state).toBe("read");

    const different = (await lab.sourceOf(await lab.build("example-web", {}, from(`${lab.gitlab.url}/example/other`)))).status;
    expect(different).toMatchObject({ state: "different_repository" });
    expect(different.why).toContain("example/other");
    expect(different.why).toContain("example/web");
    expect((await lab.get("/admin/repositories/suggestions")).suggestions).toMatchObject([{ path: "example/other" }]);
    lab.gitlab.requests = [];
    const away = (await lab.sourceOf(await lab.build("example-web", {}, from("https://elsewhere.example.net/example/web")))).status;
    expect(away).toMatchObject({ state: "different_repository" });
    expect(lab.gitlab.requests).toEqual([]);
    expect((await lab.get("/admin/repositories/source/attention")).builds).toMatchObject([{ projectName: "example-web", status: { state: "different_repository" } }]);
  });

  it.each(["down", 401, 403, 404, 429, 500] as Mood[])("GitLab answers %s: the upload succeeds, and reading works once GitLab is back", async (mood) => {
    await linked();
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.2.0" }));
    lab.gitlab.mood = mood;
    const res = await lab.upload("example-web", { express: "4.0.0" }, { commit_sha: commit(1) });
    expect(res.statusCode).toBe(201);
    await lab.settled();
    const b = res.json();
    const passing = ["down", 429, 500].includes(mood);
    const { status } = await lab.sourceOf(b);
    expect(status.state).toBe(passing ? "checking" : "failed");
    if (passing) expect(status.nextAttemptAt).not.toBeNull();
    lab.gitlab.mood = "well";
    if (mood === 429) await new Promise((resolve) => setTimeout(resolve, 1100));
    if (passing) await lab.db.execute(sql`UPDATE scan_source SET next_attempt_at = now()`);
    else await lab.call("POST", "/admin/repositories/source/retry");
    await lab.settled();
    expect((await lab.sourceOf(b)).status.state).toBe("read");
  }, 20_000);

  it("does not wait for a GitLab that is slow", async () => {
    await linked();
    lab.gitlab.mood = "slow";
    const started = Date.now();
    expect((await lab.upload("example-web", {}, { commit_sha: commit(1) })).statusCode).toBe(201);
    expect(Date.now() - started).toBeLessThan(3000);
    lab.gitlab.stop();
    await lab.gitlab.start();
    await lab.db.execute(sql`UPDATE repository_server SET url = ${lab.gitlab.url}`);
    await lab.settled();
  }, 30_000);

  it("gives up after some hours, and says why", async () => {
    await linked();
    lab.gitlab.mood = 500;
    const b = await lab.build("example-web", {}, { commit_sha: commit(1) });
    for (let i = 0; i < 8; i++) {
      await lab.db.execute(sql`UPDATE scan_source SET next_attempt_at = now() WHERE state = 'checking'`);
      await lab.settled();
    }
    expect((await lab.sourceOf(b)).status).toMatchObject({ state: "failed", reason: "no_answer" });
  });

  it("asks once, remembers the choice for every later build, and asks again when the file is gone", async () => {
    const projectId = await linked();
    lab.gitlab.push(REPO, commit(1), { ...npmProject({ react: "18.2.0" }, {}, "web"), ...npmProject({ vue: "3.0.0" }, {}, "admin") });
    let b = await lab.build("example-web", {}, { commit_sha: commit(1) });
    expect((await lab.sourceOf(b)).status.candidates).toEqual([{ path: "admin/package-lock.json", manager: "npm" }, { path: "web/package-lock.json", manager: "npm" }]);
    const place = `/projects/${projectId}/environments/${lab.environmentId}/source`;
    expect((await lab.send("PUT", `${place}/choice`, { paths: ["secret/package-lock.json"] })).statusCode).toBe(400);
    expect((await lab.send("PUT", `${place}/choice`, {})).statusCode).toBe(400);
    await lab.call("PUT", `${place}/choice`, { paths: ["web/package-lock.json"] });
    await lab.settled();
    expect(await lab.packagesOf(b)).toEqual({ "react@18.2.0": "source" });
    await lab.call("PUT", `${place}/choice`, { paths: ["web/package-lock.json", "admin/package-lock.json"] });
    await lab.settled();
    expect(await lab.packagesOf(b)).toEqual({ "react@18.2.0": "source", "vue@3.0.0": "source" });
    await lab.call("PUT", `${place}/choice`, { imageOnly: true });
    await lab.settled();
    expect(await lab.packagesOf(b)).toEqual({});
    expect((await lab.sourceOf(b)).status).toMatchObject({ state: "not_checked", reason: "image_only" });
    await lab.call("PUT", `${place}/choice`, { paths: ["admin/package-lock.json"] });
    lab.gitlab.push(REPO, commit(2), npmProject({ react: "18.3.0" }, {}, "web"));
    b = await lab.build("example-web", {}, { commit_sha: commit(2) });
    expect((await lab.sourceOf(b)).status).toMatchObject({ state: "choose", reason: "file_missing", candidates: [{ path: "web/package-lock.json" }] });
    expect(await lab.all(sql`SELECT count(*)::int AS n FROM audit_log WHERE action = 'source.choice' AND target_id = ${projectId}`)).toEqual([{ n: 4 }]);
  });

  it("shows nothing to people without access, and lets only leads and administrators choose", async () => {
    const projectId = await linked();
    lab.gitlab.push(REPO, commit(1), { ...npmProject({ a: "1.0.0" }), ...npmProject({ b: "1.0.0" }, {}, "admin") });
    await lab.build("example-web", {}, { commit_sha: commit(1) });
    const place = `/projects/${projectId}/environments/${lab.environmentId}/source`;
    const stranger = await lab.signIn("stranger@example.com", "viewer");
    await lab.db.execute(sql`UPDATE "user" SET project_access_restricted = true WHERE email = 'stranger@example.com'`);
    expect((await lab.send("GET", place, undefined, stranger)).statusCode).toBe(404);
    expect((await lab.send("PUT", `${place}/choice`, { imageOnly: true }, stranger)).statusCode).toBe(404);
    expect((await lab.send("GET", "/admin/repositories/source", undefined, stranger)).statusCode).toBe(403);

    const member = await lab.signIn("member@example.com", "viewer");
    const lead = await lab.signIn("lead@example.com", "viewer");
    const squad = await lab.one(sql`INSERT INTO squad (name) VALUES ('Example Squad') RETURNING id`);
    await lab.db.execute(sql`INSERT INTO squad_project (squad_id, project_id) VALUES (${squad.id}::uuid, ${projectId}::uuid)`);
    await lab.db.execute(sql`INSERT INTO squad_member (squad_id, user_id, is_lead) SELECT ${squad.id}::uuid, id, email = 'lead@example.com' FROM "user" WHERE email IN ('member@example.com', 'lead@example.com')`);
    const seen = await lab.send("GET", place, undefined, member);
    expect(seen.statusCode).toBe(200);
    expect(seen.json()).toMatchObject({ status: { state: "choose" }, canChoose: false });
    expect((await lab.send("PUT", `${place}/choice`, { imageOnly: true }, member)).statusCode).toBe(403);
    expect((await lab.send("POST", `${place}/check`, undefined, member)).statusCode).toBe(403);
    expect((await lab.send("GET", place, undefined, lead)).json()).toMatchObject({ canChoose: true });
    expect((await lab.send("PUT", `${place}/choice`, { paths: ["package-lock.json"] }, lead)).statusCode).toBe(200);
  });

  it("is off after an upgrade, reads chosen projects only, and keeps what it has when switched off", async () => {
    const projectId = await linked();
    await lab.build("example-two", {}, { commit_sha: commit(1) });
    const two = (await lab.one(sql`SELECT id FROM project WHERE name = 'example-two'`)).id;
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.2.0" }));
    await lab.switchTo("chosen", [projectId]);
    const read = await lab.build("example-web", {}, { commit_sha: commit(1) });
    expect((await lab.sourceOf(read)).status.state).toBe("read");
    const b = await lab.build("example-two", {}, { commit_sha: commit(1) });
    expect((await lab.sourceOf(b))).toMatchObject({ enabled: false, status: { state: "not_checked", reason: null } });
    expect((await lab.send("POST", `/projects/${two}/environments/${lab.environmentId}/source/check`)).statusCode).toBe(409);
    lab.gitlab.mood = 500;
    const waiting = await lab.build("example-web", {}, { commit_sha: commit(2) });
    await lab.switchTo("off");
    expect((await lab.sourceOf(waiting)).status).toMatchObject({ state: "not_checked", reason: "off" });
    expect(await lab.packagesOf(read)).toEqual({ "react@18.2.0": "source" });
    const overview = await lab.get("/admin/repositories/source");
    expect(overview).toMatchObject({ mode: "off", projects: [{ name: "example-web" }] });
    expect(overview.environments[0].states).toMatchObject({ not_checked: 2, read: 0 });
  });

  it("picks up after a restart what was being read, and builds it had not queued yet", async () => {
    await linked();
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.2.0" }));
    lab.gitlab.mood = 500;
    const reading = await lab.build("example-web", {}, { commit_sha: commit(1) });
    lab.gitlab.mood = "well";
    const missed = await lab.build("example-web", {}, { commit_sha: commit(1) });
    await lab.db.execute(sql`DELETE FROM scan_source WHERE scan_id = ${missed.scanId}::uuid`);
    await lab.db.execute(sql`DELETE FROM scan_component WHERE scan_id = ${missed.scanId}::uuid AND NOT in_image`);
    await lab.db.execute(sql`UPDATE scan SET created_at = created_at - interval '1 minute'`);
    await lab.db.execute(sql`UPDATE setting SET value = value || jsonb_build_object('since', now() - interval '1 day') WHERE key = 'repositories.source'`);
    await lab.db.execute(sql`UPDATE scan_source SET next_attempt_at = now() WHERE state = 'checking'`);
    await lab.app.close();
    await lab.start();
    await source().service.idle();
    await lab.settled();
    for (const b of [reading, missed]) expect(await lab.packagesOf(b)).toEqual({ "react@18.2.0": "source" });
  });

  it("handles two builds at once, an older one read later, and one deleted meanwhile", async () => {
    await linked();
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.1.0" }));
    lab.gitlab.push(REPO, commit(2), npmProject({ react: "18.2.0" }));
    lab.gitlab.mood = 500;
    const older = await lab.build("example-web", {}, { commit_sha: commit(1) });
    lab.gitlab.mood = "well";
    const newer = await lab.build("example-web", {}, { commit_sha: commit(2) });
    await lab.db.execute(sql`UPDATE scan_source SET next_attempt_at = now() WHERE state = 'checking'`);
    await lab.settled();
    expect(await lab.packagesOf(older)).toEqual({ "react@18.1.0": "source" });
    expect((await lab.one(sql`SELECT latest_scan_id AS id FROM project_instance WHERE project_id = ${newer.projectId}::uuid AND environment_id = ${newer.environmentId}::uuid`)).id).toBe(newer.scanId);

    const both = await Promise.all([1, 2].map((n) => lab.upload("example-web", {}, { commit_sha: commit(n) })));
    expect(both.map((r) => r.statusCode), both.map((r) => r.body).join()).toEqual([201, 201]);
    await lab.settled();
    expect(await Promise.all(both.map((r) => lab.packagesOf(r.json())))).toEqual([{ "react@18.1.0": "source" }, { "react@18.2.0": "source" }]);

    lab.gitlab.mood = 500;
    const gone = await lab.build("example-web", {}, { commit_sha: commit(1) });
    await lab.call("DELETE", `/admin/scans/${gone.scanId}`);
    lab.gitlab.mood = "well";
    await lab.settled();
    expect(await lab.one(sql`SELECT count(*)::int AS n FROM scan_source WHERE scan_id = ${gone.scanId}::uuid`)).toEqual({ n: 0 });
  });

  it("leaves source packages alone when old SBOMs are read again for paths", async () => {
    await linked();
    lab.gitlab.push(REPO, commit(1), npmProject({ react: "18.2.0", express: "4.0.0" }));
    const b = await lab.build("example-web", { express: "4.0.0" }, { commit_sha: commit(1) });
    const before = await lab.all(sql`SELECT * FROM scan_component WHERE scan_id = ${b.scanId}::uuid ORDER BY component_id`);
    await lab.db.execute(sql`UPDATE scan SET locations_extracted_at = NULL, dependencies_extracted_at = NULL WHERE id = ${b.scanId}::uuid`);
    const done = await lab.app.ctx.sbomBackfill.run();
    expect(JSON.stringify(done)).toMatch(/[1-9]/);
    expect(await lab.all(sql`SELECT * FROM scan_component WHERE scan_id = ${b.scanId}::uuid ORDER BY component_id`)).toEqual(before);
  });

  it("says whether the token may list and download files", async () => {
    expect((await lab.call("POST", "/admin/repositories/source/test")).servers).toMatchObject([{ canList: null, repository: null }]);
    await linked();
    lab.gitlab.push(REPO, "main", { "README.md": "x" });
    expect((await lab.call("POST", "/admin/repositories/source/test")).servers).toMatchObject([{ canList: true, canDownload: true, repository: "example/web" }]);
    lab.gitlab.mood = 403;
    expect((await lab.call("POST", "/admin/repositories/source/test")).servers[0].canDownload).toBeNull();
  });
});
