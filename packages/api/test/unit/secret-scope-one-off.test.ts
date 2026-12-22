import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_SECRET_SCANNING_CONFIG, oneOffScanInputSchema, secretScanningConfigSchema } from "@sbom/shared";
import type { BranchScan, FoundSecret } from "../../src/modules/secrets/git-scan.js";
import { groupsOf, listGroupRepositories, searchGroups } from "../../src/modules/secrets/group-scope.js";
import { oneOffFindings } from "../../src/modules/secrets/one-off.service.js";

const asked: string[] = [];
let server: http.Server;
let target: { url: string; token: string; ca: null };

beforeAll(async () => {
  server = http.createServer((req, res) => {
    asked.push(req.url ?? "");
    const url = new URL(req.url ?? "", "http://x");
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/api/v4/groups/7/projects") {
      const page = Number(url.searchParams.get("page"));
      const repo = (id: number) => ({ id, path_with_namespace: `team/repo-${id}`, web_url: `https://gitlab.example.org/team/repo-${id}`, default_branch: "main" });
      return page === 1 ? json(200, [repo(1), repo(2)], { "x-next-page": "2" }) : json(200, [repo(2), repo(3)], { "x-next-page": "" });
    }
    if (url.pathname === "/api/v4/groups") return json(200, [{ id: 7, full_path: "team", full_name: "Team" }, { id: "bad" }]);
    return json(404, { message: "404 Group Not Found" });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  target = { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, token: "t", ca: null };
});
afterAll(() => new Promise((done) => server.close(done)));

describe("chosen GitLab groups", () => {
  it("lists every page once, with subgroups, without archived or shared repositories", async () => {
    const found = await listGroupRepositories(target as never, 7);
    expect(found.map((r) => r.repo_id)).toEqual([1, 2, 3]);
    const query = new URL(asked[0]!, "http://x").searchParams;
    expect([query.get("include_subgroups"), query.get("archived"), query.get("with_shared")]).toEqual(["true", "false", "false"]);
  });

  it("fails on a group that is gone, so nothing is taken out of scope for it", async () => {
    await expect(listGroupRepositories(target as never, 8)).rejects.toMatchObject({ status: 404 });
  });

  it("finds groups by name and skips what is not a group", async () => {
    expect(await searchGroups(target as never, "tea")).toEqual([{ id: 7, path: "team", name: "Team" }]);
  });

  it("reads settings saved before groups existed", () => {
    const { groups: _none, ...old } = DEFAULT_SECRET_SCANNING_CONFIG;
    expect(secretScanningConfigSchema.parse(old).groups).toEqual([]);
  });

  it("keeps each server's groups apart", () => {
    const a = { serverId: "a", id: 7, path: "team" };
    expect(groupsOf([a, { ...a, serverId: "b" }], "a")).toEqual([a]);
  });
});

describe("one-off scans", () => {
  const secret = (over: Partial<FoundSecret>): FoundSecret => ({ ruleId: "r", file: "a.txt", startLine: 1, endLine: 1, secretHash: "h", commit: null, allowedInCode: false, hint: "ab…", ...over }) as FoundSecret;

  it("gives one row per secret, with the commit that added it and whether it is still there", () => {
    const scan = {
      branch: "main", head: "c", headAt: null, allowedBy: new Map(),
      history: [secret({ commit: "1", startLine: 4 }), secret({ secretHash: "old", commit: "2" })],
      current: [secret({ startLine: 9, allowedInCode: true, allowedHow: "comment" }), secret({ secretHash: "new" })],
    } as unknown as BranchScan;
    expect(oneOffFindings(scan).map((f) => [f.secretHash, f.commit, f.startLine, f.inCurrent, f.allowedInCode])).toEqual([
      ["h", "1", 4, true, true],
      ["old", "2", 1, false, false],
      ["new", null, 1, true, false],
    ]);
  });

  it("takes a repository id and a plain branch name only", () => {
    const serverId = "3f1c1a52-6f0e-4a53-9c0e-0d5b8c1f2a10";
    expect(oneOffScanInputSchema.safeParse({ serverId, repoId: 5 }).success).toBe(true);
    for (const bad of [{ repoId: "https://elsewhere.example.org/x.git" }, { repoId: 5, branch: "--upload-pack=x" }, { repoId: 5, branch: "a..b" }])
      expect(oneOffScanInputSchema.safeParse({ serverId, ...bad }).success).toBe(false);
  });
});
