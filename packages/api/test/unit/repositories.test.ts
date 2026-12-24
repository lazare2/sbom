import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { resetGitlabPoliteness } from "../../src/modules/repositories/gitlab-client.js";
import { pathIn, RepositoryServersService } from "../../src/modules/repositories/repositories.service.js";
import { sealSecret } from "../../src/lib/secret-box.js";

const KEY = "test-secrets-key-0123456789abcdef0123456789";
const projects = Array.from({ length: 45 }, (_, i) => ({
  id: 1000 + i,
  name: `billing-${String(i).padStart(2, "0")}`,
  path_with_namespace: `payments/billing-${String(i).padStart(2, "0")}`,
  web_url: `http://gitlab.test/payments/billing-${String(i).padStart(2, "0")}`,
  description: i === 0 ? "  The first one " : null,
  default_branch: "main",
  last_activity_at: "2026-12-01T10:00:00Z",
}));

/** A small GitLab: a token "good" reads, "expired" has expired, anything else is refused. */
let requests: string[] = [];
let slowDown = false;
const server = http.createServer((req, res) => {
  const url = new URL(req.url!, "http://x");
  requests.push(`${url.pathname}${url.search}`);
  const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(status, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify(body));
  };
  if (!url.pathname.startsWith("/api/v4/")) {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end("<html>sign in</html>");
  }
  if (slowDown) return json(429, { message: "Retry later" }, { "retry-after": "30" });
  const token = req.headers["private-token"];
  if (token === "expired") return json(401, { error: "invalid_token", error_description: "Token has expired." });
  if (token !== "good") return json(401, { message: "401 Unauthorized" });
  const path = url.pathname.slice("/api/v4".length);
  if (path === "/version") return json(200, { version: "17.6.1" });
  if (path === "/personal_access_tokens/self") return json(200, { scopes: ["read_api"], expires_at: "2027-06-30" });
  if (path === "/user") return json(200, { username: "svc-sbom" });
  if (path === "/projects") {
    const q = url.searchParams.get("search") ?? "";
    const perPage = Number(url.searchParams.get("per_page") ?? 20);
    const page = Number(url.searchParams.get("page") ?? 1);
    const hits = projects.filter((p) => p.name.includes(q));
    const slice = hits.slice((page - 1) * perPage, page * perPage);
    const next = page * perPage < hits.length ? String(page + 1) : "";
    return json(200, slice, { "x-total": String(hits.length), "x-next-page": next });
  }
  const one = projects.find((p) => `/projects/${encodeURIComponent(p.path_with_namespace)}` === path);
  return one ? json(200, one) : json(404, { message: "404 Project Not Found" });
});
let base = "";

beforeAll(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => server.close());
beforeEach(() => {
  requests = [];
  slowDown = false;
  resetGitlabPoliteness();
});

function service(token = "good") {
  const row = {
    id: "5d2c6a0e-0000-4000-8000-000000000001",
    kind: "gitlab",
    name: "Main GitLab",
    url: base,
    tokenSealed: sealSecret(token, KEY),
    caCertificate: null,
    lastTest: null,
    createdByUserId: null,
    createdAt: new Date(),
    updatedAt: new Date(),
  };
  const db = { select: () => ({ from: () => ({ where: async () => [row] }) }) };
  return {
    row,
    svc: new RepositoryServersService({ db: db as never, config: { SECRETS_KEY: KEY, GRYPE_DB_CA_DIR: "" } as never, audit: {} as never }),
  };
}

describe("finding the repository path in what was typed", () => {
  const gitlab = "https://gitlab.example.com";
  it.each([
    ["billing", null],
    ["payments/billing", "payments/billing"],
    ["https://gitlab.example.com/payments/billing", "payments/billing"],
    ["https://gitlab.example.com/payments/billing.git", "payments/billing"],
    ["https://gitlab.example.com/payments/sub/billing/-/tree/main?x=1", "payments/sub/billing"],
    ["git@gitlab.example.com:payments/billing.git", "payments/billing"],
    ["https://gitlab.example.com/payments", null],
  ])("%s", (typed, path) => {
    expect(pathIn(typed, gitlab)).toBe(path);
  });
});

describe("testing a GitLab connection", () => {
  it("reports the version, the account, the scopes and how many repositories it can read", async () => {
    const { svc } = service();
    const result = await svc.test({ connection: { kind: "gitlab", url: base, token: "good", caCertificate: "" } });
    expect(result.ok).toBe(true);
    expect(result.summary).toBe("Connected to GitLab 17.6.1 as svc-sbom; the token can read 45 repositories.");
    expect([result.tokenScopes, result.tokenCanWrite, result.unencrypted]).toEqual([["read_api"], false, true]);
  });

  it("names an expired token, a refused one, and an address that is not GitLab's", async () => {
    const { svc } = service();
    const at = (token: string, url = base) => svc.test({ connection: { kind: "gitlab", url, token, caCertificate: "" } });
    expect((await at("expired")).code).toBe("token_expired");
    expect((await at("wrong")).code).toBe("token_rejected");
    expect((await at("good", `${base}/not-here`)).code).toBe("not_gitlab");
  });

  it("says when nothing answers", async () => {
    const { svc } = service();
    const result = await svc.test({ connection: { kind: "gitlab", url: "http://127.0.0.1:1", token: "good", caCertificate: "" } });
    expect(result.code).toBe("unreachable");
    expect(result.hint).toMatch(/firewall/);
  });
});

describe("searching repositories", () => {
  it("asks GitLab for one light page of 20, and keeps it", async () => {
    const { svc, row } = service();
    const first = await svc.search(row.id, "billing", 1);
    expect([first.items.length, first.total, first.hasNext, first.exact]).toEqual([20, 45, true, false]);
    expect(first.items[0]).toMatchObject({ id: 1000, path: "payments/billing-00", description: "The first one" });
    const last = await svc.search(row.id, "billing", 3);
    expect([last.items.length, last.hasNext]).toEqual([5, false]);
    await svc.search(row.id, "Billing", 1);
    expect(requests).toHaveLength(2);
    expect(requests[0]).toContain("simple=true");
    expect(requests[0]).toContain("per_page=20");
  });

  it("looks an address up directly instead of searching", async () => {
    const { svc, row } = service();
    const found = await svc.search(row.id, `${base}/payments/billing-07.git`, 1);
    expect([found.exact, found.items.map((i) => i.path)]).toEqual([true, ["payments/billing-07"]]);
    expect((await svc.search(row.id, "payments/nothing", 1)).items).toEqual([]);
    expect(requests.every((r) => !r.includes("search="))).toBe(true);
  });

  it("leaves GitLab alone after it asks to slow down", async () => {
    const { svc, row } = service();
    slowDown = true;
    await expect(svc.search(row.id, "billing", 1)).rejects.toMatchObject({ code: "rate_limited" });
    slowDown = false;
    await expect(svc.search(row.id, "billing-1", 1)).rejects.toMatchObject({ code: "rate_limited" });
    expect(requests).toHaveLength(1);
  });
});

describe("linking projects to repositories", () => {
  it("compares names loosely: case, dashes, underscores and dots do not count", async () => {
    const { sameName } = await import("../../src/modules/repositories/links.service.js");
    expect(sameName("Billing-Service", "billing_service")).toBe(true);
    expect(sameName("billing.service", "BillingService")).toBe(true);
    expect(sameName("billing-service", "billing-services")).toBe(false);
  });

  it("scores names: exact before contains before a letter or two apart, and nothing for unrelated ones", async () => {
    const { nameScore, plainName } = await import("../../src/modules/repositories/links.service.js");
    const score = (project: string, repo: string) => nameScore([plainName(project)], [plainName(repo)]);
    expect(score("Billing-Service", "billing_service")?.match).toBe("exact");
    expect(score("billing", "billing-service-api")?.match).toBe("contains");
    expect(score("billing-service", "billing-servise")?.match).toBe("similar");
    expect(score("payments-gateway", "payment-gatway")?.match).toBe("similar");
    expect(score("billing", "ledger")).toBeNull();
    // Short names do not match loosely: "api" is in too many names.
    expect(score("api", "payments-api")).toBeNull();
    expect(score("abcd", "abce")).toBeNull();
    const exact = score("billing", "billing")!.score;
    const contains = score("billing", "billing-service")!.score;
    const similar = score("billing", "bliling")?.score ?? 0;
    expect(exact).toBeGreaterThan(contains);
    expect(contains).toBeGreaterThan(similar);
    // An alias counts like the name.
    expect(nameScore([plainName("checkout"), plainName("shop-web")], [plainName("shop-web")])?.match).toBe("exact");
  });

  it("does not offer a repository that carries another project's exact name", async () => {
    const { belongsToAnother, plainName } = await import("../../src/modules/repositories/links.service.js");
    const all = new Set(["billing", "billing-service"].map(plainName));
    const service = [plainName("Billing_Service")];
    expect(belongsToAnother(service, [plainName("billing")], all)).toBe(true);
    expect(belongsToAnother(service, [plainName("billing-service")], all)).toBe(false);
    // Nobody's exact name: still worth offering to both.
    expect(belongsToAnother([plainName("billing-service-api")], [plainName("billing")], all)).toBe(false);
  });

  it("measures edit distance and gives up past the limit", async () => {
    const { editDistance } = await import("../../src/modules/repositories/links.service.js");
    expect(editDistance("kitten", "sitting", 3)).toBe(3);
    expect(editDistance("kitten", "sitting", 1)).toBe(2);
    expect(editDistance("same", "same", 0)).toBe(0);
    expect(editDistance("a", "abcdef", 2)).toBe(3);
  });

  it("reads a repository's state: archived, being deleted, or fine", async () => {
    const { stateOf } = await import("../../src/modules/repositories/links.service.js");
    const hit = { id: 1, name: "a", path: "g/a", webUrl: "u", description: null, defaultBranch: null, lastActivityAt: null };
    expect(stateOf({ ...hit, archived: false, pendingDeletionOn: null })).toBe("ok");
    expect(stateOf({ ...hit, archived: true, pendingDeletionOn: null })).toBe("archived");
    expect(stateOf({ ...hit, archived: true, pendingDeletionOn: "2027-01-07" })).toBe("pending_deletion");
  });
});

describe("repository address from an upload", () => {
  it("drops a user name and token from the address", async () => {
    const { plainRepositoryAddress } = await import("../../src/modules/source/address.js");
    expect(plainRepositoryAddress("https://jenkins:glpat-secret@gitlab.example.com/pay/api.git")).toBe("https://gitlab.example.com/pay/api.git");
    expect(plainRepositoryAddress("https://gitlab.example.com/pay/api")).toBe("https://gitlab.example.com/pay/api");
    expect(plainRepositoryAddress("git@gitlab.example.com:pay/api.git")).toBe("git@gitlab.example.com:pay/api.git");
    expect(plainRepositoryAddress(undefined)).toBeNull();
  });
});

describe("the scheduled repository check", () => {
  it("is due everyHours after the last one, or within a minute when none ran", async () => {
    const { nextRun } = await import("../../src/modules/repositories/check.service.js");
    const now = new Date("2026-12-18T12:00:00Z");
    expect(nextRun(24, null, now).toISOString()).toBe("2026-12-18T12:01:00.000Z");
    expect(nextRun(24, "2026-12-18T02:00:00Z", now).toISOString()).toBe("2026-12-19T02:00:00.000Z");
    expect(nextRun(6, "2026-12-17T02:00:00Z", now).toISOString()).toBe("2026-12-18T12:01:00.000Z");
  });

  it("defaults to every night with suggestions, and refuses other intervals", async () => {
    const { repositoryCheckSettingsSchema } = await import("@sbom/shared");
    expect(repositoryCheckSettingsSchema.parse({})).toEqual({ enabled: true, everyHours: 24, lookForSuggestions: true });
    expect(repositoryCheckSettingsSchema.safeParse({ everyHours: 5 }).success).toBe(false);
  });
});
