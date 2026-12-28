import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { expect } from "vitest";
import type { ProjectSource, VulnSeverity } from "@sbom/shared";
import { buildApp } from "../../src/app.js";
import { loadConfig } from "../../src/config.js";
import type { Database } from "../../src/db/client.js";
import * as schema from "../../src/db/schema.js";
import { sha256Hex } from "../../src/lib/crypto.js";
import { resetGitlabPoliteness } from "../../src/modules/repositories/gitlab-client.js";
import { source } from "../../src/modules/source/index.js";
import type { ParsedFinding, ScannablePackage } from "../../src/services/scanner/index.js";

/**
 * The whole server on a database of its own, a made-up GitLab, and a scanner that says what the test
 * wants. Needs TEST_DATABASE_URL, a PostgreSQL server where databases may be created.
 */
export const SERVER = process.env.TEST_DATABASE_URL;
const migrations = fileURLToPath(new URL("../../drizzle", import.meta.url));

export type Files = Record<string, string | { link: string }>;
export type Mood = "well" | "down" | "slow" | 401 | 403 | 404 | 429 | 500;

let round = 0;
/** A commit id, different in every test: what a commit holds never changes, so the reader remembers it. */
export const commit = (n: number): string => sha256Hex(`commit ${round} ${n}`).slice(0, 40);

/** A package-lock.json with these packages, and the package.json beside it. */
export function npmProject(packages: Record<string, string>, dev: Record<string, string> = {}, folder = ""): Files {
  const at = folder ? `${folder}/` : "";
  const entry = (list: Record<string, string>, extra: object) =>
    Object.entries(list).map(([n, v]) => [`node_modules/${n}`, { version: v, resolved: `https://user:hidden@packages.example.com/${n}`, ...extra }]);
  return {
    [`${at}package.json`]: JSON.stringify({ name: "example", dependencies: packages, devDependencies: dev }),
    [`${at}package-lock.json`]: JSON.stringify({
      name: "example", lockfileVersion: 3,
      packages: { "": { name: "example" }, ...Object.fromEntries([...entry(packages, {}), ...entry(dev, { dev: true })]) },
    }),
  };
}

export interface FakeRepository {
  path: string;
  commits: Map<string, Files>;
  archived?: boolean;
  personal?: boolean;
  /** Default "main"; null: none, undefined left out as for a token that may not see the code. */
  branch?: string | null;
  activity?: string;
  /** Refuses the code with 403. */
  closed?: boolean;
  about?: object;
  languages?: Record<string, number>;
}

export class FakeGitlab {
  readonly repositories = new Map<number, FakeRepository>();
  /** Also lists folders, as GitLab does, and takes `path`. */
  folders = false;
  tokenExpires: string | null = "2030-01-01";
  groups = new Map<number, string>();
  /** The full address of every request, with its query. */
  asked: string[] = [];
  /** Called before each answer; what it returns is the answer instead. */
  before: ((path: string) => Mood | void) | null = null;
  mood: Mood = "well";
  requests: string[] = [];
  /** A commit asked for by this id is answered with another one, as for a branch of that name. */
  otherCommit: string | null = null;
  readonly token = "good";
  private readonly server = http.createServer((req, res) => this.answer(req, res));
  url = "";

  async start(): Promise<void> {
    await new Promise<void>((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }
  stop(): void {
    this.server.closeAllConnections();
    this.server.close();
  }
  repository(id: number, name: string): void {
    this.repositories.set(id, { path: name, commits: new Map() });
  }
  push(id: number, sha: string, files: Files): void {
    this.repositories.get(id)!.commits.set(sha, files);
  }

  private answer(req: http.IncomingMessage, res: http.ServerResponse): void {
    const url = new URL(req.url!, "http://x");
    const asked = decodeURIComponent(url.pathname.replace("/api/v4", ""));
    this.requests.push(asked);
    this.asked.push(`${asked}${decodeURIComponent(url.search)}`);
    const mood = this.before?.(asked) ?? this.mood;
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(body));
    };
    if (mood === "down") return void req.socket.destroy();
    if (mood === "slow") return;
    if (mood === 429) return json(429, { message: "Retry later" }, { "retry-after": "1" });
    if (typeof mood === "number") return json(mood, { message: `${mood}` });
    if (req.headers["private-token"] !== this.token) return json(401, { message: "401 Unauthorized" });
    if (asked === "/personal_access_tokens/self") return json(200, { scopes: ["read_api"], expires_at: this.tokenExpires });
    const group = /^\/groups\/(\d+)$/.exec(asked);
    if (group) return this.groups.has(Number(group[1])) ? json(200, { id: Number(group[1]), full_path: this.groups.get(Number(group[1])) }) : json(404, { message: "404 Group Not Found" });
    const about = (id: number, r: FakeRepository) => ({
      id, name: r.path.split("/").pop(), path_with_namespace: r.path, web_url: `${this.url}/${r.path}`,
      ...("branch" in r && r.branch === undefined ? {} : { default_branch: r.branch === undefined ? "main" : r.branch }),
      last_activity_at: r.activity ?? "2026-11-01T00:00:00Z", namespace: { kind: r.personal ? "user" : "group" }, ...r.about,
    });
    if (asked === "/projects") {
      const all = [...this.repositories].filter(([, r]) => String(r.archived === true) === (url.searchParams.get("archived") ?? "false"));
      const page = Number(url.searchParams.get("page") ?? 1), per = Number(url.searchParams.get("per_page") ?? 20);
      return json(200, all.slice((page - 1) * per, page * per).map(([id, r]) => about(id, r)), { "x-total": String(all.length), "x-next-page": page * per < all.length ? String(page + 1) : "" });
    }
    const parts = url.pathname.replace("/api/v4/projects/", "").split("/").map(decodeURIComponent);
    const found = [...this.repositories].find(([id, r]) => String(id) === parts[0] || r.path === parts[0]);
    if (!found) return json(404, { message: "404 Project Not Found" });
    const [id, repo] = found;
    if (parts.length === 1) {
      return json(200, { ...about(id, repo), archived: repo.archived === true });
    }
    if (parts[1] === "languages") return repo.closed ? json(403, { message: "403 Forbidden" }) : json(200, repo.languages ?? {});
    if (repo.closed) return json(403, { message: "403 Forbidden" });
    if (parts[2] === "commits" && parts.length === 3) {
      if (repo.branch === null) return json(404, { message: "404 Reference Not Found" });
      return json(200, [...repo.commits.keys()].slice(-1).map((sha) => ({ id: sha })));
    }
    if (parts[2] === "commits") {
      return repo.commits.has(parts[3]!) ? json(200, { id: this.otherCommit ?? parts[3] }) : json(404, { message: "404 Commit Not Found" });
    }
    const files = repo.commits.get(url.searchParams.get("ref") ?? "");
    if (!files) return json(404, { message: "404 Tree Not Found" });
    if (parts[2] === "tree") {
      const page = Number(url.searchParams.get("page") ?? 1);
      const all = Object.entries(files)
        .filter(([p]) => url.searchParams.get("recursive") === "true" || !p.includes("/"))
        .map(([p, c]) => ({ path: p, name: p.split("/").pop(), type: "blob", mode: typeof c === "string" ? "100644" : "120000" }));
      if (this.folders) {
        const folder = url.searchParams.get("path") ?? "";
        const at = folder ? `${folder}/` : "";
        const trees = new Set(Object.keys(files).flatMap((p) => p.split("/").slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join("/"))));
        const deep = url.searchParams.get("recursive") === "true";
        const inside = (p: string) => p.startsWith(at) && (deep || !p.slice(at.length).includes("/"));
        const list = [
          ...[...trees].filter(inside).map((p) => ({ path: p, type: "tree", mode: "040000" })),
          ...Object.entries(files).filter(([p]) => inside(p)).map(([p, c]) => ({ path: p, type: "blob", mode: typeof c === "string" ? "100644" : "120000" })),
        ].sort((a, b) => (a.path < b.path ? -1 : 1));
        return json(200, list.slice((page - 1) * 100, page * 100), { "x-next-page": page * 100 < list.length ? String(page + 1) : "" });
      }
      return json(200, all.slice((page - 1) * 100, page * 100), { "x-next-page": page * 100 < all.length ? String(page + 1) : "" });
    }
    const file = files[parts[3]!];
    if (typeof file !== "string") return json(404, { message: "404 File Not Found" });
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(file);
  }
}

/** What the scanner knows: by package name, or name@version. */
export type Known = Record<string, { id: string; severity: VulnSeverity; kev?: boolean; fix?: string }>;

export interface Build {
  scanId: string;
  projectId: string;
  environmentId: string;
}

export class Lab {
  readonly gitlab = new FakeGitlab();
  known: Known = {};
  /** Fixed answers of the scanners for a package, instead of `known`. */
  answers: ((p: ScannablePackage) => Partial<ParsedFinding>[]) | null = null;
  /** Runs once while the scanner is busy with a check, before its answer is stored. */
  during: (() => Promise<void>) | null = null;
  app!: FastifyInstance;
  db!: Database;
  pool!: pg.Pool;
  serverId = "";
  /** The CVE List's archive, and limits that a small one passes. */
  cveUrl = "http://127.0.0.1:9/";
  cveLimits: object = { leastPublished: 1, leastKept: 1 };
  /** Where the public lists of versions come from. Nobody, unless a test says so. */
  registryUrl = "http://127.0.0.1:9";
  environmentId = "";
  cookies: Record<string, string> = {};
  private readonly name = `sbom_test_${randomBytes(6).toString("hex")}`;
  private url = "";
  private readonly blobs = mkdtempSync(path.join(tmpdir(), "sbom-source-"));
  readonly uploadToken = randomBytes(24).toString("hex");

  private async admin(statement: string): Promise<void> {
    const client = new pg.Client({ connectionString: SERVER });
    await client.connect();
    try {
      await client.query(statement);
    } finally {
      await client.end();
    }
  }

  async open(): Promise<void> {
    await this.gitlab.start();
    await this.admin(`CREATE DATABASE ${this.name}`);
    const address = new URL(SERVER!);
    address.pathname = `/${this.name}`;
    this.url = address.toString();
    this.pool = new pg.Pool({ connectionString: this.url, max: 8 });
    this.db = drizzle(this.pool, { schema }) as never;
    await migrate(this.db as never, { migrationsFolder: migrations });
    this.environmentId = (await this.one(sql`SELECT id FROM environment ORDER BY stage_order LIMIT 1`)
      ?? await this.one(sql`INSERT INTO environment (name, stage_order) VALUES ('Test', 1) RETURNING id`)).id;
    await this.start();
    this.cookies = await this.signIn("admin@example.com", "admin");
    await this.app.ctx.settings.updateVulnSettings({ enabled: true }, null);
    this.serverId = (await this.call("POST", "/admin/repositories/servers", { name: "GitLab", url: this.gitlab.url, token: this.gitlab.token })).server.id;
  }

  /** Starts the server; again after `app.close()`, as after a restart. */
  async start(): Promise<void> {
    const built = new Date("2026-12-01T00:00:00Z");
    this.app = await buildApp({
      db: this.db,
      config: loadConfig({
        DATABASE_URL: this.url, NODE_ENV: "test", LOG_LEVEL: process.env.TEST_LOG ?? "silent", SESSION_SECRET: randomBytes(32).toString("hex"),
        SECRETS_KEY: "test-secrets-key-0123456789abcdef0123456789", PUBLIC_URL: "https://sbom.example.com",
        BLOB_STORE_DRIVER: "fs", BLOB_STORE_FS_ROOT: this.blobs, INGEST_TOKENS: `ci:${this.uploadToken}`,
        CVE_RECORDS_URL: this.cveUrl, PUBLIC_VERSIONS_URL: this.registryUrl, PUBLIC_VERSIONS_PYPI_URL: this.registryUrl, PUBLIC_VERSIONS_PACKAGIST_URL: this.registryUrl, PUBLIC_VERSIONS_GO_URL: this.registryUrl,
      }),
      cveLimits: this.cveLimits,
      versionLimits: { pauseMs: 0, registry: { bytes: 2_000_000, ms: 1000 } },
      scanner: {
        name: "grype",
        availability: async () => ({ available: true, version: "test", path: null, resolvedBy: null, supportedDbSchema: null, attempts: [] }),
        dbStatus: async () => ({ present: true, builtAt: built, schemaVersion: "6", error: null }),
        watermark: async () => built,
        match: async (packages: ScannablePackage[]) => {
          const findings = packages.flatMap((p) => this.findingsOf(p));
          const during = this.during;
          this.during = null;
          await during?.();
          return { findings, submittedComponentIds: packages.map((p) => p.componentId), unmappedFindings: 0, dbBuiltAt: built };
        },
      } as never,
    });
  }

  private findingsOf(p: ScannablePackage): ParsedFinding[] {
    const said = this.known[`${p.name}@${p.version}`] ?? this.known[p.name];
    const answers: Partial<ParsedFinding>[] = this.answers?.(p) ?? (said
      ? [{ vulnerabilityId: said.id, knownExploited: said.kev ?? false, fixState: said.fix ? "fixed" : "unknown", fixVersions: said.fix ? [said.fix] : [], severity: said.severity }]
      : []);
    return answers.map((answer) => ({
      componentId: p.componentId, vulnerabilityId: "CVE-2099-1", aliases: [], cvssBaseScore: null, cvssVector: null, epssScore: null,
      epssPercentile: null, knownExploited: false, description: null, summary: null, cwes: [], dataSource: null, namespace: null,
      urls: [], fixState: "unknown", fixVersions: [], matchType: null, source: "grype", affectedRange: null, severity: "medium", ...answer,
    }));
  }

  async close(): Promise<void> {
    await this.app?.close();
    this.gitlab.stop();
    await this.pool?.end();
    await this.admin(`DROP DATABASE IF EXISTS ${this.name} WITH (FORCE)`);
  }

  /** Nothing but the server, the settings and the administrator. */
  async clean(): Promise<void> {
    await this.settled();
    round++;
    this.gitlab.mood = "well";
    this.gitlab.otherCommit = null;
    this.gitlab.repositories.clear();
    this.gitlab.requests = [];
    this.gitlab.asked = [];
    this.gitlab.before = null;
    this.gitlab.folders = false;
    this.gitlab.tokenExpires = "2030-01-01";
    this.gitlab.groups.clear();
    this.known = {};
    this.answers = null;
    resetGitlabPoliteness();
    await this.db.execute(sql`TRUNCATE project, project_instance, scan, component, vulnerability, vuln_finding_span, vuln_snapshot_day,
      source_lock_file, source_project, source_choice, repository_link_suggestion, repository_list, repository_look, repository_round, repository_packages, malicious_package, build_package, build_list, advisory_affected, cve_record, cve_record_new, cve_record_change, cve_record_load, package_versions CASCADE`);
    await this.db.execute(sql`UPDATE repository_server SET listed_at = NULL, last_test = NULL`);
    await this.db.execute(sql`DELETE FROM setting WHERE key IN ('repositories.source', 'repositories.look', 'repositories.packages', 'repositories.build_packages', 'repositories.suggestions', 'repositories.check', 'vuln.fix_sources', 'vuln.package_repository', 'vulnerabilities.fixes')`);
  }

  async one(query: ReturnType<typeof sql>): Promise<any> {
    return (await this.db.execute(query)).rows[0];
  }
  async all(query: ReturnType<typeof sql>): Promise<any[]> {
    return (await this.db.execute(query)).rows;
  }

  async signIn(email: string, role: "admin" | "viewer"): Promise<Record<string, string>> {
    const user = await this.one(sql`INSERT INTO "user" (email, role) VALUES (${email}, ${role}) RETURNING id`);
    return { sbom_session: (await this.app.ctx.sessions.create(user.id)).token };
  }

  async send(method: "GET" | "POST" | "PUT" | "DELETE", address: string, body?: object, cookies = this.cookies) {
    return this.app.inject({ method, url: `/api/v1${address}`, cookies, ...(body ? { payload: body } : {}) });
  }
  async call(method: "GET" | "POST" | "PUT" | "DELETE", address: string, body?: object): Promise<any> {
    const res = await this.send(method, address, body);
    expect(res.statusCode, `${method} ${address}: ${res.body.slice(0, 400)}`).toBeLessThan(300);
    return res.body ? res.json() : null;
  }
  get = (address: string): Promise<any> => this.call("GET", address);

  switchTo(mode: "off" | "chosen" | "all", projectIds?: string[]): Promise<any> {
    return this.call("PUT", "/admin/repositories/source/settings", { mode, ...(projectIds ? { projectIds } : {}) });
  }
  link(projectId: string, repoId: number): Promise<any> {
    return this.call("POST", "/admin/repositories/links", { projectId, serverId: this.serverId, repoId });
  }

  /** Uploads as a pipeline does. `image`: the npm packages of the image. */
  async upload(app: string, image: Record<string, string>, fields: Record<string, string> = {}) {
    return this.uploadPackages(app, [
      { type: "library", name: "base-files", version: "12", purl: "pkg:deb/debian/base-files@12" },
      ...Object.entries(image).map(([name, version]) => ({ type: "library", name, version, purl: `pkg:npm/${name.replace("@", "%40")}@${version}` })),
    ], fields);
  }

  /** The same with the packages as an SBOM writes them. */
  async uploadPackages(app: string, components: object[], fields: Record<string, string> = {}) {
    const boundary = "----test";
    const sbom = JSON.stringify({
      bomFormat: "CycloneDX", specVersion: "1.6", version: 1, serialNumber: `urn:uuid:${randomBytes(8).toString("hex")}`, components,
    });
    const part = (name: string, value: string, file = "") => `--${boundary}\r\nContent-Disposition: form-data; name="${name}"${file}\r\n\r\n${value}\r\n`;
    const all: Record<string, string> = { app_name: app, environment: this.environmentId, ...fields };
    return this.app.inject({
      method: "POST", url: "/api/v1/scans",
      headers: { authorization: `Bearer ${this.uploadToken}`, "content-type": `multipart/form-data; boundary=${boundary}` },
      payload: Object.entries(all).map(([k, v]) => part(k, v)).join("") + part("sbom", sbom, `; filename="sbom.json"`) + `--${boundary}--\r\n`,
    });
  }

  /** Uploads and waits until everything that follows is done. */
  async build(app: string, image: Record<string, string>, fields: Record<string, string> = {}): Promise<Build> {
    return this.stored(await this.upload(app, image, fields));
  }

  async buildPackages(app: string, components: object[], fields: Record<string, string> = {}): Promise<Build> {
    return this.stored(await this.uploadPackages(app, components, fields));
  }

  private async stored(res: Awaited<ReturnType<Lab["upload"]>>): Promise<Build> {
    expect(res.statusCode, res.body).toBe(201);
    await this.settled();
    const { scanId, projectId, environmentId } = res.json();
    return { scanId, projectId, environmentId };
  }

  /** Sources read, packages checked, builds counted. */
  async settled(): Promise<void> {
    for (let i = 0; i < 400; i++) {
      await source().service.idle();
      // Asking while one runs makes it go round once more: on a busy computer it would never end.
      if (!this.app.ctx.sweep.isRunning) await this.app.ctx.sweep.sweepNew("test");
      const waiting = await this.one(sql`
        SELECT (SELECT count(*) FROM scan WHERE vuln_status <> 'scanned') + (SELECT count(*) FROM scan_source WHERE state = 'checking' AND next_attempt_at <= now()) AS n`);
      if (Number(waiting.n) === 0 && !this.app.ctx.sweep.isRunning) return;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    throw new Error("still busy");
  }

  async sourceOf(b: Build): Promise<ProjectSource> {
    return this.get(`/projects/${b.projectId}/environments/${b.environmentId}/source`);
  }
  /** `name@version` with where each npm package of a build was seen. */
  async packagesOf(b: Build): Promise<Record<string, string>> {
    const rows = await this.all(sql`
      SELECT c.name || '@' || c.version AS k, sc.in_image, sc.source_paths FROM scan_component sc JOIN component c ON c.id = sc.component_id
       WHERE sc.scan_id = ${b.scanId}::uuid AND c.ecosystem = 'npm' ORDER BY 1`);
    return Object.fromEntries(rows.map((r) => [r.k, r.in_image ? (r.source_paths ? "both" : "image") : "source"]));
  }
}
