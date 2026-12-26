import { asc, eq, sql } from "drizzle-orm";
import {
  REPOSITORY_SEARCH_PAGE_SIZE,
  type RepositoryDiagnosis,
  type RepositoryHit,
  type RepositoryServer,
  type RepositorySearchResult,
  type RepositoryServerKind,
} from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { repositoryServer } from "../../db/schema.js";
import { trustedCertificates } from "../../lib/ca-certificates.js";
import { BadRequestError, ConflictError, NotFoundError, isPgError, PG_UNIQUE_VIOLATION } from "../../lib/errors.js";
import { openSecret, sealSecret } from "../../lib/secret-box.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { gitlabGet, GitlabError, headerNumber, isProject, refusal, toHit, type GitlabTarget } from "./gitlab-client.js";

/** How long a search page is kept, so typing back and forth or paging back asks GitLab once. */
const SEARCH_KEPT_MS = 2 * 60_000;
const SEARCHES_KEPT = 200;

type ServerRow = typeof repositoryServer.$inferSelect;

/** A page as GitLab gave it, before links here are added. */
export type RepositorySearchPage = Omit<RepositorySearchResult, "items"> & { items: RepositoryHit[] };

/** One repository as GitLab describes it in full: with whether it is archived or being deleted. */
export interface RepositoryDetail extends RepositoryHit {
  archived: boolean;
  /** The day GitLab will delete it, when it is marked for deletion. */
  pendingDeletionOn: string | null;
}

/** What to do about each failed step, in plain words. */
const HINTS: Partial<Record<RepositoryDiagnosis["code"], string>> = {
  secrets_key_missing: "Set SECRETS_KEY in the installation's .env and restart, then save the token again.",
  unreachable: "Check the address, and that this server may reach GitLab (a firewall rule may be needed).",
  timeout: "GitLab may be busy, or a firewall drops the connection. Check that this server may reach it.",
  tls_untrusted: "Paste your organization's CA certificate in the CA certificate box, or put it in the installation's ca folder.",
  tls_failed: "Use the name the certificate was issued for in the address, or renew the certificate.",
  not_gitlab: "Use the address you open GitLab at in the browser, such as https://gitlab.example.com.",
  token_rejected: "Create a new token in GitLab (User settings, Access tokens) with the read_api scope and paste it.",
  token_expired: "Create a new token in GitLab with the read_api scope and paste it.",
  token_no_read: "The token needs the read_api scope.",
  rate_limited: "Wait a minute and try again.",
  server_error: "Try again later; if it keeps failing, GitLab's own logs say why.",
};

function diagnosis(code: RepositoryDiagnosis["code"], summary: string, detail: string | null, extra: Partial<RepositoryDiagnosis> = {}): RepositoryDiagnosis {
  return { ok: code === "ok", code, summary, hint: HINTS[code] ?? null, detail, at: new Date().toISOString(), ...extra };
}

/**
 * Repository servers (GitLab first): adding, changing and testing them, and searching their
 * repositories by name. Read only: the platform never writes to a server.
 */
export class RepositoryServersService {
  private readonly found = new Map<string, { at: number; result: Promise<RepositorySearchPage> }>();

  private afterConnection: ((serverId: string) => void) | null = null;

  constructor(private readonly deps: { db: Database; config: Config; audit: AuditService }) {}

  /** Called after a server's address, token or certificate changed, or its connection was tested well. */
  setAfterConnection(hook: (serverId: string) => void): void {
    this.afterConnection = hook;
  }

  // ---- servers ---------------------------------------------------------------------------------

  async list(): Promise<RepositoryServer[]> {
    const rows = await this.deps.db.select().from(repositoryServer).orderBy(asc(sql`lower(${repositoryServer.name})`));
    return rows.map((r) => this.view(r));
  }

  async create(
    input: { kind: RepositoryServerKind; name: string; url: string; token: string; caCertificate: string },
    actor: Actor,
  ): Promise<RepositoryServer> {
    const [row] = await this.unique(() =>
      this.deps.db
        .insert(repositoryServer)
        .values({
          kind: input.kind,
          name: input.name,
          url: input.url,
          tokenSealed: this.seal(input.token),
          caCertificate: input.caCertificate || null,
          createdByUserId: actor.id ?? null,
        })
        .returning(),
    );
    await this.deps.audit.record({
      actor,
      action: "repository_server.create",
      targetType: "repository_server",
      targetId: row!.id,
      metadata: { name: row!.name, kind: row!.kind, url: row!.url },
    });
    return this.view(row!);
  }

  /** Any change to the connection clears the last test: it described the connection as it was. */
  async update(
    id: string,
    input: { name?: string | undefined; url?: string | undefined; token?: string | undefined; caCertificate?: string | undefined },
    actor: Actor,
  ): Promise<RepositoryServer> {
    const current = await this.row(id);
    const connectionChanged =
      (input.url !== undefined && input.url !== current.url) ||
      input.token !== undefined ||
      (input.caCertificate !== undefined && (input.caCertificate || null) !== current.caCertificate);
    const [row] = await this.unique(() =>
      this.deps.db
        .update(repositoryServer)
        .set({
          ...(input.name !== undefined ? { name: input.name } : {}),
          ...(input.url !== undefined ? { url: input.url } : {}),
          ...(input.token !== undefined ? { tokenSealed: this.seal(input.token) } : {}),
          ...(input.caCertificate !== undefined ? { caCertificate: input.caCertificate || null } : {}),
          ...(connectionChanged ? { lastTest: null } : {}),
          updatedAt: new Date(),
        })
        .where(eq(repositoryServer.id, id))
        .returning(),
    );
    if (connectionChanged) {
      this.forgetSearches(id);
      this.afterConnection?.(id);
    }
    await this.deps.audit.record({
      actor,
      action: "repository_server.update",
      targetType: "repository_server",
      targetId: id,
      // Never the token: only that it changed.
      metadata: {
        name: row!.name,
        ...(input.name !== undefined && input.name !== current.name ? { renamedFrom: current.name } : {}),
        ...(input.url !== undefined && input.url !== current.url ? { url: input.url, urlBefore: current.url } : {}),
        ...(input.token !== undefined ? { tokenChanged: true } : {}),
        ...(input.caCertificate !== undefined && (input.caCertificate || null) !== current.caCertificate ? { caCertificateChanged: true } : {}),
      },
    });
    return this.view(row!);
  }

  async remove(id: string, actor: Actor): Promise<void> {
    const current = await this.row(id);
    await this.deps.db.delete(repositoryServer).where(eq(repositoryServer.id, id));
    this.forgetSearches(id);
    await this.deps.audit.record({
      actor,
      action: "repository_server.delete",
      targetType: "repository_server",
      targetId: id,
      metadata: { name: current.name, url: current.url },
    });
  }

  // ---- testing ---------------------------------------------------------------------------------

  /**
   * Tests a saved server (and keeps the result for the screen), or a form as typed (kept nowhere).
   * Four light requests: the version, the token's own details, the account, and one repository.
   */
  async test(request: {
    id?: string | undefined;
    connection?: { kind: RepositoryServerKind; url: string; token?: string | undefined; caCertificate: string } | undefined;
  }): Promise<RepositoryDiagnosis> {
    const saved = request.id ? await this.row(request.id) : null;
    if (!saved && !request.connection) throw new BadRequestError("Name a saved server (id) or give a connection to test.");
    let target: GitlabTarget;
    try {
      target = request.connection
        ? {
            url: request.connection.url,
            token: request.connection.token || (saved ? this.open(saved.tokenSealed) : ""),
            ca: this.ca(request.connection.caCertificate),
          }
        : this.target(saved!);
    } catch (error) {
      if (error instanceof GitlabError) return diagnosis(error.code, error.message, error.detail);
      throw error;
    }
    if (!target.token) return diagnosis("token_rejected", "No token was given.", null);
    const result = await this.runTest(target);
    if (saved && !request.connection) {
      await this.deps.db.update(repositoryServer).set({ lastTest: result }).where(eq(repositoryServer.id, saved.id));
      if (result.ok) this.afterConnection?.(saved.id);
    }
    return result;
  }

  private async runTest(target: GitlabTarget): Promise<RepositoryDiagnosis> {
    const unencrypted = target.url.toLowerCase().startsWith("http://");
    try {
      const version = await gitlabGet(target, "/version");
      const refused = refusal(version);
      if (refused) throw refused;
      const v = version.body as { version?: string } | null;
      if (!v?.version) throw new GitlabError("not_gitlab", "No GitLab API answers at this address.", "no version in the answer");

      // The token's own details: scopes and expiry. Older GitLab lacks this; then only the account.
      const self = await gitlabGet(target, "/personal_access_tokens/self").catch(() => null);
      const token = self && self.status === 200 ? (self.body as { scopes?: string[]; expires_at?: string | null }) : null;
      const scopes = token?.scopes ?? null;
      const user = await gitlabGet(target, "/user").catch(() => null);
      const username = user && user.status === 200 ? ((user.body as { username?: string }).username ?? null) : null;

      const projects = await gitlabGet(target, "/projects", { simple: true, per_page: 1 });
      const refusedList = refusal(projects);
      if (refusedList) throw refusedList;
      const count = headerNumber(projects, "x-total");

      const canWrite = !!scopes?.some((s) => s === "api" || s === "write_repository");
      const what =
        count === null ? "can read its repositories" : `can read ${count.toLocaleString("en-US")} ${count === 1 ? "repository" : "repositories"}`;
      return diagnosis(
        "ok",
        `Connected to GitLab ${v.version}${username ? ` as ${username}` : ""}; the token ${what}.`,
        null,
        {
          gitlabVersion: v.version,
          tokenUser: username,
          tokenScopes: scopes,
          tokenExpiresAt: token?.expires_at ?? null,
          tokenCanWrite: canWrite,
          unencrypted,
        },
      );
    } catch (error) {
      if (error instanceof GitlabError) return diagnosis(error.code, error.message, error.detail, { unencrypted });
      return diagnosis("server_error", "The test stopped on an unexpected error.", error instanceof Error ? error.message : String(error), { unencrypted });
    }
  }

  // ---- searching -------------------------------------------------------------------------------

  /**
   * One page of the server's repositories whose names contain `q`, as GitLab ranks them. An
   * address or a path (anything with a slash) is looked up directly instead: one request.
   *
   * A page is kept two minutes, and the same search asked twice at once is sent to GitLab once.
   */
  async search(serverId: string, q: string, page: number): Promise<RepositorySearchPage> {
    const server = await this.row(serverId);
    const now = Date.now();
    for (const [key, entry] of this.found) if (now - entry.at > SEARCH_KEPT_MS) this.found.delete(key);
    const key = `${serverId}|${q.trim().toLowerCase()}|${page}`;
    const kept = this.found.get(key);
    if (kept) return kept.result;
    const result = this.ask(server, q.trim(), page);
    result.catch(() => this.found.delete(key));
    this.found.set(key, { at: now, result });
    while (this.found.size > SEARCHES_KEPT) this.found.delete(this.found.keys().next().value!);
    return result;
  }

  private async ask(server: ServerRow, q: string, page: number): Promise<RepositorySearchPage> {
    const target = this.target(server);
    const path = pathIn(q, server.url);
    if (path) {
      const answer = await gitlabGet(target, `/projects/${encodeURIComponent(path)}`);
      if (answer.status === 404) return { items: [], page: 1, pageSize: REPOSITORY_SEARCH_PAGE_SIZE, total: 0, hasNext: false, exact: true };
      const refused = refusal(answer);
      if (refused) throw refused;
      const items = isProject(answer.body) ? [toHit(answer.body)] : [];
      return { items, page: 1, pageSize: REPOSITORY_SEARCH_PAGE_SIZE, total: items.length, hasNext: false, exact: true };
    }
    const query = { search: q, simple: true, per_page: REPOSITORY_SEARCH_PAGE_SIZE, page, order_by: "similarity" };
    let answer = await gitlabGet(target, "/projects", query);
    // GitLab older than 14.1 does not rank by similarity: ask again in its own order.
    if (answer.status === 400) {
      const { order_by: _ignored, ...plain } = query;
      answer = await gitlabGet(target, "/projects", plain);
    }
    const refused = refusal(answer);
    if (refused) throw refused;
    const items = Array.isArray(answer.body) ? answer.body.filter(isProject).map(toHit) : [];
    const next = headerNumber(answer, "x-next-page");
    return {
      items,
      page,
      pageSize: REPOSITORY_SEARCH_PAGE_SIZE,
      total: headerNumber(answer, "x-total"),
      hasNext: next !== null ? next > page : items.length === REPOSITORY_SEARCH_PAGE_SIZE,
      exact: false,
    };
  }

  /**
   * One repository by its id, in full (archived, marked for deletion). Null when GitLab says it
   * does not exist, which also covers one the token can no longer see: GitLab answers both alike.
   */
  async repository(serverId: string, idOrPath: number | string): Promise<RepositoryDetail | null> {
    const ref = typeof idOrPath === "number" ? String(idOrPath) : encodeURIComponent(idOrPath);
    const answer = await gitlabGet(this.target(await this.row(serverId)), `/projects/${ref}`);
    if (answer.status === 404) return null;
    const refused = refusal(answer);
    if (refused) throw refused;
    if (!isProject(answer.body)) return null;
    const body = answer.body as { archived?: boolean; marked_for_deletion_on?: string | null; marked_for_deletion_at?: string | null };
    return {
      ...toHit(answer.body),
      archived: body.archived === true,
      pendingDeletionOn: body.marked_for_deletion_on ?? body.marked_for_deletion_at ?? null,
    };
  }

  /** Whether a repository holds a commit: one light request. */
  async hasCommit(serverId: string, repoId: number, sha: string): Promise<boolean> {
    const answer = await gitlabGet(this.target(await this.row(serverId)), `/projects/${repoId}/repository/commits/${encodeURIComponent(sha)}`, {
      stats: false,
    });
    if (answer.status === 404) return false;
    const refused = refusal(answer);
    if (refused) throw refused;
    return true;
  }

  /**
   * A saved server's address, token and trusted certificates, for secret scanning: git downloads
   * a repository over the same connection the API calls use. Never leaves the server.
   */
  async connection(serverId: string): Promise<GitlabTarget> {
    return this.target(await this.row(serverId));
  }

  /** The saved servers, for jobs that go through each. */
  async rows(): Promise<ServerRow[]> {
    return this.deps.db.select().from(repositoryServer).orderBy(asc(repositoryServer.createdAt));
  }

  private forgetSearches(serverId: string): void {
    for (const key of this.found.keys()) if (key.startsWith(`${serverId}|`)) this.found.delete(key);
  }

  // ---- helpers ---------------------------------------------------------------------------------

  async row(id: string): Promise<ServerRow> {
    const [row] = await this.deps.db.select().from(repositoryServer).where(eq(repositoryServer.id, id));
    if (!row) throw new NotFoundError("Repository server");
    return row;
  }

  private target(row: ServerRow): GitlabTarget {
    return { url: row.url, token: this.open(row.tokenSealed), ca: this.ca(row.caCertificate) };
  }

  private ca(pasted: string | null | undefined): string[] {
    return trustedCertificates(this.deps.config.GRYPE_DB_CA_DIR || null, pasted);
  }

  private seal(token: string): string {
    const key = this.deps.config.SECRETS_KEY;
    if (!key) {
      throw new BadRequestError(
        "SECRETS_KEY is not set on this installation, so the token cannot be stored. Add it to .env and restart, then save again.",
      );
    }
    return sealSecret(token, key);
  }

  private open(envelope: string): string {
    const key = this.deps.config.SECRETS_KEY;
    if (!key) throw new GitlabError("secrets_key_missing", "SECRETS_KEY is not set, so the stored token cannot be read.");
    try {
      return openSecret(envelope, key);
    } catch {
      throw new GitlabError("secrets_key_missing", "The stored token cannot be read: SECRETS_KEY has changed since it was saved.");
    }
  }

  private async unique<T>(write: () => Promise<T>): Promise<T> {
    try {
      return await write();
    } catch (error) {
      if (isPgError(error, PG_UNIQUE_VIOLATION)) throw new ConflictError("A server with this name exists already.");
      throw error;
    }
  }

  private view(r: ServerRow): RepositoryServer {
    return {
      id: r.id,
      kind: r.kind as RepositoryServerKind,
      name: r.name,
      url: r.url,
      tokenConfigured: r.tokenSealed !== "",
      caCertificate: r.caCertificate,
      lastTest: (r.lastTest as RepositoryDiagnosis | null) ?? null,
      createdAt: r.createdAt.toISOString(),
      updatedAt: r.updatedAt.toISOString(),
    };
  }
}

/**
 * The repository path in what was typed, when it is an address or a path rather than a name:
 * https://gitlab.example.com/payments/billing.git, .../payments/billing/-/tree/main, or
 * payments/billing. Null for a plain name.
 */
export function pathIn(q: string, serverUrl: string): string | null {
  let s = q.trim();
  if (!s.includes("/")) return null;
  const base = serverUrl.replace(/\/+$/, "");
  if (s.toLowerCase().startsWith(base.toLowerCase())) s = s.slice(base.length);
  else if (/^[a-z]+:\/\//i.test(s)) {
    try {
      s = new URL(s).pathname;
    } catch {
      return null;
    }
  } else if (/^git@/i.test(s)) s = s.replace(/^git@[^:]+:/i, "");
  s = s.split(/[?#]/)[0]!.replace(/\/-\/.*$/, "").replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
  return s.includes("/") ? s : null;
}
