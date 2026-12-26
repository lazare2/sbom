import { and, eq, inArray, isNull, sql } from "drizzle-orm";
import type {
  ProjectRepositoryLink,
  ProjectWithTwoRepositories,
  RepositoryNameMatch,
  RepositoryHit,
  RepositoryHitWithLinks,
  RepositoryLinkSuggestion,
  RepositoryState,
  RepositorySuggestionReason,
  RepositorySuggestionScan,
} from "@sbom/shared";
import { REPOSITORY_SEARCH_MIN_CHARS } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { project, projectRepository, repositoryLinkSuggestion, repositoryServer, setting } from "../../db/schema.js";
import { ConflictError, NotFoundError, isPgError, PG_UNIQUE_VIOLATION } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { GitlabError, gitlabGet, headerNumber, isProject, refusal } from "./gitlab-client.js";
import { pathIn, type RepositoryDetail, type RepositoryServersService } from "./repositories.service.js";

/** How long the background look waits between two requests to GitLab. */
const DEFAULT_PAUSE_MS = 500;
/** Repositories proposed for one project at most, best first. */
const NAME_CANDIDATES = 3;
/** Commit checks for one project at most, when a build sent a commit. */
const COMMIT_CHECKS = 6;
/** Setting: how the last look for suggestions ended. */
const LOOK_KEY = "repositories.suggestions";
/** The full repository list is fetched again only when older than this. */
const LIST_MAX_AGE_MS = 20 * 3600_000;
/** Pages of 100 listed per server at most (50,000 repositories). */
const MAX_LIST_PAGES = 500;
/** Names shorter than this are not matched by "contains" or "similar": too many hits. */
const LOOSE_MIN_CHARS = 4;

export function stateOf(detail: RepositoryDetail): RepositoryState {
  if (detail.pendingDeletionOn) return "pending_deletion";
  return detail.archived ? "archived" : "ok";
}

/** A name without what does not count: case, and dashes, underscores, dots and spaces. */
export function plainName(s: string): string {
  return s.toLowerCase().replace(/[-_.\s]+/g, "");
}

/** A name compared loosely: case, and dashes, underscores, dots and spaces, do not count. */
export function sameName(a: string, b: string): boolean {
  return plainName(a) === plainName(b);
}

/** Edit distance, or `limit + 1` as soon as it is certain to be more than `limit`. */
export function editDistance(a: string, b: string, limit: number): number {
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let best = i;
    for (let j = 1; j <= b.length; j++) {
      const v = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
      cur.push(v);
      if (v < best) best = v;
    }
    if (best > limit) return limit + 1;
    prev = cur;
  }
  return prev[b.length]!;
}

/**
 * How well a repository's name (or the last part of its path) matches one of a project's names:
 * exact (the same, loosely), contains (one holds the other, at least 4 characters) or similar (one
 * or two letters apart, at least 5 characters). Higher scores are better; null when nothing matches.
 */
export function nameScore(projectNames: readonly string[], repoNames: readonly string[]): { match: RepositoryNameMatch; score: number } | null {
  let best: { match: RepositoryNameMatch; score: number } | null = null;
  const take = (match: RepositoryNameMatch, score: number) => {
    if (!best || score > best.score) best = { match, score };
  };
  for (const p of projectNames) {
    if (!p) continue;
    for (const r of repoNames) {
      if (!r) continue;
      if (p === r) {
        take("exact", 1000);
        continue;
      }
      const [short, long] = p.length <= r.length ? [p, r] : [r, p];
      if (short.length >= LOOSE_MIN_CHARS && long.includes(short)) take("contains", 500 + Math.round((100 * short.length) / long.length));
      if (short.length >= 5) {
        const limit = short.length >= 10 ? 2 : 1;
        const d = editDistance(p, r, limit);
        if (d <= limit) take("similar", 300 - 50 * d);
      }
    }
  }
  return best;
}

/**
 * Whether a repository carries exactly the name of another project, and so is not offered to this
 * one: `billing-service` belongs to the project of that name, not to `billing`. `ownNames` are this
 * project's names and `allNames` every project's, all as `plainName` writes them.
 */
export function belongsToAnother(repoNames: readonly string[], ownNames: readonly string[], allNames: ReadonlySet<string>): boolean {
  return repoNames.some((r) => allNames.has(r)) && !repoNames.some((r) => ownNames.includes(r));
}

interface ListedRepository {
  serverId: string;
  repoId: number;
  path: string;
  name: string;
  webUrl: string;
  /** plainName of the name and of the last part of the path. */
  keys: string[];
}

/**
 * Which projects use which repositories. Platform-wide: a link belongs to the project, not to one
 * of its environments. Only administrators change links (the routes say so); everyone who can
 * read a project sees its repositories with it.
 */
export class RepositoryLinksService {
  private scanState: RepositorySuggestionScan = { running: false, startedAt: null, finishedAt: null, done: 0, total: 0, found: 0, error: null };

  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      servers: RepositoryServersService;
      /** Tests set 0. */
      pauseMs?: number;
    },
  ) {}

  private afterChange: ((projectId: string) => void) | null = null;

  /** Called after a link was made or removed. */
  setAfterChange(hook: (projectId: string) => void): void {
    this.afterChange = hook;
  }

  // ---- links -----------------------------------------------------------------------------------

  async forProject(projectId: string): Promise<ProjectRepositoryLink[]> {
    return this.links(sql`pr.project_id = ${projectId}::uuid`);
  }

  /**
   * Links a project to a repository. The repository is read from GitLab first, so a typo in an id
   * cannot be stored and the path shown is the current one.
   */
  async link(
    input: { projectId: string; serverId: string; repoId: number },
    actor: Actor,
    origin: ProjectRepositoryLink["origin"] = "manual",
  ): Promise<ProjectRepositoryLink> {
    const [target] = await this.deps.db.select({ id: project.id, name: project.name }).from(project).where(eq(project.id, input.projectId));
    if (!target) throw new NotFoundError("Project");
    const server = await this.deps.servers.row(input.serverId);
    const detail = await this.deps.servers.repository(server.id, input.repoId);
    if (!detail) throw new NotFoundError("Repository");

    let inserted: { id: string } | undefined;
    try {
      [inserted] = await this.deps.db
        .insert(projectRepository)
        .values({
          projectId: target.id,
          serverId: server.id,
          repoId: detail.id,
          path: detail.path,
          name: detail.name,
          webUrl: detail.webUrl,
          state: stateOf(detail),
          origin,
          linkedByUserId: actor.id ?? null,
          checkedAt: new Date(),
        })
        .returning({ id: projectRepository.id });
    } catch (error) {
      if (isPgError(error, PG_UNIQUE_VIOLATION)) throw new ConflictError(`${target.name} is already linked to ${detail.path}.`);
      throw error;
    }
    // Proposing what is now linked would only be noise.
    await this.deps.db
      .delete(repositoryLinkSuggestion)
      .where(
        and(
          eq(repositoryLinkSuggestion.projectId, target.id),
          eq(repositoryLinkSuggestion.serverId, server.id),
          eq(repositoryLinkSuggestion.repoId, detail.id),
        ),
      );
    await this.deps.audit.record({
      actor,
      action: "project_repository.link",
      targetType: "project",
      targetId: target.id,
      metadata: { project: target.name, server: server.name, repository: detail.path, repositoryId: detail.id, origin },
    });
    this.afterChange?.(target.id);
    return (await this.links(sql`pr.id = ${inserted!.id}::uuid`))[0]!;
  }

  async unlink(linkId: string, actor: Actor): Promise<void> {
    const [current] = await this.links(sql`pr.id = ${linkId}::uuid`);
    if (!current) throw new NotFoundError("Link");
    await this.deps.db.delete(projectRepository).where(eq(projectRepository.id, linkId));
    await this.deps.audit.record({
      actor,
      action: "project_repository.unlink",
      targetType: "project",
      targetId: current.projectId,
      metadata: { project: current.projectName, server: current.serverName, repository: current.path, repositoryId: current.repoId },
    });
    this.afterChange?.(current.projectId);
  }

  /** Search hits with the projects each is already linked to, so a pasted address answers "is it linked?". */
  async withLinks(serverId: string, items: RepositoryHit[]): Promise<RepositoryHitWithLinks[]> {
    if (items.length === 0) return [];
    const rows = await this.deps.db
      .select({ linkId: projectRepository.id, repoId: projectRepository.repoId, projectId: project.id, projectName: project.name })
      .from(projectRepository)
      .innerJoin(project, eq(project.id, projectRepository.projectId))
      .where(and(eq(projectRepository.serverId, serverId), inArray(projectRepository.repoId, items.map((i) => i.id))))
      .orderBy(sql`lower(${project.name})`);
    return items.map((item) => ({
      ...item,
      linkedTo: rows.filter((r) => r.repoId === item.id).map(({ linkId, projectId, projectName }) => ({ linkId, projectId, projectName })),
    }));
  }

  /** Projects by name, platform-wide, for choosing one to link: administrators only. */
  async findProjects(q: string): Promise<Array<{ id: string; name: string }>> {
    const term = `%${q.trim().toLowerCase().replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
    return this.deps.db
      .select({ id: project.id, name: project.name })
      .from(project)
      .where(sql`lower(${project.name}) LIKE ${term}`)
      .orderBy(sql`lower(${project.name})`)
      .limit(20);
  }

  private async links(where: ReturnType<typeof sql>): Promise<ProjectRepositoryLink[]> {
    const rows = await this.deps.db.execute<
      Row<{
        id: string;
        project_id: string;
        project_name: string;
        server_id: string;
        server_name: string;
        repo_id: number | string;
        path: string;
        name: string;
        web_url: string;
        state: RepositoryState;
        origin: ProjectRepositoryLink["origin"];
        linked_at: Date | string;
        linked_by: string | null;
      }>
    >(sql`
      SELECT pr.id, pr.project_id, p.name AS project_name, pr.server_id, rs.name AS server_name,
             pr.repo_id, pr.path, pr.name, pr.web_url, pr.state, pr.origin, pr.linked_at,
             u.email AS linked_by
        FROM project_repository pr
        JOIN project p ON p.id = pr.project_id
        JOIN repository_server rs ON rs.id = pr.server_id
        LEFT JOIN "user" u ON u.id = pr.linked_by_user_id
       WHERE ${where}
       ORDER BY lower(pr.path)
    `);
    return rowsOf(rows).map((r) => ({
      id: r.id,
      projectId: r.project_id,
      projectName: r.project_name,
      serverId: r.server_id,
      serverName: r.server_name,
      repoId: Number(r.repo_id),
      path: r.path,
      name: r.name,
      webUrl: r.web_url,
      state: r.state,
      origin: r.origin,
      linkedAt: new Date(r.linked_at).toISOString(),
      linkedBy: r.linked_by,
    }));
  }

  // ---- suggestions -----------------------------------------------------------------------------

  async suggestions(projectId?: string): Promise<RepositoryLinkSuggestion[]> {
    const rows = await this.deps.db
      .select({
        s: repositoryLinkSuggestion,
        projectName: project.name,
        serverName: repositoryServer.name,
      })
      .from(repositoryLinkSuggestion)
      .innerJoin(project, eq(project.id, repositoryLinkSuggestion.projectId))
      .innerJoin(repositoryServer, eq(repositoryServer.id, repositoryLinkSuggestion.serverId))
      .where(
        and(
          isNull(repositoryLinkSuggestion.dismissedAt),
          projectId ? eq(repositoryLinkSuggestion.projectId, projectId) : undefined,
        ),
      )
      // Strongest reason first, then by project.
      .orderBy(
        sql`lower(${project.name})`,
        sql`CASE ${repositoryLinkSuggestion.reason} WHEN 'ci' THEN 0 WHEN 'name_and_commit' THEN 1 ELSE 2 END`,
        sql`CASE ${repositoryLinkSuggestion.match} WHEN 'exact' THEN 0 WHEN 'contains' THEN 1 WHEN 'similar' THEN 2 ELSE 0 END`,
        sql`length(${repositoryLinkSuggestion.path})`,
        repositoryLinkSuggestion.path,
      );
    return rows.map(({ s, projectName, serverName }) => ({
      id: s.id,
      projectId: s.projectId,
      projectName,
      serverId: s.serverId,
      serverName,
      repoId: s.repoId,
      path: s.path,
      name: s.name,
      webUrl: s.webUrl,
      reason: s.reason as RepositorySuggestionReason,
      match: (s.match as RepositoryNameMatch | null) ?? null,
      commitSha: s.commitSha,
      createdAt: s.createdAt.toISOString(),
    }));
  }

  async accept(id: string, actor: Actor): Promise<ProjectRepositoryLink> {
    const [s] = await this.deps.db.select().from(repositoryLinkSuggestion).where(eq(repositoryLinkSuggestion.id, id));
    if (!s || s.dismissedAt) throw new NotFoundError("Suggestion");
    const link = await this.link({ projectId: s.projectId, serverId: s.serverId, repoId: s.repoId }, actor, s.reason === "ci" ? "ci" : "suggestion");
    // The project's other candidates were alternatives to this one: they go, marked dismissed.
    await this.deps.db
      .update(repositoryLinkSuggestion)
      .set({ dismissedAt: new Date(), dismissedByUserId: actor.id ?? null })
      .where(and(eq(repositoryLinkSuggestion.projectId, s.projectId), isNull(repositoryLinkSuggestion.dismissedAt)));
    return link;
  }

  /** Kept, marked dismissed, so the same repository is not proposed for the project again. */
  async dismiss(id: string, actor: Actor): Promise<void> {
    const [s] = await this.deps.db
      .update(repositoryLinkSuggestion)
      .set({ dismissedAt: new Date(), dismissedByUserId: actor.id ?? null })
      .where(and(eq(repositoryLinkSuggestion.id, id), isNull(repositoryLinkSuggestion.dismissedAt)))
      .returning();
    if (!s) throw new NotFoundError("Suggestion");
  }

  scanStatus(): RepositorySuggestionScan {
    return { ...this.scanState };
  }

  /** Starts the look for suggestions in the background, unless it is already running. */
  startScan(): RepositorySuggestionScan {
    if (!this.scanState.running) void this.look();
    return this.scanStatus();
  }

  /** The look for suggestions, awaited, with its progress on screen; the scheduled check calls it. */
  async look(): Promise<RepositorySuggestionScan> {
    if (this.scanState.running) return this.scanStatus();
    this.scanState = { running: true, startedAt: new Date().toISOString(), finishedAt: null, done: 0, total: 0, found: 0, error: null };
    try {
      await this.scan();
    } catch (error) {
      this.scanState.error = error instanceof Error ? error.message : String(error);
    } finally {
      this.scanState.running = false;
      this.scanState.finishedAt = new Date().toISOString();
      await this.remember().catch(() => undefined);
    }
    return this.scanStatus();
  }

  /** Kept in the database: whether links were looked for decides what can be said about a repository without one. */
  private async remember(): Promise<void> {
    const { startedAt, finishedAt, error } = this.scanState;
    const value = { startedAt, finishedAt, error };
    await this.deps.db.insert(setting).values({ key: LOOK_KEY, value }).onConflictDoUpdate({ target: setting.key, set: { value, updatedAt: new Date() } });
  }

  /** The last finished look for suggestions, also from before a restart. */
  async lastLook(): Promise<{ startedAt: string; error: string | null } | null> {
    const rows = await this.deps.db.execute<Row<{ value: { startedAt?: string; error?: string | null } }>>(sql`SELECT value FROM setting WHERE key = ${LOOK_KEY}`);
    const value = rowsOf(rows)[0]?.value;
    return value?.startedAt ? { startedAt: value.startedAt, error: value.error ?? null } : null;
  }

  async byIds(ids: string[]): Promise<ProjectRepositoryLink[]> {
    if (ids.length === 0) return [];
    return this.links(sql`pr.id IN (${sql.join(ids.map((id) => sql`${id}::uuid`), sql`, `)})`);
  }

  /**
   * Looks, for every project without a repository, for the ones it is probably built from. Strongest
   * first: the repository its pipeline named (repository_id / repository_url, sent since 0.10).
   * Otherwise the project's name and aliases are scored against every repository the servers list
   * (fetched in full at most once a day, then matched here, not in GitLab): the best three, exact
   * names before names that contain the other before names a letter or two apart. When a build sent
   * a commit, only repositories that hold it are kept (name_and_commit). Nothing is linked: an
   * administrator accepts or dismisses each one.
   */
  async scan(): Promise<RepositorySuggestionScan> {
    const servers = await this.deps.servers.rows();
    if (servers.length === 0) return this.scanStatus();
    const taken = await this.projectNames();
    await this.withdrawTaken(taken);
    const candidates = rowsOf(
      await this.deps.db.execute<
        Row<{
          id: string;
          name: string;
          aliases: string[] | null;
          commit_sha: string | null;
          repository_id: string | null;
          repository_url: string | null;
        }>
      >(sql`
        SELECT p.id, p.name,
               ARRAY(SELECT DISTINCT pa.alias_name FROM project_alias pa JOIN project_instance pi ON pi.id = pa.instance_id
                      WHERE pi.project_id = p.id) AS aliases,
               (SELECT s.commit_sha FROM scan s JOIN project_instance pi ON pi.id = s.instance_id
                 WHERE pi.project_id = p.id AND s.commit_sha IS NOT NULL ORDER BY s.created_at DESC LIMIT 1) AS commit_sha,
               (SELECT s.repository_id FROM scan s JOIN project_instance pi ON pi.id = s.instance_id
                 WHERE pi.project_id = p.id AND s.repository_id IS NOT NULL ORDER BY s.created_at DESC LIMIT 1) AS repository_id,
               (SELECT s.repository_url FROM scan s JOIN project_instance pi ON pi.id = s.instance_id
                 WHERE pi.project_id = p.id AND s.repository_url IS NOT NULL ORDER BY s.created_at DESC LIMIT 1) AS repository_url
          FROM project p
         WHERE NOT EXISTS (SELECT 1 FROM project_repository pr WHERE pr.project_id = p.id)
           AND NOT EXISTS (SELECT 1 FROM repository_link_suggestion rs WHERE rs.project_id = p.id AND rs.dismissed_at IS NULL)
         ORDER BY lower(p.name)
      `),
    );
    this.scanState.total = candidates.length;
    if (candidates.length === 0) return this.scanStatus();

    // The full list, fetched again where it is a day old. A server that cannot be listed keeps the
    // list it had; GitLab saying stop ends the look.
    for (const server of servers) {
      try {
        await this.refreshList(server.id);
      } catch (error) {
        if (error instanceof GitlabError && ["rate_limited", "token_rejected", "token_expired", "unreachable", "timeout"].includes(error.code)) {
          this.scanState.error = error.message;
          return this.scanStatus();
        }
        throw error;
      }
    }
    const listed = await this.listed();
    const dismissed = new Set(
      rowsOf(
        await this.deps.db.execute<Row<{ k: string }>>(sql`
          SELECT project_id || '|' || server_id || '|' || repo_id AS k FROM repository_link_suggestion WHERE dismissed_at IS NOT NULL`),
      ).map((r) => r.k),
    );

    for (const c of candidates) {
      try {
        const found = (await this.fromPipeline(c, servers)) || (await this.fromList(c, listed, dismissed, taken));
        if (found) this.scanState.found++;
      } catch (error) {
        // Stop at once when GitLab says stop or the token no longer works; anything else is this project's own.
        if (error instanceof GitlabError && ["rate_limited", "token_rejected", "token_expired", "unreachable", "timeout"].includes(error.code)) {
          this.scanState.error = error.message;
          break;
        }
      }
      this.scanState.done++;
    }
    return this.scanStatus();
  }

  /**
   * Fills `repository_list` with every repository the server lists (not archived), unless that was
   * done in the last day. All or nothing: a list cut short leaves the one before it.
   */
  async refreshList(serverId: string, force = false, asked?: () => void): Promise<boolean> {
    const [row] = await this.deps.db.select({ listedAt: repositoryServer.listedAt }).from(repositoryServer).where(eq(repositoryServer.id, serverId));
    if (!row) return false;
    if (!force && row.listedAt && Date.now() - row.listedAt.getTime() < LIST_MAX_AGE_MS) return false;
    const target = await this.deps.servers.connection(serverId);
    const all: Array<{ repo_id: number; path: string; name: string; web_url: string; branch: string | null; activity: string | null; personal: boolean }> = [];
    for (let page = 1; page <= MAX_LIST_PAGES; page++) {
      asked?.();
      const answer = await this.ask(() =>
        gitlabGet(target, "/projects", { simple: true, archived: false, per_page: 100, page, order_by: "id", sort: "asc" }),
      );
      const refused = refusal(answer);
      if (refused) throw refused;
      const list = Array.isArray(answer.body) ? answer.body.filter(isProject) : [];
      all.push(...list.map((p) => ({ repo_id: p.id, path: p.path_with_namespace, name: p.name, web_url: p.web_url, branch: p.default_branch ?? null, activity: when(p.last_activity_at), personal: p.namespace?.kind === "user" })));
      const next = headerNumber(answer, "x-next-page");
      if (list.length === 0 || (next !== null ? next <= page : list.length < 100)) break;
    }
    await this.deps.db.transaction(async (tx) => {
      const ids = JSON.stringify(all.map((r) => r.repo_id));
      await tx.execute(sql`
        DELETE FROM repository_list WHERE server_id = ${serverId}::uuid
           AND repo_id NOT IN (SELECT x::bigint FROM json_array_elements_text(${ids}::json) AS x)`);
      for (let i = 0; i < all.length; i += 1000) {
        await tx.execute(sql`
          INSERT INTO repository_list (server_id, repo_id, path, name, web_url, default_branch, last_activity_at, personal)
          SELECT DISTINCT ON (x.repo_id) ${serverId}::uuid, x.repo_id, x.path, x.name, x.web_url, x.branch, x.activity, x.personal
            FROM json_to_recordset(${JSON.stringify(all.slice(i, i + 1000))}::json)
              AS x(repo_id bigint, path text, name text, web_url text, branch text, activity timestamptz, personal boolean)
          ON CONFLICT (server_id, repo_id) DO UPDATE SET path = excluded.path, name = excluded.name, web_url = excluded.web_url,
            default_branch = excluded.default_branch, last_activity_at = excluded.last_activity_at, personal = excluded.personal, listed_at = now()`);
      }
      await tx.update(repositoryServer).set({ listedAt: new Date() }).where(eq(repositoryServer.id, serverId));
    });
    return true;
  }

  /**
   * Takes back open suggestions of a repository that carries another project's name, made before
   * that was ruled out or before that project existed. What the pipeline itself named stays.
   */
  private async withdrawTaken(taken: ReadonlySet<string>): Promise<void> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ id: string; path: string; name: string; names: string[] }>>(sql`
        SELECT rs.id, rs.path, rs.name,
               ARRAY(SELECT p.name UNION SELECT pa.alias_name FROM project_alias pa
                       JOIN project_instance pi ON pi.id = pa.instance_id WHERE pi.project_id = p.id) AS names
          FROM repository_link_suggestion rs JOIN project p ON p.id = rs.project_id
         WHERE rs.dismissed_at IS NULL AND rs.match IN ('contains', 'similar')`),
    );
    const gone = rows
      .filter((r) => belongsToAnother([plainName(r.name), plainName(r.path.split("/").pop() ?? "")], r.names.map(plainName), taken))
      .map((r) => r.id);
    if (gone.length > 0) await this.deps.db.delete(repositoryLinkSuggestion).where(inArray(repositoryLinkSuggestion.id, gone));
  }

  /** Every project's name and aliases, linked or not, loosely written. */
  private async projectNames(): Promise<Set<string>> {
    const rows = await this.deps.db.execute<Row<{ name: string }>>(sql`
      SELECT name FROM project UNION SELECT alias_name AS name FROM project_alias`);
    return new Set(rowsOf(rows).map((r) => plainName(r.name)).filter((n) => n.length >= 2));
  }

  private async listed(): Promise<ListedRepository[]> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ server_id: string; repo_id: string | number; path: string; name: string; web_url: string }>>(sql`
        SELECT server_id, repo_id, path, name, web_url FROM repository_list`),
    );
    return rows.map((r) => ({
      serverId: r.server_id,
      repoId: Number(r.repo_id),
      path: r.path,
      name: r.name,
      webUrl: r.web_url,
      keys: [...new Set([plainName(r.name), plainName(r.path.split("/").pop() ?? "")])].filter(Boolean),
    }));
  }

  private async fromList(
    c: { id: string; name: string; aliases: string[] | null; commit_sha: string | null },
    listed: readonly ListedRepository[],
    dismissed: ReadonlySet<string>,
    taken: ReadonlySet<string>,
  ): Promise<boolean> {
    const names = [...new Set([c.name, ...(c.aliases ?? [])].map(plainName))].filter((n) => n.length >= 2);
    if (names.length === 0) return false;
    const scored: Array<{ repo: ListedRepository; match: RepositoryNameMatch; score: number }> = [];
    for (const repo of listed) {
      if (dismissed.has(`${c.id}|${repo.serverId}|${repo.repoId}`)) continue;
      if (belongsToAnother(repo.keys, names, taken)) continue;
      const hit = nameScore(names, repo.keys);
      if (hit) scored.push({ repo, ...hit });
    }
    // Best first; between equals, the shorter (less nested) path, then by path.
    scored.sort((a, b) => b.score - a.score || a.repo.path.length - b.repo.path.length || a.repo.path.localeCompare(b.repo.path));
    let any = false;
    if (!c.commit_sha) {
      for (const s of scored.slice(0, NAME_CANDIDATES)) any = (await this.propose(c.id, s.repo.serverId, hitOf(s.repo), "name", null, s.match)) || any;
      return any;
    }
    // A build sent a commit: a repository that does not hold it is not the one.
    let kept = 0;
    for (const s of scored.slice(0, COMMIT_CHECKS)) {
      if (kept >= NAME_CANDIDATES) break;
      if (!(await this.ask(() => this.deps.servers.hasCommit(s.repo.serverId, s.repo.repoId, c.commit_sha!)))) continue;
      kept++;
      any = (await this.propose(c.id, s.repo.serverId, hitOf(s.repo), "name_and_commit", c.commit_sha, s.match)) || any;
    }
    return any;
  }

  /**
   * Projects whose builds named more than one repository in the last 90 days: usually two
   * pipelines uploading under one name. Only pipelines that send repository_id or repository_url
   * can show here.
   */
  async twoRepositories(): Promise<ProjectWithTwoRepositories[]> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ id: string; name: string; repositories: ProjectWithTwoRepositories["repositories"] }>>(sql`
        WITH src AS (
          SELECT pi.project_id,
                 -- https://host/x, ssh://git@host:22/x and git@host:x are one repository.
                 COALESCE(
                   regexp_replace(regexp_replace(regexp_replace(regexp_replace(regexp_replace(lower(s.repository_url),
                     '^[a-z][a-z0-9+.-]*://', ''), '^[^@/]*@', ''), '^([^/:]+):([0-9]+/)?', '\\1/'), '[.]git/?$', ''), '/+$', ''),
                   'id:' || s.repository_id) AS k,
                 (array_agg(COALESCE(s.repository_url, s.repository_id) ORDER BY s.created_at DESC))[1] AS repository,
                 array_agg(DISTINCT e.name ORDER BY e.name) AS environments,
                 max(s.created_at) AS last_at
            FROM scan s
            JOIN project_instance pi ON pi.id = s.instance_id
            JOIN environment e ON e.id = pi.environment_id
           WHERE (s.repository_url IS NOT NULL OR s.repository_id IS NOT NULL)
             AND s.created_at > now() - interval '90 days'
           GROUP BY pi.project_id, 2)
        SELECT p.id, p.name,
               json_agg(json_build_object('repository', src.repository, 'environments', src.environments, 'lastBuildAt', src.last_at)
                        ORDER BY src.last_at DESC) AS repositories
          FROM src JOIN project p ON p.id = src.project_id
         GROUP BY p.id, p.name
        HAVING count(*) > 1
         ORDER BY lower(p.name)`),
    );
    return rows.map((r) => ({
      projectId: r.id,
      projectName: r.name,
      repositories: r.repositories.map((x) => ({ ...x, lastBuildAt: new Date(x.lastBuildAt).toISOString() })),
    }));
  }

  private async fromPipeline(
    c: { id: string; commit_sha: string | null; repository_id: string | null; repository_url: string | null },
    servers: Array<{ id: string; url: string }>,
  ): Promise<boolean> {
    if (!c.repository_url && !c.repository_id) return false;
    // The server the address names; when none matches by host (an IP against a name), the only one.
    const named = c.repository_url ? servers.filter((s) => sameHost(c.repository_url!, s.url)) : servers;
    for (const server of named.length > 0 ? named : servers.length === 1 ? servers : []) {
      let detail: RepositoryDetail | null = null;
      if (c.repository_url) {
        const path = pathIn(c.repository_url, server.url);
        if (path) detail = await this.ask(() => this.deps.servers.repository(server.id, path));
      } else if (servers.length === 1 && /^\d+$/.test(c.repository_id!)) {
        detail = await this.ask(() => this.deps.servers.repository(server.id, Number(c.repository_id)));
      }
      if (detail) return this.propose(c.id, server.id, detail, "ci", c.commit_sha);
    }
    return false;
  }

  /** Proposes the repository a build was made from, unless that was dismissed before. */
  async proposeNamed(projectId: string, serverId: string, repository: RepositoryHit, commitSha: string | null): Promise<void> {
    await this.propose(projectId, serverId, repository, "ci", commitSha);
  }

  /** One request to GitLab, then the pause. */
  private async ask<T>(call: () => Promise<T>): Promise<T> {
    try {
      return await call();
    } finally {
      const pause = this.deps.pauseMs ?? DEFAULT_PAUSE_MS;
      if (pause > 0) await new Promise((resolve) => setTimeout(resolve, pause));
    }
  }

  /** Stores a suggestion; false when this repository was proposed for the project before. */
  private async propose(
    projectId: string,
    serverId: string,
    hit: RepositoryHit,
    reason: RepositorySuggestionReason,
    commitSha: string | null,
    match: RepositoryNameMatch | null = null,
  ): Promise<boolean> {
    const inserted = await this.deps.db
      .insert(repositoryLinkSuggestion)
      .values({ projectId, serverId, repoId: hit.id, path: hit.path, name: hit.name, webUrl: hit.webUrl, reason, commitSha, match })
      .onConflictDoNothing()
      .returning({ id: repositoryLinkSuggestion.id });
    return inserted.length > 0;
  }
}

/** A date GitLab sent, or null when it is none. */
function when(raw: string | null | undefined): string | null {
  const at = raw ? new Date(raw) : null;
  return at && !Number.isNaN(at.getTime()) ? at.toISOString() : null;
}

function hitOf(r: ListedRepository): RepositoryHit {
  return { id: r.repoId, name: r.name, path: r.path, webUrl: r.webUrl, description: null, defaultBranch: null, lastActivityAt: null };
}

function sameHost(a: string, b: string): boolean {
  const host = (u: string) => {
    try {
      return new URL(u.replace(/^git@([^:]+):/i, "https://$1/")).hostname.toLowerCase();
    } catch {
      return null;
    }
  };
  const ha = host(a);
  return ha !== null && ha === host(b);
}
