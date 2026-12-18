import { and, eq, inArray, isNull, sql } from "drizzle-orm";
import type {
  ProjectRepositoryLink,
  RepositoryHit,
  RepositoryHitWithLinks,
  RepositoryLinkSuggestion,
  RepositoryState,
  RepositorySuggestionReason,
  RepositorySuggestionScan,
} from "@sbom/shared";
import { REPOSITORY_SEARCH_MIN_CHARS } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { project, projectRepository, repositoryLinkSuggestion, repositoryServer } from "../../db/schema.js";
import { ConflictError, NotFoundError, isPgError, PG_UNIQUE_VIOLATION } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { GitlabError } from "./gitlab-client.js";
import { pathIn, type RepositoryDetail, type RepositoryServersService } from "./repositories.service.js";

/** How long the background look waits between two requests to GitLab. */
const DEFAULT_PAUSE_MS = 500;
/** Same-name repositories checked for one project at most: more means the name says little. */
const NAME_CANDIDATES = 3;

export function stateOf(detail: RepositoryDetail): RepositoryState {
  if (detail.pendingDeletionOn) return "pending_deletion";
  return detail.archived ? "archived" : "ok";
}

/** A name compared loosely: case, and dashes, underscores, dots and spaces, do not count. */
export function sameName(a: string, b: string): boolean {
  const plain = (s: string) => s.toLowerCase().replace(/[-_.\s]+/g, "");
  return plain(a) === plain(b);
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
        sql`CASE ${repositoryLinkSuggestion.reason} WHEN 'ci' THEN 0 WHEN 'name_and_commit' THEN 1 ELSE 2 END`,
        sql`lower(${project.name})`,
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
      commitSha: s.commitSha,
      createdAt: s.createdAt.toISOString(),
    }));
  }

  async accept(id: string, actor: Actor): Promise<ProjectRepositoryLink> {
    const [s] = await this.deps.db.select().from(repositoryLinkSuggestion).where(eq(repositoryLinkSuggestion.id, id));
    if (!s || s.dismissedAt) throw new NotFoundError("Suggestion");
    return this.link({ projectId: s.projectId, serverId: s.serverId, repoId: s.repoId }, actor, s.reason === "ci" ? "ci" : "suggestion");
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
    }
    return this.scanStatus();
  }

  async byIds(ids: string[]): Promise<ProjectRepositoryLink[]> {
    if (ids.length === 0) return [];
    return this.links(sql`pr.id IN (${sql.join(ids.map((id) => sql`${id}::uuid`), sql`, `)})`);
  }

  /**
   * Looks, for every project without a repository, for the one it is probably built from. Strongest
   * first: the repository its pipeline named (repository_id / repository_url, sent since 0.10), then
   * a repository with the project's name that holds the project's last built commit, then one with
   * the name alone when no commit is known and only one repository has the name. A same-name
 * repository without that commit is left out.
   *
   * One request at a time with a pause between them, and every name search goes through the cached
   * search: a few hundred projects take a few minutes and GitLab hardly notices.
   */
  async scan(): Promise<RepositorySuggestionScan> {
    const servers = await this.deps.servers.rows();
    if (servers.length === 0) return this.scanStatus();
    const candidates = rowsOf(
      await this.deps.db.execute<
        Row<{ id: string; name: string; commit_sha: string | null; repository_id: string | null; repository_url: string | null }>
      >(sql`
        SELECT p.id, p.name,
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

    for (const c of candidates) {
      try {
        const found = (await this.fromPipeline(c, servers)) || (await this.fromName(c, servers));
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

  private async fromName(c: { id: string; name: string; commit_sha: string | null }, servers: Array<{ id: string }>): Promise<boolean> {
    if (c.name.trim().length < REPOSITORY_SEARCH_MIN_CHARS) return false;
    let any = false;
    for (const server of servers) {
      const page = await this.ask(() => this.deps.servers.search(server.id, c.name, 1));
      const same = page.items.filter((h) => sameName(h.name, c.name) || sameName(h.path.split("/").pop() ?? "", c.name)).slice(0, NAME_CANDIDATES);
      if (!c.commit_sha) {
        // Nothing to confirm it with: proposed only when the name points at exactly one repository.
        if (same.length === 1) any = (await this.propose(c.id, server.id, same[0]!, "name", null)) || any;
        continue;
      }
      for (const hit of same) {
        if (!(await this.ask(() => this.deps.servers.hasCommit(server.id, hit.id, c.commit_sha!)))) continue;
        any = (await this.propose(c.id, server.id, hit, "name_and_commit", c.commit_sha)) || any;
      }
    }
    return any;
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
  ): Promise<boolean> {
    const inserted = await this.deps.db
      .insert(repositoryLinkSuggestion)
      .values({ projectId, serverId, repoId: hit.id, path: hit.path, name: hit.name, webUrl: hit.webUrl, reason, commitSha })
      .onConflictDoNothing()
      .returning({ id: repositoryLinkSuggestion.id });
    return inserted.length > 0;
  }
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
