import { eq, sql } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import {
  repositoryCheckSettingsSchema,
  type RepositoryCheckRun,
  type RepositoryCheckSettings,
  type RepositoryCheckStatus,
  type RepositoryProblem,
  type RepositoryState,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { projectRepository, setting } from "../../db/schema.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { GitlabError } from "./gitlab-client.js";
import { stateOf, type RepositoryLinksService } from "./links.service.js";
import type { RepositoryDetail, RepositoryServersService } from "./repositories.service.js";

const CHECK_KEY = "repositories.check";
const HOUR_MS = 60 * 60 * 1000;
const DEFAULT_PAUSE_MS = 500;
/**
 * When GitLab no longer finds this many of a server's repositories in one check (and at least
 * MIN_GONE_TO_HOLD), the token has more likely lost its access than the repositories vanished:
 * nothing is marked gone, and the run says so.
 */
const GONE_SHARE_TO_HOLD = 0.5;
const MIN_GONE_TO_HOLD = 3;

interface Stored {
  settings: RepositoryCheckSettings;
  lastRun: RepositoryCheckRun | null;
  lastScheduledAt: string | null;
}

interface LinkRow {
  id: string;
  project_id: string;
  project_name: string;
  server_id: string;
  server_name: string;
  repo_id: number | string;
  path: string;
  state: RepositoryState;
}

/**
 * Checks every linked repository against GitLab on a schedule (every 24 hours unless an
 * administrator chooses otherwise), and on "Check now":
 *
 * - moved or renamed: the stored path, name and address follow, audited as project_repository.moved;
 * - archived, marked for deletion, or not found: the link's state says so, audited as
 *   project_repository.state. The project page, the Projects list and its filter show it.
 *
 * One request per repository (a repository linked to several projects is asked about once), one at
 * a time with a pause. A server that cannot be reached is skipped whole and named in the run.
 * Afterwards it looks for link suggestions, unless switched off.
 */
export class RepositoryCheckService {
  private running = false;
  private timer: NodeJS.Timeout | null = null;

  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      servers: RepositoryServersService;
      links: RepositoryLinksService;
      logger?: FastifyBaseLogger;
      /** Tests set 0. */
      pauseMs?: number;
    },
  ) {}

  // ---- state -----------------------------------------------------------------------------------

  private async read(): Promise<Stored> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`SELECT value FROM setting WHERE key = ${CHECK_KEY}`);
    const raw = (rowsOf(rows)[0]?.value ?? {}) as Partial<Stored>;
    const parsed = repositoryCheckSettingsSchema.safeParse(raw.settings ?? {});
    return {
      settings: parsed.success ? parsed.data : repositoryCheckSettingsSchema.parse({}),
      lastRun: raw.lastRun ?? null,
      lastScheduledAt: raw.lastScheduledAt ?? null,
    };
  }

  private async write(stored: Stored): Promise<void> {
    const value = stored as unknown as Record<string, unknown>;
    await this.deps.db
      .insert(setting)
      .values({ key: CHECK_KEY, value })
      .onConflictDoUpdate({ target: setting.key, set: { value, updatedAt: new Date() } });
  }

  async status(): Promise<RepositoryCheckStatus> {
    const s = await this.read();
    return {
      settings: s.settings,
      running: this.running,
      lastRun: s.lastRun,
      nextRunAt: s.settings.enabled ? nextRun(s.settings.everyHours, s.lastScheduledAt).toISOString() : null,
    };
  }

  async saveSettings(input: RepositoryCheckSettings, actor: Actor): Promise<RepositoryCheckStatus> {
    const current = await this.read();
    await this.write({ ...current, settings: input });
    await this.deps.audit.record({
      actor,
      action: "repository_check.settings",
      targetType: "setting",
      targetId: CHECK_KEY,
      metadata: { from: current.settings, to: input },
    });
    return this.status();
  }

  /** Links whose repository is archived, being deleted or gone, by project. */
  async problems(): Promise<RepositoryProblem[]> {
    const rows = await this.deps.db.execute<Row<{ id: string; checked_at: Date | string | null }>>(sql`
      SELECT id, checked_at FROM project_repository WHERE state <> 'ok'
    `);
    const checked = new Map(rowsOf(rows).map((r) => [r.id, r.checked_at]));
    if (checked.size === 0) return [];
    const links = await this.deps.links.byIds([...checked.keys()]);
    return links
      .map((l) => {
        const at = checked.get(l.id);
        return { ...l, checkedAt: at ? new Date(at).toISOString() : null };
      })
      .sort((a, b) => a.projectName.localeCompare(b.projectName));
  }

  // ---- the check -------------------------------------------------------------------------------

  /** Starts a check in the background; does nothing while one runs. */
  startNow(actor: Actor): void {
    if (this.running) return;
    void this.run("manual", actor).catch((error: unknown) => this.deps.logger?.warn({ err: error }, "repository check failed"));
  }

  async run(trigger: RepositoryCheckRun["trigger"], actor: Actor | null, now = new Date()): Promise<RepositoryCheckRun | null> {
    if (this.running) return null;
    this.running = true;
    const stored = await this.read();
    const result: RepositoryCheckRun = {
      trigger,
      startedAt: now.toISOString(),
      finishedAt: null,
      checked: 0,
      moved: 0,
      changed: 0,
      problems: 0,
      suggested: null,
      errors: [],
    };
    try {
      await this.write({
        ...stored,
        lastRun: result,
        lastScheduledAt: trigger === "scheduled" ? now.toISOString() : stored.lastScheduledAt,
      });
      const links = rowsOf(
        await this.deps.db.execute<Row<LinkRow>>(sql`
          SELECT pr.id, pr.project_id, p.name AS project_name, pr.server_id, rs.name AS server_name,
                 pr.repo_id, pr.path, pr.state
            FROM project_repository pr
            JOIN project p ON p.id = pr.project_id
            JOIN repository_server rs ON rs.id = pr.server_id
           ORDER BY rs.name, pr.repo_id
        `),
      );
      const byServer = new Map<string, LinkRow[]>();
      for (const l of links) byServer.set(l.server_id, [...(byServer.get(l.server_id) ?? []), l]);
      for (const [serverId, serverLinks] of byServer) await this.checkServer(serverId, serverLinks, result, actor);

      result.problems = Number(
        rowsOf(await this.deps.db.execute<Row<{ n: number | string }>>(sql`SELECT count(*) AS n FROM project_repository WHERE state <> 'ok'`))[0]
          ?.n ?? 0,
      );
      if (stored.settings.lookForSuggestions) {
        const look = await this.deps.links.look();
        result.suggested = look.found;
        if (look.error) result.errors.push({ server: "Suggestions", message: look.error });
      }
    } catch (error) {
      result.errors.push({ server: "All", message: error instanceof Error ? error.message : String(error) });
    } finally {
      result.finishedAt = new Date().toISOString();
      const latest = await this.read();
      await this.write({ ...latest, lastRun: result });
      this.running = false;
    }
    return result;
  }

  private async checkServer(serverId: string, links: LinkRow[], result: RepositoryCheckRun, actor: Actor | null): Promise<void> {
    const serverName = links[0]!.server_name;
    const answers = new Map<number, RepositoryDetail | null>();
    for (const repoId of new Set(links.map((l) => Number(l.repo_id)))) {
      try {
        answers.set(repoId, await this.ask(() => this.deps.servers.repository(serverId, repoId)));
        result.checked++;
      } catch (error) {
        // Unreachable, refused, slowed down: this server is left as it was.
        const message = error instanceof GitlabError ? error.message : error instanceof Error ? error.message : String(error);
        result.errors.push({ server: serverName, message: `Not checked: ${message}` });
        return;
      }
    }

    const gone = [...answers.values()].filter((a) => a === null).length;
    const holdGone = gone >= MIN_GONE_TO_HOLD && gone / answers.size >= GONE_SHARE_TO_HOLD;
    if (holdGone) {
      result.errors.push({
        server: serverName,
        message:
          `GitLab no longer finds ${gone} of ${answers.size} linked repositories. The token has probably lost access, ` +
          "so none was marked as gone. Test the connection.",
      });
    }

    const checkedAt = new Date();
    for (const link of links) {
      const detail = answers.get(Number(link.repo_id));
      if (detail === undefined || (detail === null && holdGone)) continue;
      const state: RepositoryState = detail ? stateOf(detail) : "not_found";
      const moved = detail !== null && detail.path !== link.path;
      await this.deps.db
        .update(projectRepository)
        .set({
          state,
          checkedAt,
          ...(detail ? { path: detail.path, name: detail.name, webUrl: detail.webUrl } : {}),
        })
        .where(eq(projectRepository.id, link.id));
      if (moved) {
        result.moved++;
        await this.deps.audit.record({
          actor,
          action: "project_repository.moved",
          targetType: "project",
          targetId: link.project_id,
          metadata: { project: link.project_name, server: serverName, repositoryId: Number(link.repo_id), from: link.path, to: detail.path },
        });
      }
      if (state !== link.state) {
        result.changed++;
        await this.deps.audit.record({
          actor,
          action: "project_repository.state",
          targetType: "project",
          targetId: link.project_id,
          metadata: { project: link.project_name, server: serverName, repository: detail?.path ?? link.path, from: link.state, to: state },
        });
      }
    }
  }

  private async ask<T>(call: () => Promise<T>): Promise<T> {
    try {
      return await call();
    } finally {
      const pause = this.deps.pauseMs ?? DEFAULT_PAUSE_MS;
      if (pause > 0) await new Promise((resolve) => setTimeout(resolve, pause));
    }
  }

  // ---- scheduled -------------------------------------------------------------------------------

  /** Checks once a minute whether a check is due. */
  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), 60_000);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  async tick(now = new Date()): Promise<void> {
    try {
      if (this.running) return;
      const s = await this.read();
      if (!s.settings.enabled) return;
      if (s.lastScheduledAt && now.getTime() - new Date(s.lastScheduledAt).getTime() < s.settings.everyHours * HOUR_MS) return;
      // Nothing to ask GitLab while no server is connected; the schedule starts with the first one.
      if ((await this.deps.servers.rows()).length === 0) return;
      await this.run("scheduled", null, now);
    } catch (error) {
      this.deps.logger?.warn({ err: error }, "scheduled repository check could not start");
    }
  }
}

/** When the scheduled check is next due: `everyHours` after the last one, or within a minute if none ran yet. */
export function nextRun(everyHours: number, lastScheduledAt: string | null, now = new Date()): Date {
  if (!lastScheduledAt) return new Date(now.getTime() + 60 * 1000);
  const due = new Date(new Date(lastScheduledAt).getTime() + everyHours * HOUR_MS);
  return due.getTime() > now.getTime() ? due : new Date(now.getTime() + 60 * 1000);
}
