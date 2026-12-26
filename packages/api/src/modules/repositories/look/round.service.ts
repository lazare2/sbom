import { sql } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import type { RepositoryRound, RepositoryRoundProblem } from "@sbom/shared";
import type { Database } from "../../../db/client.js";
import { rowsOf, type Row } from "../../../lib/rows.js";
import type { Actor, AuditService } from "../../admin/audit.service.js";
import { inWindow } from "../../secrets/secrets.service.js";
import { gitlabGet, gitlabPausedUntil, GitlabError, headerNumber, refusal, type GitlabTarget } from "../gitlab-client.js";
import type { RepositoryLinksService } from "../links.service.js";
import type { RepositoryServersService } from "../repositories.service.js";
import { LOOK_READER } from "./files.js";
import { LockFilesReader } from "../packages/reader.js";
import { isWaiting, type Reading, type RepositoryPackagesService } from "../packages/packages.service.js";
import { RepositoryReader, type LookResult } from "./reader.js";
import { isIncluded, type LookSettings } from "./settings.js";

const DEFAULT_PAUSE_MS = 500;
const DAY_MS = 24 * 3600_000;
/** An unchanged repository is looked at again after this many days. */
const AGAIN_AFTER_DAYS = 30;
/** GitLab renews "last activity" once an hour at most: a push soon after it does not show. */
const ACTIVITY_LAG = "2 hours";
/** A server that does not answer is tried again after this long; one that refuses the token once a day. */
const RETRY_MS = 15 * 60_000;
/** Repositories that fail one after the other before the server is taken to be the problem. */
const FAILURES_TO_STOP = 3;
/** As in the nightly check: when this many vanish at once, the token has more likely lost its access. */
const GONE_SHARE_TO_HOLD = 0.5;
const MIN_GONE_TO_HOLD = 3;

interface RoundRow {
  server_id: string;
  server_name: string;
  started_at: Date | string | null;
  finished_at: Date | string | null;
  first_done_at: Date | string | null;
  manual: boolean | null;
  requests: number | string | null;
  problem: RepositoryRoundProblem | null;
  problem_text: string | null;
  problem_since: Date | string | null;
  paused_until: Date | string | null;
  archived: number | null;
}
interface DueRow {
  repo_id: number | string;
  path: string;
  web_url: string;
  default_branch: string | null;
  last_activity_at: Date | string | null;
  known: string | null;
  /** Its packages are read too; and must be, whatever its commit is. */
  packages: boolean;
  packages_waiting: boolean;
}

/** The server, not one repository, is the problem. */
interface Stop {
  problem: RepositoryRoundProblem;
  message: string;
  until: Date;
}

const iso = (v: Date | string | null | undefined): string | null => (v ? new Date(v).toISOString() : null);
const time = (v: Date | string | null | undefined): number => (v ? new Date(v).getTime() : 0);

/**
 * The rounds: once a day, or when asked for, every included repository that changed is looked at. One
 * request at a time per server, with a pause, and behind everybody else's. How far a round is lies in
 * the database (a repository tried since the round started is done), so a restart goes on.
 */
export class LookRounds {
  private timer: NodeJS.Timeout | null = null;
  private readonly working = new Map<string, Promise<void>>();
  private stopping = false;
  private failing = false;

  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      servers: RepositoryServersService;
      links: RepositoryLinksService;
      settings: LookSettings;
      packages: RepositoryPackagesService;
      logger: FastifyBaseLogger;
      /** Tests set 0. */
      pauseMs?: number;
    },
  ) {}

  start(): void {
    if (this.timer) return;
    this.stopping = false;
    this.timer = setInterval(() => void this.tick(), 60_000);
    this.timer.unref?.();
    setTimeout(() => void this.tick(), 10_000).unref();
  }

  stop(): void {
    this.stopping = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** For tests: until nothing works any more. */
  async idle(): Promise<void> {
    while (this.working.size > 0) await Promise.all(this.working.values());
  }

  async tick(now = new Date()): Promise<void> {
    try {
      await this.deps.packages.tidy(now);
      const settings = await this.deps.settings.get();
      if (settings.mode === "off") return;
      for (const server of await this.deps.servers.rows()) {
        if (this.working.has(server.id)) continue;
        const work = this.server(server.id, now)
          .catch((error: unknown) => this.away(error))
          .finally(() => this.working.delete(server.id));
        this.working.set(server.id, work);
      }
      this.failing = false;
    } catch (error) {
      this.away(error);
    }
  }

  /** The database is away, or something unforeseen: said once, tried again every minute. */
  private away(error: unknown): void {
    if (!this.failing) this.deps.logger.warn({ err: error }, "looking at repositories stopped; trying again every minute");
    this.failing = true;
  }

  // ---- asked for by a person ---------------------------------------------------------------------

  /** Starts a round now, on every server, whatever the time window says. */
  async lookNow(actor: Actor): Promise<void> {
    for (const server of await this.deps.servers.rows()) {
      await this.deps.db.execute(sql`
        INSERT INTO repository_round (server_id, started_at, manual) VALUES (${server.id}::uuid, now(), true)
        ON CONFLICT (server_id) DO UPDATE SET manual = true, problem = NULL, problem_text = NULL, problem_since = NULL, paused_until = NULL,
          requests = CASE WHEN repository_round.finished_at IS NULL AND repository_round.started_at IS NOT NULL THEN repository_round.requests ELSE 0 END,
          started_at = CASE WHEN repository_round.finished_at IS NULL AND repository_round.started_at IS NOT NULL THEN repository_round.started_at ELSE now() END,
          finished_at = NULL`);
    }
    await this.deps.audit.record({ actor, action: "repository_look.run", targetType: "setting", targetId: "repositories.look", metadata: {} });
    void this.tick();
  }

  /** Ends the rounds. What was read stays; the next round reads the rest. */
  async stopNow(actor: Actor): Promise<void> {
    await this.deps.db.execute(sql`UPDATE repository_round SET finished_at = now(), manual = false WHERE finished_at IS NULL AND started_at IS NOT NULL`);
    await this.deps.audit.record({ actor, action: "repository_look.stop", targetType: "setting", targetId: "repositories.look", metadata: {} });
  }

  /** Repositories whose packages were just asked for: the round goes on with them, in its time window. */
  async wake(serverIds: readonly string[]): Promise<void> {
    await this.deps.db.execute(sql`
      UPDATE repository_round SET finished_at = NULL WHERE finished_at IS NOT NULL AND server_id = ANY(${sql.param([...serverIds])}::uuid[])`);
    await this.tick();
  }

  // ---- one server ----------------------------------------------------------------------------------

  private async row(serverId: string): Promise<RoundRow | undefined> {
    return rowsOf(
      await this.deps.db.execute<Row<RoundRow>>(sql`
        SELECT r.*, s.name AS server_name FROM repository_round r JOIN repository_server s ON s.id = r.server_id WHERE r.server_id = ${serverId}::uuid`),
    )[0];
  }

  private async server(serverId: string, now: Date): Promise<void> {
    const settings = await this.deps.settings.get();
    let round = await this.row(serverId);
    if (time(round?.paused_until) > now.getTime()) return;
    const open = !!round?.started_at && !round.finished_at;
    if (!open) {
      if (!inWindow(settings, now)) return;
      if (round?.started_at && now.getTime() - time(round.started_at) < DAY_MS) return;
      await this.deps.db.execute(sql`
        INSERT INTO repository_round (server_id, started_at) VALUES (${serverId}::uuid, now())
        ON CONFLICT (server_id) DO UPDATE SET started_at = now(), finished_at = NULL, manual = false, requests = 0,
          problem = NULL, problem_text = NULL, problem_since = NULL, paused_until = NULL`);
      round = await this.row(serverId);
    } else if (!round!.manual && !inWindow(settings, now)) return;
    if (!round) return;

    let url = "";
    try {
      const target = await this.deps.servers.connection(serverId);
      url = target.url;
      await this.work(serverId, target);
    } catch (error) {
      const stop = this.reason(error, url);
      if (!stop) throw error;
      await this.deps.db.execute(sql`
        UPDATE repository_round SET problem = ${stop.problem}, problem_text = ${stop.message}, paused_until = ${stop.until.toISOString()}::timestamptz,
               problem_since = CASE WHEN problem = ${stop.problem} THEN coalesce(problem_since, now()) ELSE now() END
         WHERE server_id = ${serverId}::uuid`);
    }
  }

  /** What a refusal means for the whole server; null when it is not GitLab's. */
  private reason(error: unknown, url: string): Stop | null {
    if (!(error instanceof GitlabError)) return null;
    if (error.code === "rate_limited") return { problem: "rate_limited", message: "Too many requests (429).", until: gitlabPausedUntil(url) ?? new Date(Date.now() + 60_000) };
    if (error.code === "token_rejected" || error.code === "token_expired" || error.code === "token_no_read" || error.code === "secrets_key_missing") {
      return { problem: "token", message: error.message, until: new Date(Date.now() + DAY_MS) };
    }
    return { problem: "unreachable", message: error.message, until: new Date(Date.now() + RETRY_MS) };
  }

  private async work(serverId: string, target: GitlabTarget): Promise<void> {
    const pause = () => this.pause();
    let spent = 0;
    const count = () => void spent++;
    const ask = async (path: string, query: Record<string, string | number | boolean> = {}) => {
      count();
      const answer = await gitlabGet(target, path, query, true);
      await pause();
      return answer;
    };
    const spend = async () => {
      if (spent > 0) await this.deps.db.execute(sql`UPDATE repository_round SET requests = requests + ${spent} WHERE server_id = ${serverId}::uuid`);
      spent = 0;
    };

    try {
      const listed = await this.deps.links.refreshList(serverId, false, count);
      await this.token(serverId, ask);
      if (listed) await this.archived(serverId, ask);
      await this.groups(serverId, ask);
      const held = await this.gone(serverId, ask);
      await this.deps.packages.tidy(new Date(), true);
      await this.deps.db.execute(sql`
        UPDATE repository_round SET problem = ${held ? "held" : null}::text, problem_text = ${held}::text, paused_until = NULL,
               problem_since = CASE WHEN ${held}::text IS NULL THEN NULL WHEN problem = 'held' THEN problem_since ELSE now() END
         WHERE server_id = ${serverId}::uuid`);
    } finally {
      await spend();
    }

    let failed: number[] = [];
    for (;;) {
      if (this.stopping) return;
      const settings = await this.deps.settings.get();
      const round = await this.row(serverId);
      if (settings.mode === "off" || !round || round.finished_at) return;
      if (!round.manual && !inWindow(settings, new Date())) return;
      if (await this.buildsWait()) {
        await new Promise((resolve) => setTimeout(resolve, Math.min(2_000, (this.deps.pauseMs ?? DEFAULT_PAUSE_MS) * 4 + 20)));
        continue;
      }
      const due = await this.due(serverId, 1);
      if (due.length === 0) {
        await this.deps.db.execute(sql`
          UPDATE repository_round SET finished_at = now(), manual = false, first_done_at = coalesce(first_done_at, now())
           WHERE server_id = ${serverId}::uuid AND finished_at IS NULL`);
        return;
      }
      const repo = due[0]!;
      const reader = new RepositoryReader(target, pause);
      const lockFiles = new LockFilesReader(target, pause);
      try {
        const looked = await reader.look({ repoId: Number(repo.repo_id), branch: repo.default_branch, known: repo.packages_waiting ? null : repo.known });
        failed = [];
        if ("gone" in looked) await this.vanished(serverId, repo, "missing");
        else if (looked.same) await this.unchanged(serverId, repo, looked.branch);
        else {
          await this.store(serverId, repo, looked, reader.requests);
          if (repo.packages) await this.deps.packages.store(serverId, Number(repo.repo_id), looked, await lockFiles.read(Number(repo.repo_id), looked));
        }
      } catch (error) {
        const mine = error instanceof GitlabError && error.code === "server_error";
        const slow = error instanceof GitlabError && error.code === "timeout";
        if ((!mine && !slow) || failed.length + 1 >= FAILURES_TO_STOP) {
          // The server was the problem all along: those before it get their turn again in this round, and
          // this one too, whose files may have been looked at before its lock files could be read.
          await this.deps.db.execute(sql`
            UPDATE repository_look SET tried_at = 'epoch' WHERE server_id = ${serverId}::uuid AND repo_id = ANY(${sql.param([...failed, Number(repo.repo_id)])}::bigint[])`);
          throw error;
        }
        failed.push(Number(repo.repo_id));
        await this.failed(serverId, repo, (error as GitlabError).message, reader.requests);
      } finally {
        spent += reader.requests + lockFiles.requests;
        await spend();
      }
    }
  }

  private async pause(): Promise<void> {
    const ms = this.deps.pauseMs ?? DEFAULT_PAUSE_MS;
    if (ms > 0) await new Promise((resolve) => setTimeout(resolve, ms));
  }

  /** A new build whose lock file is still to be read goes first. */
  private async buildsWait(): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ n: number }>>(sql`SELECT 1 AS n FROM scan_source WHERE state = 'checking' AND next_attempt_at <= now() LIMIT 1`);
    return rowsOf(rows).length > 0;
  }

  // ---- before the repositories -------------------------------------------------------------------

  private async token(serverId: string, ask: Ask): Promise<void> {
    const answer = await ask("/personal_access_tokens/self");
    // Older GitLab does not have this; a refused token shows itself here too.
    if (answer.status === 401) throw refusal(answer)!;
    if (answer.status !== 200) return;
    const said = (answer.body as { expires_at?: unknown } | null)?.expires_at;
    const day = typeof said === "string" && /^\d{4}-\d{2}-\d{2}/.test(said) ? said.slice(0, 10) : null;
    await this.deps.db.execute(sql`UPDATE repository_round SET token_expires_on = ${day}::date WHERE server_id = ${serverId}::uuid`);
  }

  private async archived(serverId: string, ask: Ask): Promise<void> {
    const answer = await ask("/projects", { simple: true, archived: true, per_page: 1 });
    const total = answer.status === 200 ? headerNumber(answer, "x-total") : null;
    await this.deps.db.execute(sql`UPDATE repository_round SET archived = ${total} WHERE server_id = ${serverId}::uuid`);
  }

  /** Groups are chosen by id: one that was renamed is followed. */
  private async groups(serverId: string, ask: Ask): Promise<void> {
    const settings = await this.deps.settings.get();
    if (settings.mode !== "groups") return;
    for (const group of settings.groups.filter((g) => g.serverId === serverId)) {
      const answer = await ask(`/groups/${group.id}`, { with_projects: false });
      const path = answer.status === 200 ? (answer.body as { full_path?: unknown } | null)?.full_path : null;
      if (typeof path === "string" && path && path !== group.path) await this.deps.settings.followGroup(serverId, group.id, path);
    }
  }

  /**
   * Repositories looked at before that GitLab no longer lists: each is asked about once, unless half
   * or more vanished together. Returns what to say when that is so.
   */
  private async gone(serverId: string, ask: Ask): Promise<string | null> {
    // A repository that was renamed or moved is not read again for that, but shown by its new name.
    await this.deps.db.execute(sql`
      UPDATE repository_look k SET path = l.path, web_url = l.web_url FROM repository_list l
       WHERE k.server_id = ${serverId}::uuid AND l.server_id = k.server_id AND l.repo_id = k.repo_id AND (k.path <> l.path OR k.web_url <> l.web_url)`);
    await this.deps.db.execute(sql`
      UPDATE repository_look k SET gone = NULL WHERE k.server_id = ${serverId}::uuid AND k.gone IS NOT NULL
         AND EXISTS (SELECT 1 FROM repository_list l WHERE l.server_id = k.server_id AND l.repo_id = k.repo_id)`);
    const missing = rowsOf(
      await this.deps.db.execute<Row<{ repo_id: string; path: string }>>(sql`
        SELECT k.repo_id, k.path FROM repository_look k WHERE k.server_id = ${serverId}::uuid AND k.gone IS NULL
           AND NOT EXISTS (SELECT 1 FROM repository_list l WHERE l.server_id = k.server_id AND l.repo_id = k.repo_id) ORDER BY k.repo_id`),
    );
    if (missing.length === 0) return null;
    const known = Number(
      rowsOf(await this.deps.db.execute<Row<{ n: string }>>(sql`SELECT count(*) AS n FROM repository_look WHERE server_id = ${serverId}::uuid AND gone IS NULL`))[0]!.n,
    );
    if (missing.length >= MIN_GONE_TO_HOLD && missing.length / known >= GONE_SHARE_TO_HOLD) {
      return `GitLab no longer lists ${missing.length} of ${known} repositories. The token has probably lost access, so none was marked as gone. Test the connection.`;
    }
    for (const repo of missing) {
      const answer = await ask(`/projects/${repo.repo_id}`);
      if (answer.status === 404) await this.vanished(serverId, repo, "missing");
      else if (answer.status === 200) {
        const p = answer.body as { archived?: boolean; marked_for_deletion_on?: string | null; marked_for_deletion_at?: string | null } | null;
        if (p?.marked_for_deletion_on || p?.marked_for_deletion_at) await this.vanished(serverId, repo, "deleting");
        else if (p?.archived) await this.vanished(serverId, repo, "archived");
      } else {
        const refused = refusal(answer);
        if (refused && answer.status === 401) throw refused;
      }
    }
    return null;
  }

  // ---- one repository's result -------------------------------------------------------------------

  /** Still to look at in this round: new, changed, not read last time, or not looked at for a month. */
  private async due(serverId: string, most: number): Promise<DueRow[]> {
    const settings = await this.deps.settings.get();
    const packages = await this.deps.packages.reading();
    return rowsOf(
      await this.deps.db.execute<Row<DueRow>>(sql`
        SELECT l.repo_id, l.path, l.web_url, l.default_branch, l.last_activity_at,
               CASE WHEN k.reader = ${LOOK_READER} AND k.state IN ('read', 'incomplete') THEN k.commit_sha END AS known,
               ${isWaiting(packages, false)} AS packages, ${isWaiting(packages, true)} AS packages_waiting
          FROM repository_list l JOIN repository_round r ON r.server_id = l.server_id
          LEFT JOIN repository_look k ON k.server_id = l.server_id AND k.repo_id = l.repo_id
         WHERE l.server_id = ${serverId}::uuid AND ${isIncluded(settings, sql`l`)} AND ${isDue(packages)}
         ORDER BY (k.repo_id IS NOT NULL), l.last_activity_at DESC NULLS LAST, l.repo_id LIMIT ${most}`),
    );
  }

  private async unchanged(serverId: string, repo: DueRow, branch: string): Promise<void> {
    await this.deps.db.execute(sql`
      UPDATE repository_look SET path = ${repo.path}, web_url = ${repo.web_url}, branch = ${branch}, activity_at = ${iso(repo.last_activity_at)}::timestamptz,
             looked_at = now(), tried_at = now(), last_error = NULL, gone = NULL
       WHERE server_id = ${serverId}::uuid AND repo_id = ${Number(repo.repo_id)}`);
  }

  private async vanished(serverId: string, repo: { repo_id: number | string }, gone: "archived" | "deleting" | "missing"): Promise<void> {
    await this.deps.db.execute(sql`
      UPDATE repository_look SET gone = ${gone}, tried_at = now() WHERE server_id = ${serverId}::uuid AND repo_id = ${Number(repo.repo_id)}`);
    // Never looked at before: nothing to keep, and the next list will not have it.
    await this.deps.db.execute(sql`
      DELETE FROM repository_list l WHERE l.server_id = ${serverId}::uuid AND l.repo_id = ${Number(repo.repo_id)}`);
  }

  /** This repository could not be read this time: an older result stays. */
  private async failed(serverId: string, repo: DueRow, message: string, requests: number): Promise<void> {
    await this.deps.db.execute(sql`
      INSERT INTO repository_look (server_id, repo_id, path, web_url, state, reader, requests, last_error, activity_at)
      VALUES (${serverId}::uuid, ${Number(repo.repo_id)}, ${repo.path}, ${repo.web_url}, 'failed', ${LOOK_READER}, ${requests}, ${message}, ${iso(repo.last_activity_at)}::timestamptz)
      ON CONFLICT (server_id, repo_id) DO UPDATE SET tried_at = now(), last_error = excluded.last_error`);
  }

  private async store(serverId: string, repo: DueRow, found: LookResult, requests: number): Promise<void> {
    const id = Number(repo.repo_id);
    const php = [...new Set(found.files.map((f) => f.php).filter((v): v is string => v !== null))];
    const images = found.files.flatMap((f) => f.images.map((image, i) => ({ path: f.path, position: i, ...image })));
    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`
        INSERT INTO repository_look (server_id, repo_id, path, web_url, state, reasons, reader, branch, commit_sha, activity_at, languages,
                                     gitlab_languages, dockerfile_count, php_asked, skipped_folders, requests, looked_at)
        VALUES (${serverId}::uuid, ${id}, ${repo.path}, ${repo.web_url}, ${found.state}, ${sql.param(found.reasons)}::text[], ${LOOK_READER}, ${found.branch},
                ${found.commitSha}, ${iso(repo.last_activity_at)}::timestamptz, ${sql.param(found.languages)}::text[],
                ${found.gitlabLanguages ? JSON.stringify(found.gitlabLanguages) : null}::jsonb, ${found.dockerfileCount}, ${sql.param(php)}::text[],
                ${sql.param(found.skippedFolders)}::text[], ${requests}, now())
        ON CONFLICT (server_id, repo_id) DO UPDATE SET path = excluded.path, web_url = excluded.web_url, state = excluded.state, reasons = excluded.reasons,
          reader = excluded.reader, branch = excluded.branch, commit_sha = excluded.commit_sha, activity_at = excluded.activity_at,
          languages = excluded.languages, gitlab_languages = excluded.gitlab_languages, dockerfile_count = excluded.dockerfile_count,
          php_asked = excluded.php_asked, skipped_folders = excluded.skipped_folders, requests = excluded.requests, looked_at = now(),
          tried_at = now(), last_error = NULL, gone = NULL`);
      await tx.execute(sql`DELETE FROM repository_base_image WHERE server_id = ${serverId}::uuid AND repo_id = ${id}`);
      if (images.length > 0) {
        await tx.execute(sql`
          INSERT INTO repository_base_image (server_id, repo_id, path, position, image, state, ships, product, version)
          SELECT ${serverId}::uuid, ${id}, x.path, x.position, x.image, x.state, x.ships, x.product, x.version
            FROM json_to_recordset(${JSON.stringify(images)}::json)
              AS x(path text, position int, image text, state text, ships boolean, product text, version text)`);
      }
    });
  }

  // ---- for the screens ---------------------------------------------------------------------------

  async rounds(now = new Date()): Promise<RepositoryRound[]> {
    const settings = await this.deps.settings.get();
    const packages = await this.deps.packages.reading();
    const rows = rowsOf(
      await this.deps.db.execute<Row<RoundRow & { looked: string; left: string }>>(sql`
        SELECT s.id AS server_id, s.name AS server_name, r.started_at, r.finished_at, r.first_done_at, r.manual, r.requests, r.problem, r.problem_text,
               r.problem_since, r.paused_until, r.archived,
               (SELECT count(*) FROM repository_look k WHERE k.server_id = s.id AND k.tried_at >= r.started_at) AS looked,
               (SELECT count(*) FROM repository_list l LEFT JOIN repository_look k ON k.server_id = l.server_id AND k.repo_id = l.repo_id
                 WHERE l.server_id = s.id AND ${isIncluded(settings, sql`l`)} AND ${isDue(packages)}) AS left
          FROM repository_server s LEFT JOIN repository_round r ON r.server_id = s.id ORDER BY s.created_at`),
    );
    return rows.map((r) => {
      const open = settings.mode !== "off" && !!r.started_at && !r.finished_at;
      const pausedFor = time(r.paused_until) > now.getTime() ? r.paused_until : null;
      return {
        serverId: r.server_id,
        serverName: r.server_name,
        running: open && !pausedFor && this.working.has(r.server_id),
        waiting: open && (!!pausedFor || !this.working.has(r.server_id)),
        first: !r.first_done_at,
        startedAt: iso(r.started_at),
        finishedAt: iso(r.finished_at),
        looked: Number(r.looked),
        left: open ? Number(r.left) : 0,
        requests: Number(r.requests ?? 0),
        problem: settings.mode === "off" ? null : r.problem,
        problemText: r.problem_text,
        problemSince: iso(r.problem_since),
        goesOnAt: r.problem === "token" ? null : iso(pausedFor),
        archived: r.archived,
      };
    });
  }

  /** GitLab is asked again at once, after the connection was changed or tested well. */
  async connectionWorks(serverId: string): Promise<void> {
    await this.deps.db.execute(sql`
      UPDATE repository_round SET problem = NULL, problem_text = NULL, problem_since = NULL, paused_until = NULL
       WHERE server_id = ${serverId}::uuid AND problem IN ('token', 'unreachable')`);
  }
}

type Ask = (path: string, query?: Record<string, string | number | boolean>) => ReturnType<typeof gitlabGet>;

/** `l` repository_list, `k` its result, `r` the round. */
const isDue = (packages: Reading) => sql`(k.repo_id IS NULL OR (
  k.tried_at < r.started_at AND (
    ${isWaiting(packages, true)} OR k.reader <> ${LOOK_READER} OR k.gone IS NOT NULL OR k.looked_at IS NULL OR k.last_error IS NOT NULL
    OR k.state NOT IN ('read', 'incomplete', 'empty')
    OR k.activity_at IS DISTINCT FROM l.last_activity_at OR k.branch IS DISTINCT FROM coalesce(l.default_branch, k.branch)
    OR k.looked_at < l.last_activity_at + ${sql.raw(`interval '${ACTIVITY_LAG}'`)}
    OR k.looked_at < now() - ${sql.raw(`interval '${AGAIN_AFTER_DAYS} days'`)})))`;
