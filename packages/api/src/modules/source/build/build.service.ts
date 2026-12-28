import { sql, type SQL } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import { buildPackagesStates, sourceReasonText, type BuildPackagesOverview, type BuildPackagesState, type BuildPackagesStatus, type SourceLockFile, type SourceReason } from "@sbom/shared";
import type { Database } from "../../../db/client.js";
import { BadRequestError, ConflictError } from "../../../lib/errors.js";
import { rowsOf, type Row } from "../../../lib/rows.js";
import type { Actor, AuditService } from "../../admin/audit.service.js";
import { noteMaliciousBuildPackages } from "../../malicious/hits.js";
import { gitlabPausedUntil, GitlabError } from "../../repositories/gitlab-client.js";
import type { RepositoryServersService } from "../../repositories/repositories.service.js";
import { pick } from "../find.js";
import { BUILD_READER } from "../lockfiles.js";
import { passes, SourceProblem, type BuildFound, type Place, type SourceReader } from "../reader.service.js";
import type { SourceSettings } from "../settings.js";
import { BUILD_STATE, forgetBuildLists, hasLockFile, keepBuildList } from "./lists.js";
import type { BuildPackagesSettings } from "./settings.js";

/** As for the lock files themselves: about 19 hours in all. */
const PAUSES_MIN = [1, 5, 15, 60, 180, 360, 540];
const HEARTBEAT_MS = 60_000;
const DEFAULT_PAUSE_MS = 500;
const TIDY_MS = 3600_000;
/** While the time window is closed. */
const WINDOW_MIN = 10;
/** Before everything else in the queue: a new build, or somebody asked for this one. */
const FIRST = sql`'epoch'::timestamptz`;

interface QueuedRow {
  scan_id: string;
  project_id: string;
  commit_sha: string | null;
  current: boolean;
  readable: boolean;
  src_state: string;
  server_id: string | null;
  repo_id: string | null;
  lock_files: string[];
  candidates: SourceLockFile[];
  attempts: number;
  again_at: string | null;
  first: boolean;
}

class WindowClosed extends Error {}

/** `a` a project instance: its current build has a lock file that was read. */
const CURRENT_WITH_LOCK_FILE = sql`project_instance a JOIN scan_source src ON src.scan_id = a.latest_scan_id`;

/**
 * Reads the packages current builds use for building only, and keeps them apart from everything else.
 *
 * A new build costs nothing: its lock file is read for its packages anyway, and `keep` takes the rest. For
 * builds from before, the lock file is read once more: one at a time with a pause, behind new builds.
 * `scan_build_packages` is the queue and the result, so a restart goes on. Nothing here changes the
 * build: when GitLab does not answer, its packages and figures stay as they are.
 */
export class BuildPackagesService {
  private timer: NodeJS.Timeout | null = null;
  private running: Promise<void> | null = null;
  private stopping = false;
  private failing = false;
  private lastTidy = 0;

  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      servers: Pick<RepositoryServersService, "connection">;
      reader: SourceReader;
      source: SourceSettings;
      settings: BuildPackagesSettings;
      /** The lock files somebody chose for a project, or null. */
      choiceOf: (projectId: string, serverId: string, repoId: number) => Promise<{ paths: string[] } | null>;
      /** Requests may be sent now: the time window of Repositories. */
      windowOpen: () => Promise<boolean>;
      /** Repositories without an image are read in their own round: starts it again. */
      wakeRepositories: () => Promise<void>;
      checkPackages: () => void;
      logger: FastifyBaseLogger;
      /** Tests set 0. */
      pauseMs?: number;
    },
  ) {}

  start(): void {
    if (this.timer) return;
    this.stopping = false;
    this.timer = setInterval(() => void this.tick(), HEARTBEAT_MS);
    this.timer.unref();
    setTimeout(() => void this.tick(), 15_000).unref();
  }

  stop(): void {
    this.stopping = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** For tests: until nothing works any more. */
  async idle(): Promise<void> {
    await this.tick();
    while (this.running) await this.running;
  }

  async active(): Promise<boolean> {
    return (await this.deps.settings.active()) && (await this.deps.source.on());
  }

  /** One at a time, whoever asks. */
  tick(): Promise<void> {
    this.running ??= this.work()
      .then(() => void (this.failing = false))
      .catch((err: unknown) => {
        // The database is away, or something unforeseen: said once, tried again every minute.
        if (!this.failing) this.deps.logger.warn({ err }, "reading build packages stopped; trying again every minute");
        this.failing = true;
      })
      .finally(() => {
        this.running = null;
      });
    return this.running;
  }

  // ---- while a lock file is read for its packages ------------------------------------------------

  /** Called by the reader with every lock file it just read. Never fails it. */
  async keep(place: Place, path: string, found: BuildFound): Promise<void> {
    try {
      if ((!found.mayIncludeDev && found.development === null) || !(await this.active())) return;
      await this.kept(place, path, found);
    } catch (err) {
      this.deps.logger.warn({ err }, "build packages of a lock file could not be kept; it is read again for them");
    }
  }

  private async kept(place: Place, path: string, found: BuildFound): Promise<number | null> {
    if (!found.mayIncludeDev && found.development === null) throw new SourceProblem("too_many_packages");
    const list = found.mayIncludeDev ? null : await keepBuildList(this.deps.db, "npm", found.development!);
    await this.deps.db.execute(sql`
      INSERT INTO build_lock_file (server_id, repo_id, commit_sha, path, reader, list_id)
      VALUES (${place.serverId}::uuid, ${place.repoId}, ${place.commit}, ${path}, ${BUILD_READER}, ${list})
      ON CONFLICT (server_id, repo_id, commit_sha, path) DO UPDATE SET reader = excluded.reader, list_id = excluded.list_id, read_at = now()`);
    return list;
  }

  /** A build's source was just stored. Never waited for, never throws. */
  afterSource(scanId: string): void {
    void (async () => {
      if (!(await this.active())) return;
      // Another lock file than before: what was read from the old one says nothing about this build.
      await this.deps.db.execute(sql`
        UPDATE scan_build_packages sb SET state = NULL, reader = NULL FROM scan_source src
         WHERE sb.scan_id = ${scanId}::uuid AND src.scan_id = sb.scan_id AND src.state = 'read' AND sb.state = 'read'
           AND (SELECT array_agg(sl.path) FROM scan_build_list sl WHERE sl.scan_id = sb.scan_id) IS NOT NULL
           AND EXISTS (SELECT 1 FROM scan_build_list sl WHERE sl.scan_id = sb.scan_id AND NOT (sl.path = ANY(src.lock_files)))`);
      if ((await this.queue(sql`a.latest_scan_id = ${scanId}::uuid`, FIRST)) > 0) await this.again();
    })().catch((err: unknown) => this.deps.logger.warn({ err, scanId }, "could not queue reading a build's build packages"));
  }

  /** Works off what was queued just now, also when the queue is being worked off already. */
  private async again(): Promise<void> {
    if (this.running) await this.running;
    await this.tick();
  }

  // ---- the queue ---------------------------------------------------------------------------------

  /** Over `a` and `src`: a build whose build packages can be read. The first round is over when all of these were. */
  private async queueable(): Promise<SQL> {
    return sql`(${hasLockFile()} AND ${await this.deps.source.projectsOn(sql`a.project_id`)})`;
  }

  /** Queues the current builds `where` (over `a`), with what they had until they are read. */
  private async queue(where: SQL, at: SQL, fresh = false): Promise<number> {
    const rows = await this.deps.db.execute(sql`
      INSERT INTO scan_build_packages (scan_id, next_attempt_at, again_at)
      SELECT DISTINCT a.latest_scan_id, ${at}, ${fresh ? sql`now()` : sql`NULL::timestamptz`} FROM ${CURRENT_WITH_LOCK_FILE}
       WHERE a.status <> 'inactive' AND ${await this.queueable()} AND ${where}
      ON CONFLICT (scan_id) DO UPDATE SET next_attempt_at = excluded.next_attempt_at, attempts = 0, reason = NULL, detail = NULL,
        again_at = coalesce(excluded.again_at, scan_build_packages.again_at) RETURNING 1`);
    return rowsOf(rows).length;
  }

  /** Current builds that are not in the queue yet: from before it was switched on, or read by an older reader. */
  private catchUp(): Promise<number> {
    return this.queue(
      sql`NOT EXISTS (SELECT 1 FROM scan_build_packages sb WHERE sb.scan_id = a.latest_scan_id
        AND (sb.next_attempt_at IS NOT NULL OR sb.state = 'failed' OR sb.reader = ${BUILD_READER}))`,
      sql`now()`,
    );
  }

  private async work(): Promise<void> {
    await this.tidy();
    if (!(await this.active())) return;
    await this.catchUp();
    let read = 0;
    try {
      for (;;) {
        if (this.stopping || !(await this.active())) return;
        // A new build whose lock file is still to be read goes first; it starts this again when it is done.
        const busy = await this.deps.db.execute(sql`SELECT 1 FROM scan_source WHERE state = 'checking' AND next_attempt_at <= now() LIMIT 1`);
        if (rowsOf(busy).length > 0) return;
        const due = rowsOf(
          await this.deps.db.execute<Row<QueuedRow>>(sql`
            SELECT sb.scan_id, a.project_id, lower(s.commit_sha) AS commit_sha, a.latest_scan_id = sb.scan_id AS current, ${hasLockFile()} AS readable,
                   src.state AS src_state, src.server_id, src.repo_id, src.lock_files, src.candidates, sb.attempts, sb.again_at, sb.next_attempt_at = ${FIRST} AS first
              FROM scan_build_packages sb JOIN scan s ON s.id = sb.scan_id JOIN project_instance a ON a.id = s.instance_id
              JOIN scan_source src ON src.scan_id = sb.scan_id
             WHERE sb.next_attempt_at <= now() AND ${await this.deps.source.projectsOn(sql`a.project_id`)}
             ORDER BY sb.next_attempt_at, s.created_at DESC, sb.scan_id LIMIT 1`),
        )[0];
        if (!due) return;
        await this.one(due);
        read++;
      }
    } finally {
      if (read > 0) {
        await noteMaliciousBuildPackages(this.deps.db);
        this.deps.checkPackages();
      }
    }
  }

  private async one(row: QueuedRow): Promise<void> {
    const { db } = this.deps;
    if (row.current && row.readable && !row.server_id) {
      // Linking the repository again reads the source again, with the new server, and queues this build anew.
      await this.end(row.scan_id, "server_removed", null);
      return;
    }
    if (!row.current || !row.readable || !row.server_id || !row.repo_id || !row.commit_sha) {
      // No longer the current build, or its source is being read again, which queues it anew.
      await db.execute(row.current ? sql`UPDATE scan_build_packages SET next_attempt_at = NULL WHERE scan_id = ${row.scan_id}::uuid` : sql`DELETE FROM scan_build_packages WHERE scan_id = ${row.scan_id}::uuid`);
      return;
    }
    const place: Place = { serverId: row.server_id, repoId: Number(row.repo_id), commit: row.commit_sha };
    try {
      const lists: Array<{ path: string; list: number | null }> = [];
      for (const path of await this.pathsOf(row, place)) lists.push({ path, list: await this.listOf(place, path, row) });
      await db.transaction(async (tx) => {
        const done = await tx.execute(sql`
          UPDATE scan_build_packages SET state = 'read', reason = NULL, detail = NULL, reader = ${BUILD_READER}, attempts = 0, next_attempt_at = NULL, read_at = now()
           WHERE scan_id = ${row.scan_id}::uuid RETURNING 1`);
        if (rowsOf(done).length === 0) return;
        await tx.execute(sql`DELETE FROM scan_build_list WHERE scan_id = ${row.scan_id}::uuid`);
        await tx.execute(sql`
          INSERT INTO scan_build_list (scan_id, path, list_id)
          SELECT ${row.scan_id}::uuid, x.path, x.list FROM jsonb_to_recordset(${JSON.stringify(lists)}::jsonb) AS x(path text, list bigint)`);
        // Another lock file was chosen: what only the old one listed was never used.
        await tx.execute(sql`
          DELETE FROM scan_build_malicious sm WHERE sm.scan_id = ${row.scan_id}::uuid AND NOT EXISTS (
            SELECT 1 FROM scan_build_list sl JOIN build_list_package lp ON lp.list_id = sl.list_id WHERE sl.scan_id = sm.scan_id AND lp.package_id = sm.package_id)`);
      });
    } catch (error) {
      await this.failed(row, place.serverId, error);
    }
  }

  private async failed(row: QueuedRow, serverId: string, error: unknown): Promise<void> {
    if (error instanceof WindowClosed) return this.postpone(serverId, sql`now() + make_interval(mins => ${WINDOW_MIN})`, null, sql`sb.next_attempt_at <> ${FIRST}`);
    if (error instanceof GitlabError && error.code === "rate_limited") {
      const target = await this.deps.servers.connection(serverId).catch(() => null);
      const until = (target && gitlabPausedUntil(target.url)) ?? new Date(Date.now() + 60_000);
      return this.postpone(serverId, sql`${until.toISOString()}::timestamptz`, null);
    }
    const message = error instanceof Error ? error.message : String(error);
    if (passes(error)) {
      const pause = PAUSES_MIN[row.attempts];
      if (pause !== undefined) {
        // The server is the problem: the others would only wait for the same answer.
        await this.postpone(serverId, sql`now() + make_interval(mins => ${pause})`, { reason: "no_answer", detail: message });
        await this.deps.db.execute(sql`UPDATE scan_build_packages SET attempts = attempts + 1 WHERE scan_id = ${row.scan_id}::uuid`);
        return;
      }
      return this.end(row.scan_id, "no_answer", message);
    }
    if (error instanceof SourceProblem) return this.end(row.scan_id, error.reason, error.detail);
    if (error instanceof GitlabError) {
      if (!error.code.startsWith("token_")) return this.end(row.scan_id, "connection", error.message);
      const reason = error.code === "token_no_read" ? "not_allowed" : "token_rejected";
      await this.postpone(serverId, sql`now() + interval '1 hour'`, { reason, detail: null });
      return this.end(row.scan_id, reason, null);
    }
    this.deps.logger.error({ err: error, scanId: row.scan_id }, "reading a build's build packages failed");
    await this.end(row.scan_id, "error", null);
  }

  /** Every build of this server waits; `trouble` says so on the screens, and lets alerts go out meanwhile. */
  private async postpone(serverId: string, until: SQL, trouble: { reason: SourceReason; detail: string | null } | null, which: SQL = sql`true`): Promise<void> {
    await this.deps.db.execute(sql`
      UPDATE scan_build_packages sb SET next_attempt_at = ${until} ${trouble ? sql`, reason = ${trouble.reason}, detail = ${trouble.detail}` : sql``}
        FROM scan_source src WHERE src.scan_id = sb.scan_id AND src.server_id = ${serverId}::uuid AND sb.next_attempt_at < ${until} AND ${which}`);
  }

  /** It did not work. What was read before stays, as the file at that commit is still the same. */
  private async end(scanId: string, reason: SourceReason, detail: string | null): Promise<void> {
    await this.deps.db.execute(sql`
      UPDATE scan_build_packages SET state = coalesce(state, 'failed'), reason = ${reason}, detail = ${detail}, next_attempt_at = NULL,
             reader = CASE WHEN state = 'read' THEN ${BUILD_READER}::int ELSE reader END
       WHERE scan_id = ${scanId}::uuid`);
  }

  /** The lock files of the build. One that lists nothing but build packages was not noted with it. */
  private async pathsOf(row: QueuedRow, place: Place): Promise<string[]> {
    if (row.src_state === "read") return row.lock_files;
    const choice = await this.deps.choiceOf(row.project_id, place.serverId, place.repoId);
    if (choice && choice.paths.length > 0) return choice.paths;
    if (row.candidates.length === 1) return [row.candidates[0]!.path];
    await this.mayAsk(row);
    const listing = await this.deps.reader.list(place);
    const picked = pick(listing, listing.managers);
    if (picked.state !== "read") throw new SourceProblem("no_lock_file");
    return picked.paths;
  }

  private async listOf(place: Place, path: string, row: QueuedRow): Promise<number | null> {
    const known = rowsOf(
      await this.deps.db.execute<Row<{ list_id: string | null }>>(sql`
        SELECT list_id FROM build_lock_file WHERE server_id = ${place.serverId}::uuid AND repo_id = ${place.repoId} AND commit_sha = ${place.commit} AND path = ${path}
           AND reader = ${BUILD_READER} AND read_at >= coalesce(${row.again_at}::timestamptz, '-infinity')`),
    )[0];
    if (known) return known.list_id === null ? null : Number(known.list_id);
    await this.mayAsk(row);
    const ms = this.deps.pauseMs ?? DEFAULT_PAUSE_MS;
    const found = await this.deps.reader.readBuildPackages(place, path, () => (ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve()));
    if (!found) throw new SourceProblem("file_missing", path);
    return this.kept(place, path, found);
  }

  private async mayAsk(row: QueuedRow): Promise<void> {
    if (!row.first && !(await this.deps.windowOpen())) throw new WindowClosed();
  }

  /** Only current builds keep their lists; what was malicious stays noted with the older ones. */
  private async tidy(): Promise<void> {
    if (Date.now() - this.lastTidy < TIDY_MS) return;
    this.lastTidy = Date.now();
    const { db } = this.deps;
    const any = await db.execute(sql`SELECT 1 FROM build_list LIMIT 1`);
    if (rowsOf(any).length === 0) return;
    await noteMaliciousBuildPackages(db);
    await db.execute(sql`DELETE FROM scan_build_packages sb WHERE NOT EXISTS (SELECT 1 FROM project_instance a WHERE a.latest_scan_id = sb.scan_id)`);
    await db.execute(sql`
      DELETE FROM build_lock_file f WHERE f.read_at < now() - interval '1 day' AND NOT EXISTS (
        SELECT 1 FROM scan_build_list sl JOIN scan_source src ON src.scan_id = sl.scan_id JOIN scan s ON s.id = sl.scan_id
         WHERE sl.path = f.path AND src.server_id = f.server_id AND src.repo_id = f.repo_id AND lower(s.commit_sha) = f.commit_sha)`);
    await forgetBuildLists(db);
  }

  // ---- asked for by a person ---------------------------------------------------------------------

  async save(on: boolean, actor: Actor): Promise<void> {
    await this.deps.settings.save(on, actor);
    if (!on) return;
    // Queued at once: alerts of the first round wait for the rest of it.
    if (await this.active()) await this.catchUp();
    void this.again();
    await this.deps.wakeRepositories();
  }

  async readAllAgain(actor: Actor): Promise<number> {
    if (!(await this.active())) throw new ConflictError("Build packages are not checked: this, source packages or the malicious check is switched off.");
    const builds = await this.queue(sql`true`, sql`now()`, true);
    await this.deps.audit.record({ actor, action: "build_packages.read_again", targetType: "setting", targetId: "repositories.build_packages", metadata: { builds } });
    void this.again();
    return builds;
  }

  async checkNow(instanceId: string): Promise<void> {
    if (!(await this.active())) throw new ConflictError("Build packages are not checked: this, source packages or the malicious check is switched off.");
    if ((await this.queue(sql`a.id = ${instanceId}::uuid`, FIRST, true)) === 0) throw new BadRequestError("The lock file of the current build was not read.");
    void this.again();
  }

  // ---- for the screens ---------------------------------------------------------------------------

  /** The current build of a project; the caller has checked that the project may be read. */
  async forInstance(instanceId: string, canChoose: boolean): Promise<BuildPackagesStatus | null> {
    const { on } = await this.deps.settings.get();
    const row = rowsOf(
      await this.deps.db.execute<Row<{ project_id: string; state: BuildPackagesState; read: boolean; queued: boolean; reason: SourceReason | null; detail: string | null; next_attempt_at: string | null; packages: string; unchecked: string; feed: string | null; partly: boolean; malicious: string; src_state: string | null }>>(sql`
        SELECT a.project_id, ${BUILD_STATE} AS state, coalesce(sb.state = 'read', false) AS read, sb.next_attempt_at IS NOT NULL AS queued, sb.reason, sb.detail, sb.next_attempt_at,
               src.state AS src_state, n.packages, n.unchecked, n.feed,
               (EXISTS (SELECT 1 FROM scan_build_list x WHERE x.scan_id = sb.scan_id AND x.list_id IS NULL) AND EXISTS (SELECT 1 FROM scan_build_list x WHERE x.scan_id = sb.scan_id AND x.list_id IS NOT NULL)) AS partly,
               (SELECT count(DISTINCT sm.package_id) FROM scan_build_malicious sm JOIN build_package_malicious bm ON bm.package_id = sm.package_id
                 WHERE sm.scan_id = a.latest_scan_id AND NOT EXISTS (SELECT 1 FROM malicious_acknowledgement ack
                   WHERE ack.malicious_package_id = bm.malicious_package_id AND (ack.project_id IS NULL OR ack.project_id = a.project_id))) AS malicious
          FROM project_instance a LEFT JOIN scan_source src ON src.scan_id = a.latest_scan_id LEFT JOIN scan_build_packages sb ON sb.scan_id = a.latest_scan_id
          LEFT JOIN LATERAL (
            SELECT count(*) AS packages, count(*) FILTER (WHERE bp.mal_feed_built_at IS NULL) AS unchecked, min(bp.mal_feed_built_at) AS feed
              FROM build_package bp WHERE bp.id IN (SELECT lp.package_id FROM scan_build_list sl JOIN build_list_package lp ON lp.list_id = sl.list_id WHERE sl.scan_id = sb.scan_id)) n ON true
         WHERE a.id = ${instanceId}::uuid AND a.latest_scan_id IS NOT NULL`),
    )[0];
    if (!row || (!on && !row.read)) return null;
    const active = on && (await this.active());
    let { state } = row;
    let why: string | null = null;
    if (!(await this.deps.settings.maliciousOn())) [state, why] = ["not_checked", "The check for malicious packages is switched off."];
    else if (state === "not_checked") why = row.src_state === "checking" ? "The lock file of this build is being read." : "The lock file of this build was not read. See Source.";
    else if (state === "failed") why = sourceReasonText(row.reason, row.detail);
    else if (state === "waiting") {
      if (row.read) why = `${(Number(row.packages) - Number(row.unchecked)).toLocaleString("en-US")} of ${Number(row.packages).toLocaleString("en-US")} checked.`;
      else if (row.reason) why = sourceReasonText(row.reason, row.detail);
      else why = (await this.deps.source.onFor(row.project_id)) ? "This build was read before build packages were checked. It waits for its turn." : "Reading source packages is switched off for this project.";
    }
    return {
      state,
      packages: row.read && state !== "cannot_tell" ? Number(row.packages) : null,
      malicious: Number(row.malicious),
      partly: row.partly === true,
      why,
      nextAttemptAt: state === "waiting" && row.reason && row.next_attempt_at ? new Date(row.next_attempt_at).toISOString() : null,
      feedBuiltAt: state === "checked" && row.feed ? new Date(row.feed).toISOString() : null,
      on,
      canCheck: active && canChoose && (state === "failed" || (state === "waiting" && !row.read)),
    };
  }

  async overview(): Promise<BuildPackagesOverview> {
    const { db } = this.deps;
    const { on } = await this.deps.settings.get();
    const rows = rowsOf(
      await db.execute<Row<{ id: string; name: string; state: BuildPackagesState | null; queueable: boolean; done: boolean; n: string }>>(sql`
        SELECT x.id, x.name, x.state, x.queueable, x.done, count(x.instance) AS n
          FROM (SELECT e.id, e.name, e.stage_order, a.id AS instance, CASE WHEN a.id IS NOT NULL THEN ${BUILD_STATE} END AS state, ${await this.queueable()} AS queueable, sb.state IS NOT NULL AS done
                  FROM environment e
                  LEFT JOIN project_instance a ON a.environment_id = e.id AND a.status <> 'inactive' AND a.latest_scan_id IS NOT NULL
                  LEFT JOIN scan_source src ON src.scan_id = a.latest_scan_id LEFT JOIN scan_build_packages sb ON sb.scan_id = a.latest_scan_id) x
         GROUP BY 1, 2, 3, 4, 5, x.stage_order ORDER BY x.stage_order, x.name`),
    );
    const environments = new Map<string, BuildPackagesOverview["environments"][number]>();
    const builds = { all: 0, done: 0 };
    for (const r of rows) {
      const env = environments.get(r.id) ?? { id: r.id, name: r.name, states: Object.fromEntries(buildPackagesStates.map((s) => [s, 0])) as Record<BuildPackagesState, number> };
      environments.set(r.id, env);
      if (!r.state) continue;
      env.states[r.state] += Number(r.n);
      if (r.queueable) builds.all += Number(r.n);
      if (r.queueable && r.done) builds.done += Number(r.n);
    }
    const more = rowsOf(
      await db.execute<Row<{ all: string; done: string; packages: string }>>(sql`
        SELECT count(*) AS all, count(*) FILTER (WHERE p.build_reader = ${BUILD_READER}) AS done, (SELECT count(*) FROM build_package) AS packages
          FROM repository_packages p WHERE p.ended_at IS NULL AND p.state IS NOT NULL`),
    )[0]!;
    return {
      on,
      blocked: !on ? null : !(await this.deps.settings.maliciousOn()) ? "malicious" : !(await this.deps.source.on()) ? "source" : null,
      environments: [...environments.values()],
      builds,
      windowClosed: !(await this.deps.windowOpen()),
      repositories: Number(more.all) > 0 ? { all: Number(more.all), done: Number(more.done) } : null,
      packages: Number(more.packages),
    };
  }
}
