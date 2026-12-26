import { sql, type SQL } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import type { ProjectSource, SourceGap, SourceLeftOut, SourceLockFile, SourceReason, SourceState, SourceStatus } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { BadRequestError, ConflictError, NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { computeIdentityHash } from "../ingestion/cyclonedx.js";
import { GitlabError } from "../repositories/gitlab-client.js";
import type { RepositoryLinksService } from "../repositories/links.service.js";
import type { RepositoryServersService } from "../repositories/repositories.service.js";
import { isFullCommit, pathOnServer, repositoryAddress } from "./address.js";
import { sourceMethod } from "./compare.js";
import { pick } from "./find.js";
import { passes, purlOf, SourceProblem, type Place, type ReadFile, type SourceReader } from "./reader.service.js";
import type { SourceSettings } from "./settings.js";
import { SOURCE_COLUMNS, sourceStatusOf, type SourceRow } from "./status.js";

/** Pauses between attempts while GitLab does not answer: about 19 hours in all, then it counts as failed. */
const PAUSES_MIN = [1, 5, 15, 60, 180, 360, 540];
const HEARTBEAT_MS = 60_000;
/** Builds read at the same time. GitLab's own limit of requests applies on top. */
const AT_ONCE = 2;

interface BuildRow {
  id: string;
  instance_id: string;
  project_id: string;
  commit_sha: string | null;
  repository_id: string | null;
  repository_url: string | null;
  attempts: number;
}

interface Link {
  serverId: string;
  repoId: number;
  path: string;
}

type Outcome =
  | { state: "read"; place: Place; repoPath: string; files: ReadFile[]; chosen: boolean; candidates: SourceLockFile[]; incomplete: boolean }
  | {
      state: Exclude<SourceState, "read" | "checking">;
      reason?: SourceReason;
      detail?: string | null;
      place?: Place;
      repoPath?: string;
      candidates?: SourceLockFile[];
      incomplete?: boolean;
    };

/**
 * Adds the packages of a project's lock file to its builds: after an upload was answered, in the
 * background, from GitLab at the build's exact commit.
 *
 * `scan_source` is the queue and the result: a row in state `checking` is work, whoever restarts. Only
 * linked repositories on connected servers are read, and nothing here can fail an upload.
 */
export class SourceService {
  private timer: NodeJS.Timeout | null = null;
  private readonly working = new Set<string>();
  private lastTidy = 0;

  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      servers: RepositoryServersService;
      links: RepositoryLinksService;
      reader: SourceReader;
      settings: SourceSettings;
      /** Checks new packages (vulnerabilities, malicious packages) and recounts the builds waiting for it. */
      checkPackages: () => void;
      /** A build's source was stored: its build packages are next. */
      afterStored: (scanId: string) => void;
      logger: FastifyBaseLogger;
    },
  ) {}

  // ---- the queue -------------------------------------------------------------------------------

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), HEARTBEAT_MS);
    this.timer.unref();
    setTimeout(() => void this.tick(), 5_000).unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** After an upload: never waited for, never throws. */
  afterUpload(scanId: string): void {
    void this.enqueue(scanId)
      .then((queued) => (queued ? this.tick() : undefined))
      .catch((err: unknown) => this.deps.logger.warn({ err, scanId }, "could not queue reading a build's source"));
  }

  private async enqueue(scanId: string): Promise<boolean> {
    const made = await this.deps.db.execute<Row<{ scan_id: string }>>(sql`
      INSERT INTO scan_source (scan_id, state, next_attempt_at)
      SELECT s.id, 'checking', now() FROM scan s JOIN project_instance a ON a.id = s.instance_id
       WHERE s.id = ${scanId}::uuid AND ${await this.deps.settings.projectsOn(sql`a.project_id`)}
      ON CONFLICT (scan_id) DO NOTHING RETURNING scan_id`);
    return rowsOf(made).length > 0;
  }

  /** Works off everything that is due, a few at a time. */
  async tick(): Promise<void> {
    try {
      if (!(await this.deps.settings.on())) return;
      await this.catchUp();
      while (this.working.size < AT_ONCE) {
        const busy = [...this.working];
        const due = rowsOf(
          await this.deps.db.execute<Row<{ scan_id: string }>>(sql`
            SELECT scan_id FROM scan_source WHERE state = 'checking' AND next_attempt_at <= now()
               AND NOT (scan_id = ANY(${sql.param(busy)}::uuid[]))
             ORDER BY next_attempt_at, scan_id LIMIT 1`),
        )[0];
        // Another call of tick may have taken it while this one was asking.
        if (!due || this.working.has(due.scan_id)) break;
        this.working.add(due.scan_id);
        void this.process(due.scan_id)
          .catch((err: unknown) => this.deps.logger.error({ err, scanId: due.scan_id }, "reading a build's source failed"))
          .finally(() => {
            this.working.delete(due.scan_id);
            void this.tick();
          });
      }
      if (Date.now() - this.lastTidy > 3600_000) {
        this.lastTidy = Date.now();
        await this.deps.reader.forgetUnused();
      }
    } catch (err) {
      this.deps.logger.warn({ err }, "looking for builds whose source is to be read failed");
    }
  }

  /** Builds that arrived since reading was switched on and were not queued: the server stopped just then. */
  private async catchUp(): Promise<void> {
    const since = await this.deps.settings.since();
    if (!since) return;
    await this.deps.db.execute(sql`
      INSERT INTO scan_source (scan_id, state, next_attempt_at)
      SELECT s.id, 'checking', now() FROM scan s JOIN project_instance a ON a.id = s.instance_id
       WHERE s.created_at >= ${since.toISOString()}::timestamptz AND s.created_at < now() - interval '30 seconds'
         AND ${await this.deps.settings.projectsOn(sql`a.project_id`, sql`s.created_at`)}
         AND NOT EXISTS (SELECT 1 FROM scan_source src WHERE src.scan_id = s.id)
      ON CONFLICT (scan_id) DO NOTHING`);
  }

  /** Nothing is waiting or being read. For tests. */
  async idle(): Promise<void> {
    for (;;) {
      await this.tick();
      if (this.working.size === 0) {
        const due = await this.deps.db.execute(sql`SELECT 1 FROM scan_source WHERE state = 'checking' AND next_attempt_at <= now() LIMIT 1`);
        if (rowsOf(due).length === 0 || !(await this.deps.settings.on())) return;
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  }

  // ---- one build -------------------------------------------------------------------------------

  private async process(scanId: string): Promise<void> {
    const build = rowsOf(
      await this.deps.db.execute<Row<BuildRow>>(sql`
        SELECT s.id, s.instance_id, a.project_id, s.commit_sha, s.repository_id, s.repository_url, src.attempts
          FROM scan s JOIN project_instance a ON a.id = s.instance_id JOIN scan_source src ON src.scan_id = s.id
         WHERE s.id = ${scanId}::uuid AND src.state = 'checking'`),
    )[0];
    if (!build) return;
    let outcome: Outcome;
    try {
      outcome = await this.look(build);
    } catch (error) {
      if (passes(error)) {
        const message = (error as GitlabError).message;
        const pause = PAUSES_MIN[build.attempts];
        if (pause !== undefined) {
          await this.deps.db.execute(sql`
            UPDATE scan_source SET attempts = attempts + 1, reason = 'no_answer', detail = ${message},
                   next_attempt_at = now() + make_interval(mins => ${pause})
             WHERE scan_id = ${scanId}::uuid AND state = 'checking'`);
          return;
        }
        outcome = { state: "failed", reason: "no_answer", detail: message };
      } else if (error instanceof SourceProblem) outcome = { state: "failed", reason: error.reason, detail: error.detail };
      else if (error instanceof GitlabError) {
        outcome = error.code.startsWith("token_")
          ? { state: "failed", reason: error.code === "token_no_read" ? "not_allowed" : "token_rejected" }
          : { state: "failed", reason: "connection", detail: error.message };
      } else {
        this.deps.logger.error({ err: error, scanId }, "reading a build's source failed");
        outcome = { state: "failed", reason: "error" };
      }
    }
    await this.store(build, outcome);
  }

  /** Decides what to read, and reads it. Nothing is stored here. */
  private async look(build: BuildRow): Promise<Outcome> {
    const found = await this.repositoryOf(build);
    if ("state" in found) return found;
    const { link } = found;
    const commit = build.commit_sha!.toLowerCase();
    const place: Place = { serverId: link.serverId, repoId: link.repoId, commit };
    const at = { place, repoPath: link.path };
    const choice = await this.choiceOf(build.project_id, link.serverId, link.repoId);
    if (choice?.imageOnly) {
      // Listed only so the choice can be changed later; the build does not wait for it.
      const files = await this.deps.reader.list(place).then((l) => l.lockFiles).catch(() => undefined);
      return { state: "not_checked", reason: "image_only", ...(files ? { candidates: files } : {}), ...at };
    }
    try {
      await this.deps.reader.requireCommit(place);
      const listing = await this.deps.reader.list(place);
      if (choice) {
        // Also with a choice made the files are listed: whoever wants to change it sees what there is now.
        const candidates = [...listing.lockFiles, ...choice.paths.filter((p) => !listing.lockFiles.some((f) => f.path === p)).map(lockFile)];
        const files: ReadFile[] = [];
        for (const path of choice.paths) {
          const file = await this.deps.reader.read(place, path);
          if (!file) {
            return { state: "choose", reason: "file_missing", detail: path, candidates: listing.lockFiles, incomplete: listing.incomplete, ...at };
          }
          files.push(file);
        }
        return { state: "read", files, chosen: true, candidates, incomplete: listing.incomplete, ...at };
      }
      const picked = pick(listing, listing.managers);
      const seen = { candidates: listing.lockFiles, incomplete: listing.incomplete, ...at };
      if (picked.state === "choose") return { ...seen, state: "choose", reason: picked.reason, candidates: picked.candidates };
      if (picked.state !== "read") {
        // Not finding something in half a list says nothing.
        if (listing.incomplete) return { ...seen, state: "failed", reason: "too_many_files" };
        return { ...seen, state: picked.state, ...(picked.state === "no_lock_file" ? { reason: "no_lock_file" as const } : {}) };
      }
      const file = await this.deps.reader.read(place, picked.paths[0]!);
      if (!file) throw new SourceProblem("damaged", "It could not be downloaded.");
      return { ...seen, state: "read", files: [file], chosen: false };
    } catch (error) {
      if (error instanceof SourceProblem) return { state: "failed", reason: error.reason, detail: error.detail, ...at };
      throw error;
    }
  }

  /** The linked repository this build was made from, or why none is read. */
  private async repositoryOf(build: BuildRow): Promise<{ link: Link } | Outcome> {
    const servers = await this.deps.servers.rows();
    if (servers.length === 0) return { state: "not_checked", reason: "no_server" };
    if (!build.commit_sha) return { state: "not_checked", reason: "no_commit" };
    if (!isFullCommit(build.commit_sha)) return { state: "not_checked", reason: "short_commit" };
    const links = (await this.deps.links.forProject(build.project_id)).map((l): Link => ({ serverId: l.serverId, repoId: l.repoId, path: l.path }));

    const address = repositoryAddress(build.repository_url);
    const id = /^\d+$/.test(build.repository_id ?? "") ? Number(build.repository_id) : null;
    // An id alone only means something when there is one server it can be on.
    if (!address && (id === null || servers.length > 1)) {
      if (links.length === 0) return { state: "not_checked", reason: "not_linked" };
      return links.length === 1 ? { link: links[0]! } : { state: "not_checked", reason: "several_linked" };
    }

    const server = address ? servers.find((s) => pathOnServer(address, s.url) !== null) : servers[0]!;
    if (!server) {
      // Not one of ours: nothing is asked, least of all that server.
      const named = `${address!.host}/${address!.path}`;
      return links.length === 0
        ? { state: "not_checked", reason: "other_server", detail: named }
        : { state: "different_repository", reason: "different_repository", detail: `${named}, on a server that is not connected. Linked: ${names(links)}` };
    }
    const path = address ? pathOnServer(address, server.url)! : null;
    const here = links.filter((l) => l.serverId === server.id);
    const direct = here.find((l) => (id !== null ? l.repoId === id : l.path.toLowerCase() === path!.toLowerCase()));
    if (direct) return { link: direct };
    // Moved or renamed since: GitLab still knows the old path, and the id stays.
    const detail = await this.deps.servers.repository(server.id, path ?? id!);
    const moved = detail && here.find((l) => l.repoId === detail.id);
    if (moved) return { link: moved };
    if (detail) await this.deps.links.proposeNamed(build.project_id, server.id, detail, build.commit_sha);
    const named = detail?.path ?? path ?? `repository ${id}`;
    return links.length === 0
      ? { state: "not_checked", reason: "not_linked", detail: named }
      : { state: "different_repository", reason: "different_repository", detail: `${named}. Linked: ${names(links)}` };
  }

  /**
   * Stores the outcome, and puts the packages into the build: one row per package, whether the image,
   * the lock file or both have it. Rows of an earlier reading are taken back first.
   */
  private async store(build: BuildRow, outcome: Outcome): Promise<void> {
    const files = outcome.state === "read" ? outcome.files : [];
    const packages = new Map<string, { name: string; version: string; purl: string; hash: string; paths: string[] }>();
    for (const file of files) {
      for (const p of file.packages) {
        const purl = purlOf(p);
        const known = packages.get(purl);
        if (known) known.paths.push(file.path);
        else {
          const hash = computeIdentityHash({ purl, ecosystem: "npm", name: p.name, version: p.version });
          packages.set(purl, { name: p.name, version: p.version, purl, hash, paths: [file.path] });
        }
      }
    }
    const wanted = JSON.stringify([...packages.values()]);
    const place = outcome.place;
    const candidates = outcome.candidates ?? [];
    const lockFiles = files.map((f) => f.path).sort();
    const method = outcome.state === "read" ? sourceMethod(lockFiles, outcome.chosen) : outcome.state === "no_front_end" ? sourceMethod([], false) : null;
    const leftOut = files.reduce<SourceLeftOut>(
      (sum, f) => ({
        development: sum.development + f.leftOut.development,
        own: sum.own + f.leftOut.own,
        local: sum.local + f.leftOut.local,
        noVersion: sum.noVersion + f.leftOut.noVersion,
      }),
      { development: 0, own: 0, local: 0, noVersion: 0 },
    );

    const changed = await this.deps.db.transaction(async (tx) => {
      // Locked: the build may be deleted, or the reading asked for again, meanwhile.
      const still = await tx.execute<Row<{ instance_id: string; created_at: string }>>(sql`
        SELECT s.instance_id, s.created_at::text FROM scan s JOIN scan_source src ON src.scan_id = s.id
         WHERE s.id = ${build.id}::uuid AND src.state = 'checking' FOR UPDATE OF s, src`);
      const scan = rowsOf(still)[0];
      if (!scan) return false;

      const taken = await tx.execute(sql`DELETE FROM scan_component WHERE scan_id = ${build.id}::uuid AND NOT in_image`);
      const cleared = await tx.execute(sql`
        UPDATE scan_component SET source_paths = NULL WHERE scan_id = ${build.id}::uuid AND source_paths IS NOT NULL`);
      let only = 0;
      if (packages.size > 0) {
        await tx.execute(sql`
          CREATE TEMP TABLE source_found ON COMMIT DROP AS
          SELECT x.* FROM jsonb_to_recordset(${wanted}::jsonb) AS x(name text, version text, purl text, hash text, paths text[])`);
        await tx.execute(sql`
          INSERT INTO component (identity_hash, name, version, ecosystem, purl, kind)
          SELECT hash, name, version, 'npm', purl, 'library' FROM source_found ORDER BY hash
          ON CONFLICT (identity_hash) DO NOTHING`);
        // Another tool may write the same package's address differently; name and version decide.
        await tx.execute(sql`
          UPDATE scan_component sc SET source_paths = f.paths
            FROM component c JOIN source_found f ON f.name = c.name AND f.version = c.version
           WHERE sc.scan_id = ${build.id}::uuid AND c.id = sc.component_id AND c.ecosystem = 'npm'`);
        const added = await tx.execute(sql`
          INSERT INTO scan_component (scan_id, component_id, instance_id, created_at, in_image, source_paths)
          SELECT ${build.id}::uuid, c.id, ${scan.instance_id}::uuid, ${scan.created_at}::timestamptz, false, f.paths
            FROM source_found f JOIN component c ON c.identity_hash = f.hash
           WHERE NOT EXISTS (
             SELECT 1 FROM scan_component sc JOIN component k ON k.id = sc.component_id
              WHERE sc.scan_id = ${build.id}::uuid AND k.ecosystem = 'npm' AND k.name = f.name AND k.version = f.version)`);
        only = count(added);
      }
      const packagesChanged = count(taken) + count(cleared) + packages.size > 0;
      if (packagesChanged) {
        // Counted again once the new packages were checked; until then the build keeps the figures it has.
        await tx.execute(sql`
          UPDATE scan SET vuln_status = 'pending',
                 component_count = (SELECT count(*) FROM scan_component sc WHERE sc.scan_id = ${build.id}::uuid)
           WHERE id = ${build.id}::uuid`);
      }
      await tx.execute(sql`
        UPDATE scan_source SET state = ${outcome.state},
               reason = ${"reason" in outcome ? (outcome.reason ?? null) : null}, detail = ${"detail" in outcome ? (outcome.detail ?? null) : null},
               server_id = ${place?.serverId ?? null}::uuid, repo_id = ${place?.repoId ?? null}::bigint, repo_path = ${outcome.repoPath ?? null},
               candidates = ${JSON.stringify(candidates)}::jsonb, lock_files = ${sql.param(lockFiles)}::text[], method = ${method},
               package_count = ${outcome.state === "read" ? packages.size : null}::int, source_only_count = ${outcome.state === "read" ? only : null}::int,
               may_include_dev = ${files.some((f) => f.mayIncludeDev)}, left_out = ${files.length > 0 ? JSON.stringify(leftOut) : null}::jsonb,
               incomplete = ${outcome.incomplete ?? false}, next_attempt_at = NULL, finished_at = now()
         WHERE scan_id = ${build.id}::uuid`);
      return packagesChanged;
    });
    if (changed) this.deps.checkPackages();
    this.deps.afterStored(build.id);
  }

  // ---- asked for by a person -------------------------------------------------------------------

  /** Reads these builds' source (again). Only builds of projects reading is switched on for. */
  async again(where: SQL): Promise<number> {
    const queued = await this.deps.db.execute(sql`
      INSERT INTO scan_source (scan_id, state, next_attempt_at)
      SELECT s.id, 'checking', now() FROM scan s JOIN project_instance a ON a.id = s.instance_id
       WHERE ${await this.deps.settings.projectsOn(sql`a.project_id`)} AND ${where}
      ON CONFLICT (scan_id) DO UPDATE SET state = 'checking', reason = NULL, detail = NULL, method = NULL, attempts = 0,
        next_attempt_at = now(), finished_at = NULL`);
    void this.tick();
    return count(queued);
  }

  async checkNow(instanceId: string): Promise<void> {
    if (!(await this.deps.settings.onFor(await this.projectOf(instanceId)))) {
      throw new ConflictError("Reading source packages is switched off for this project. An administrator can switch it on.");
    }
    const n = await this.again(sql`a.id = ${instanceId}::uuid AND s.id = a.latest_scan_id`);
    if (n === 0) throw new BadRequestError("This project has no build here yet.");
  }

  /** Every current build that could not be read, or waits for GitLab: after a token or a firewall was fixed. */
  async retryFailed(): Promise<number> {
    return this.again(sql`s.id = a.latest_scan_id AND EXISTS (
      SELECT 1 FROM scan_source src WHERE src.scan_id = s.id
         AND (src.state = 'failed' OR (src.state = 'checking' AND src.attempts > 0)))`);
  }

  /** After a link was made or removed: what the project's current builds say about their source may change. */
  async linksChanged(projectId: string): Promise<void> {
    await this.again(sql`a.project_id = ${projectId}::uuid AND s.id = a.latest_scan_id
      AND EXISTS (SELECT 1 FROM scan_source src WHERE src.scan_id = s.id)`);
  }

  async choiceOf(projectId: string, serverId: string, repoId: number): Promise<{ paths: string[]; imageOnly: boolean } | null> {
    const row = rowsOf(
      await this.deps.db.execute<Row<{ paths: string[]; image_only: boolean }>>(sql`
        SELECT paths, image_only FROM source_choice
         WHERE project_id = ${projectId}::uuid AND server_id = ${serverId}::uuid AND repo_id = ${repoId}`),
    )[0];
    return row ? { paths: row.paths, imageOnly: row.image_only } : null;
  }

  /** Remembers which lock files a project uses, for every environment and later builds, and reads the current builds with it. */
  async choose(instanceId: string, choice: { paths: string[]; imageOnly: boolean }, actor: Actor, as: string): Promise<void> {
    const current = rowsOf(
      await this.deps.db.execute<Row<{ project_id: string; name: string; server_id: string | null; repo_id: string | null; repo_path: string | null; candidates: SourceLockFile[] }>>(sql`
        SELECT a.project_id, p.name, src.server_id, src.repo_id, src.repo_path, src.candidates
          FROM project_instance a JOIN project p ON p.id = a.project_id
          LEFT JOIN scan_source src ON src.scan_id = a.latest_scan_id
         WHERE a.id = ${instanceId}::uuid`),
    )[0];
    if (!current) throw new NotFoundError("Project");
    if (!current.server_id || !current.repo_id) throw new ConflictError("The source of this build was not looked at yet, so there is nothing to choose from.");
    const server = current.server_id;
    const repo = Number(current.repo_id);
    // Files found in this repository, in any of the project's builds: nothing else can be asked for.
    const known = new Set(
      rowsOf(
        await this.deps.db.execute<Row<{ path: string }>>(sql`
          SELECT DISTINCT f->>'path' AS path FROM scan_source src JOIN scan s ON s.id = src.scan_id
            JOIN project_instance a ON a.id = s.instance_id CROSS JOIN LATERAL jsonb_array_elements(src.candidates) AS f
           WHERE a.project_id = ${current.project_id}::uuid AND src.server_id = ${server}::uuid AND src.repo_id = ${repo}`),
      ).map((r) => r.path),
    );
    const paths = [...new Set(choice.paths)].sort();
    const wrong = paths.filter((p) => !known.has(p));
    if (wrong.length > 0) throw new BadRequestError(`Not a lock file the platform found in this repository: ${wrong[0]}`);
    const before = await this.choiceOf(current.project_id, server, repo);
    await this.deps.db.execute(sql`
      INSERT INTO source_choice (project_id, server_id, repo_id, paths, image_only, chosen_by_user_id, chosen_by_email)
      VALUES (${current.project_id}::uuid, ${server}::uuid, ${repo}, ${sql.param(paths)}::text[], ${choice.imageOnly}, ${actor.id ?? null}::uuid, ${actor.email ?? null})
      ON CONFLICT (project_id, server_id, repo_id) DO UPDATE SET paths = excluded.paths, image_only = excluded.image_only,
        chosen_by_user_id = excluded.chosen_by_user_id, chosen_by_email = excluded.chosen_by_email, chosen_at = now()`);
    await this.deps.audit.record({
      actor,
      action: "source.choice",
      targetType: "project",
      targetId: current.project_id,
      metadata: { project: current.name, repository: current.repo_path, from: before, to: { paths, imageOnly: choice.imageOnly }, chosenAs: as },
    });
    await this.again(sql`a.project_id = ${current.project_id}::uuid AND s.id = a.latest_scan_id AND EXISTS (
      SELECT 1 FROM scan_source src WHERE src.scan_id = s.id AND src.server_id = ${server}::uuid AND src.repo_id = ${repo})`);
  }

  private async projectOf(instanceId: string): Promise<string> {
    const row = rowsOf(await this.deps.db.execute<Row<{ project_id: string }>>(sql`SELECT project_id FROM project_instance WHERE id = ${instanceId}::uuid`))[0];
    if (!row) throw new NotFoundError("Project");
    return row.project_id;
  }

  // ---- the project page ------------------------------------------------------------------------

  /** The caller has checked that the project may be read. */
  async forInstance(instanceId: string, canChoose: boolean): Promise<Omit<ProjectSource, "buildPackages">> {
    const row = rowsOf(
      await this.deps.db.execute<Row<SourceRow & { project_id: string; scan_id: string | null; src_server_id: string | null; src_repo_id: string | null }>>(sql`
        SELECT a.project_id, a.latest_scan_id AS scan_id, src.server_id AS src_server_id, src.repo_id AS src_repo_id, ${SOURCE_COLUMNS}
          FROM project_instance a LEFT JOIN scan_source src ON src.scan_id = a.latest_scan_id WHERE a.id = ${instanceId}::uuid`),
    )[0];
    if (!row) throw new NotFoundError("Project");
    const enabled = await this.deps.settings.onFor(row.project_id);
    let choice: ProjectSource["choice"] = null;
    if (row.src_server_id && row.src_repo_id) {
      const c = rowsOf(
        await this.deps.db.execute<Row<{ paths: string[]; image_only: boolean; chosen_by_email: string | null; chosen_at: Date | string }>>(sql`
          SELECT paths, image_only, chosen_by_email, chosen_at FROM source_choice
           WHERE project_id = ${row.project_id}::uuid AND server_id = ${row.src_server_id}::uuid AND repo_id = ${row.src_repo_id}::bigint`),
      )[0];
      if (c) choice = { paths: c.paths, imageOnly: c.image_only, chosenBy: c.chosen_by_email, chosenAt: new Date(c.chosen_at).toISOString() };
    }
    const status = sourceStatusOf(row);
    return { status, scanId: row.scan_id, gap: row.scan_id ? await this.gapBefore(row.scan_id, status) : null, choice, canChoose, enabled };
  }

  /** The last build before this one whose source was read, when this one's was not and packages are missing for it. */
  private async gapBefore(scanId: string, status: SourceStatus): Promise<SourceGap | null> {
    if (status.state === "read" || status.state === "no_front_end") return null;
    const row = rowsOf(
      await this.deps.db.execute<Row<{ id: string; build_number: string | null; n: number | string }>>(sql`
        SELECT b.id, b.build_number,
               (SELECT count(*) FROM scan_component sc WHERE sc.scan_id = b.id AND NOT sc.in_image
                   AND NOT EXISTS (SELECT 1 FROM scan_component now WHERE now.scan_id = s.id AND now.component_id = sc.component_id)) AS n
          FROM scan s
          JOIN LATERAL (
            SELECT p.id, p.build_number FROM scan p JOIN scan_source src ON src.scan_id = p.id
             WHERE p.instance_id = s.instance_id AND (p.created_at, p.id) < (s.created_at, s.id) AND src.method IS NOT NULL
             ORDER BY p.created_at DESC, p.id DESC LIMIT 1) b ON true
         WHERE s.id = ${scanId}::uuid`),
    )[0];
    return row && Number(row.n) > 0 ? { buildNumber: row.build_number, scanId: row.id, packages: Number(row.n) } : null;
  }
}

const names = (links: readonly Link[]): string => links.map((l) => l.path).join(", ");
const lockFile = (path: string): SourceLockFile => ({ path, manager: path.endsWith("yarn.lock") ? "yarn" : path.endsWith("pnpm-lock.yaml") ? "pnpm" : "npm" });
const count = (result: unknown): number => Number((result as { rowCount?: number | null }).rowCount ?? 0);
