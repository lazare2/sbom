import { sql, type SQL } from "drizzle-orm";
import {
  type BuildPackagesState,
  type BuildPackagesStatus,
  EMPTY_SEVERITY_COUNTS,
  PACKAGES_KEPT_DAYS,
  PACKAGES_MAX_REQUESTS,
  repositoryPackagesSettingsSchema,
  type ChooseRepositoriesResult,
  type Paginated,
  type RepositoryLockFile,
  type RepositoryPackageListQuery,
  type RepositoryPackageRow,
  type RepositoryPackagesFilter,
  type RepositoryPackagesNotices,
  type RepositoryPackagesReport,
  type RepositoryPackagesSettings,
  type RepositoryPackagesState,
  type RepositoryPackagesStatus,
  type RepositoryPackagesSummary,
  type SeverityCounts,
  type SourceLeftOut,
} from "@sbom/shared";
import type { Database } from "../../../db/client.js";
import { setting } from "../../../db/schema.js";
import { ConflictError, NotFoundError } from "../../../lib/errors.js";
import { rowsOf, type Row } from "../../../lib/rows.js";
import type { Actor, AuditService } from "../../admin/audit.service.js";
import { computeIdentityHash } from "../../ingestion/cyclonedx.js";
import { highestSeverity, isMalwareFinding, notAccepted } from "../../vulnerabilities/scope.js";
import type { LookResult } from "../look/reader.js";
import { isIncluded, isLinked, type LookSettings } from "../look/settings.js";
import { forgetLeftOver, inARepository, ofBuilds, onlyInRepositories } from "./only.js";
import { keepBuildList } from "../../source/build/lists.js";
import { BUILD_READER } from "../../source/lockfiles.js";
import { NOTHING_IN_IT, PACKAGES_READER, type ReadPackages, type RepositoryFileProblem } from "./reader.js";

const KEY = "repositories.packages";
const iso = (v: Date | string | null): string | null => (v ? new Date(v).toISOString() : null);
const at = (serverId: string, repoId: number) => sql`server_id = ${serverId}::uuid AND repo_id = ${repoId}`;
const CHOSEN = sql`(p.choice = 'read' OR (p.choice IS NULL AND p.auto))`;

/** What is read of the chosen repositories: their packages, and with them those used for building only. */
export interface Reading {
  packages: boolean;
  build: boolean;
}

/** `l` a listed repository, `k` the look at it: its packages are read; with `must`, they have to be read now. */
export function isWaiting(on: Reading, must: boolean): SQL {
  if (!on.packages) return sql`false`;
  const due = sql`(p.state IS NULL ${on.build ? sql`OR p.build_reader IS DISTINCT FROM ${BUILD_READER}` : sql``} OR p.again OR p.reader IS DISTINCT FROM ${PACKAGES_READER} OR p.commit_sha IS DISTINCT FROM k.commit_sha)`;
  return sql`(NOT ${isLinked(sql`l`)} AND EXISTS (
    SELECT 1 FROM repository_packages p WHERE p.server_id = l.server_id AND p.repo_id = l.repo_id AND ${CHOSEN} AND ${must ? due : sql`true`}))`;
}

/** What each reason means, for the page. */
const REASONS: Record<string, string> = {
  code: "GitLab does not let the token read the code, or the repository has no default branch.",
  requests: "It is too large to look through whole, so a lock file may still be in a folder that was not looked at.",
  lock_files: `It has more than ${PACKAGES_MAX_REQUESTS / 2} lock files. The ones nearest the top were read.`,
  files: "A lock file could not be read. Its packages are missing below.",
  no_npm_lock: "It has a package.json, but no lock file for it: which npm packages it uses in which version is not known.",
  no_composer_lock: "It has a composer.json, but no composer.lock: which PHP packages it uses in which version is not known.",
};
const PROBLEMS: Record<RepositoryFileProblem, string> = {
  damaged: "It is damaged, or written by a tool the platform does not know.",
  unknown_version: "It has a format the platform does not know.",
  no_packages: "It lists no packages.",
  only_development: "It lists only packages used for development.",
  too_many_packages: "It lists more packages than allowed.",
  too_slow: "Reading it took too long.",
  too_much_memory: "It is too large to read.",
  too_large: "It is larger than 30 MB.",
  not_allowed: "GitLab does not let the token read it.",
};

interface StateRow {
  server_id: string;
  repo_id: number | string;
  choice: "read" | "stopped" | null;
  auto: boolean;
  state: RepositoryPackagesState | null;
  reasons: string[];
  branch: string | null;
  commit_sha: string | null;
  read_at: Date | string | null;
  ended_at: Date | string | null;
  package_count: number;
  again: boolean;
}
type Counted = SeverityCounts & { malicious: number; not_checked: number; not_checked_malicious: number };
/** What the list knows about a repository. */
export interface RatedRepository {
  serverId: string;
  repoId: number;
  checked: string;
  gone: unknown;
}

/**
 * Packages of repositories no project checks: which ones are read, what was found, and for how long it
 * stays. They are never part of a project's figures (`only.ts`).
 */
export class RepositoryPackagesService {
  private tidied = 0;

  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      look: LookSettings;
      /** `rated`: every repository with who checks it, from the list. */
      rated: () => Promise<SQL>;
      /** New packages came in. */
      checkPackages: () => void;
      wake: (serverIds: readonly string[]) => Promise<void>;
      xrayOn: () => Promise<boolean>;
      /** Checking build packages: switched on, and also able to (the malicious check is on). */
      buildPackages: () => Promise<{ on: boolean; active: boolean }>;
    },
  ) {}

  // ---- settings ------------------------------------------------------------------------------------

  async settings(): Promise<RepositoryPackagesSettings> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`SELECT value FROM setting WHERE key = ${KEY}`);
    const parsed = repositoryPackagesSettingsSchema.safeParse(rowsOf(rows)[0]?.value ?? {});
    return parsed.success ? parsed.data : { mode: "off" };
  }

  async reading(): Promise<Reading> {
    const packages = await this.isOn();
    return { packages, build: packages && (await this.deps.buildPackages()).active };
  }

  /** Checking build packages was switched on: the chosen repositories are read once more for them. */
  async wakeForBuildPackages(): Promise<void> {
    if (await this.isOn()) await this.wakeAll();
  }

  /** They are read in the round of the look at repositories, so both have to be on. */
  async isOn(): Promise<boolean> {
    return (await this.settings()).mode !== "off" && (await this.deps.look.get()).mode !== "off";
  }

  async save(input: RepositoryPackagesSettings, actor: Actor): Promise<void> {
    if (input.mode !== "off" && (await this.deps.look.get()).mode === "off") throw new ConflictError("Switch on Repositories first: the packages are read in the same round.");
    const before = await this.settings();
    await this.deps.db.insert(setting).values({ key: KEY, value: input as never }).onConflictDoUpdate({ target: setting.key, set: { value: input as never, updatedAt: new Date() } });
    await this.deps.audit.record({ actor, action: "repository_packages.settings", targetType: "setting", targetId: KEY, metadata: { from: before, to: input } });
    await this.tidy(new Date(), true);
    if (input.mode !== "off") await this.wakeAll();
  }

  private async wakeAll(): Promise<void> {
    const waiting = await this.deps.db.execute<Row<{ server_id: string }>>(sql`
      UPDATE repository_look k SET tried_at = 'epoch' FROM repository_list l
       WHERE l.server_id = k.server_id AND l.repo_id = k.repo_id AND k.gone IS NULL AND ${isWaiting({ packages: true, build: (await this.deps.buildPackages()).active }, true)} RETURNING k.server_id`);
    const servers = [...new Set(rowsOf(waiting).map((r) => r.server_id))];
    if (servers.length > 0) await this.deps.wake(servers);
  }

  // ---- choosing ------------------------------------------------------------------------------------

  /** Only repositories without any sign of a check: the packages of the others come from their project's builds. */
  async choose(items: ReadonlyArray<{ serverId: string; repoId: number }>, actor: Actor): Promise<ChooseRepositoriesResult> {
    await this.requireOn();
    const wanted = JSON.stringify(items);
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ server_id: string; repo_id: string; path: string; ok: boolean }>>(sql`
        ${await this.deps.rated()} SELECT r.server_id, r.repo_id, r.path, (r.checked = 'none' AND r.gone IS NULL) AS ok FROM rated r
          JOIN json_to_recordset(${wanted}::json) AS w("serverId" uuid, "repoId" bigint) ON w."serverId" = r.server_id AND w."repoId" = r.repo_id`),
    );
    const taken = rows.filter((r) => r.ok);
    await this.take(JSON.stringify(taken.map((r) => ({ server: r.server_id, repo: Number(r.repo_id) }))));
    await this.said(actor, "repository_packages.choose", taken.map((r) => r.path));
    await this.wakeAll();
    return { changed: taken.length, refused: rows.filter((r) => !r.ok).map((r) => r.path) };
  }

  async chooseAll(actor: Actor): Promise<ChooseRepositoriesResult> {
    await this.requireOn();
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ server: string; repo: string; path: string }>>(sql`
        ${await this.deps.rated()} SELECT r.server_id AS server, r.repo_id AS repo, r.path FROM rated r WHERE ${notChosen()} ORDER BY lower(r.path)`),
    );
    await this.take(JSON.stringify(rows));
    await this.said(actor, "repository_packages.choose", rows.map((r) => r.path));
    await this.wakeAll();
    return { changed: rows.length, refused: [] };
  }

  private async requireOn(): Promise<void> {
    if (!(await this.isOn())) throw new ConflictError("Reading the packages of repositories is switched off.");
  }
  private take(repositories: string) {
    return this.deps.db.execute(sql`
      INSERT INTO repository_packages (server_id, repo_id, choice)
      SELECT x.server, x.repo, 'read' FROM json_to_recordset(${repositories}::json) AS x(server uuid, repo bigint)
      ON CONFLICT (server_id, repo_id) DO UPDATE SET choice = 'read', ended_at = NULL`);
  }
  private said(actor: Actor, action: string, paths: string[], more: object = {}) {
    return this.deps.audit.record({
      actor, action, targetType: "repository", targetId: paths.length === 1 ? paths[0]! : `${paths.length} repositories`,
      metadata: { repositories: paths.slice(0, 50), count: paths.length, ...more },
    });
  }

  /** Not read any more, whatever the setting says. */
  async stop(items: ReadonlyArray<{ serverId: string; repoId: number }>, actor: Actor): Promise<ChooseRepositoriesResult> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ server_id: string; repo_id: string }>>(sql`
        UPDATE repository_packages p SET choice = 'stopped', ended_at = coalesce(p.ended_at, now())
          FROM json_to_recordset(${JSON.stringify(items)}::json) AS w("serverId" uuid, "repoId" bigint)
         WHERE w."serverId" = p.server_id AND w."repoId" = p.repo_id AND p.choice IS DISTINCT FROM 'stopped' RETURNING p.server_id, p.repo_id`),
    );
    const paths: string[] = [];
    for (const r of rows) paths.push((await this.pathOf(r.server_id, Number(r.repo_id)))?.path ?? r.repo_id);
    await this.said(actor, "repository_packages.stop", paths);
    return { changed: rows.length, refused: [] };
  }

  async again(serverId: string, repoId: number, actor: Actor): Promise<void> {
    await this.requireOn();
    const done = await this.deps.db.execute(sql`UPDATE repository_packages p SET again = true WHERE ${at(serverId, repoId)} AND ${CHOSEN} RETURNING 1`);
    if (rowsOf(done).length === 0) throw new ConflictError("The packages of this repository are not read.");
    await this.said(actor, "repository_packages.read_again", [(await this.pathOf(serverId, repoId))?.path ?? String(repoId)]);
    await this.wakeAll();
  }

  /** The line leaves "Needs You"; the package stays marked on the page. */
  async seen(serverId: string, repoId: number, componentId: number, buildOnly: boolean, note: string | null, actor: Actor): Promise<void> {
    const done = await this.deps.db.execute<Row<{ name: string; version: string | null }>>(buildOnly ? sql`
      WITH marked AS (
        INSERT INTO repository_build_malicious_seen (server_id, repo_id, package_id, seen_by, note)
        SELECT DISTINCT rp.server_id, rp.repo_id, rp.package_id, ${actor.email}, ${note} FROM ${BUILD_FOUND} rp
         WHERE rp.server_id = ${serverId}::uuid AND rp.repo_id = ${repoId} AND rp.package_id = ${componentId}
        ON CONFLICT (server_id, repo_id, package_id) DO UPDATE SET seen_at = now(), seen_by = excluded.seen_by, note = excluded.note RETURNING package_id)
      SELECT bp.name, bp.version FROM marked m JOIN build_package bp ON bp.id = m.package_id` : sql`
      WITH marked AS (
        INSERT INTO repository_malicious_seen (server_id, repo_id, component_id, seen_by, note)
        SELECT rp.server_id, rp.repo_id, rp.component_id, ${actor.email}, ${note} FROM repository_package rp
         WHERE rp.server_id = ${serverId}::uuid AND rp.repo_id = ${repoId} AND rp.component_id = ${componentId} AND ${IS_MALICIOUS}
        ON CONFLICT (server_id, repo_id, component_id) DO UPDATE SET seen_at = now(), seen_by = excluded.seen_by, note = excluded.note RETURNING component_id)
      SELECT c.name, c.version FROM marked m JOIN component c ON c.id = m.component_id`);
    const found = rowsOf(done)[0];
    if (!found) throw new NotFoundError("Malicious package");
    await this.said(actor, "repository_packages.malicious_seen", [(await this.pathOf(serverId, repoId))?.path ?? String(repoId)], { package: `${found.name} ${found.version ?? ""}`.trim(), note });
  }

  private async pathOf(serverId: string, repoId: number): Promise<{ path: string; web_url: string } | undefined> {
    return rowsOf(
      await this.deps.db.execute<Row<{ path: string; web_url: string }>>(sql`
        SELECT path, web_url FROM repository_list WHERE ${at(serverId, repoId)}
        UNION ALL SELECT path, web_url FROM repository_look WHERE ${at(serverId, repoId)} LIMIT 1`),
    )[0];
  }

  // ---- what a round brings -------------------------------------------------------------------------

  async store(serverId: string, repoId: number, look: LookResult, found: ReadPackages): Promise<void> {
    const packages = new Map<string, { name: string; version: string; ecosystem: string; purl: string; hash: string; paths: string[] }>();
    for (const file of found.files) {
      for (const p of file.packages) {
        const known = packages.get(p.purl);
        if (known) known.paths.push(file.path);
        else packages.set(p.purl, { ...p, hash: computeIdentityHash(p), paths: [file.path] });
      }
    }
    const build = (await this.deps.buildPackages()).active;
    const files: Array<Omit<(typeof found.files)[number], "packages" | "development" | "ecosystem"> & { count: number; buildList: number | null }> = [];
    for (const { packages: list, development, ecosystem, ...f } of found.files) {
      files.push({ ...f, count: list.length, buildList: build && development && !f.mayIncludeDev ? await keepBuildList(this.deps.db, ecosystem, development) : null });
    }
    await this.deps.db.transaction(async (tx) => {
      // Stopped or linked meanwhile: nothing is stored.
      const still = await tx.execute(sql`
        SELECT 1 FROM repository_packages p WHERE ${at(serverId, repoId)} AND ${CHOSEN} AND NOT ${isLinked(sql`p`)} FOR UPDATE`);
      if (rowsOf(still).length === 0) return;
      await tx.execute(sql`
        CREATE TEMP TABLE repository_found ON COMMIT DROP AS
        SELECT x.* FROM jsonb_to_recordset(${JSON.stringify([...packages.values()])}::jsonb)
          AS x(name text, version text, ecosystem text, purl text, hash text, paths text[])`);
      // Marked in the same step: a package only repositories have counts in no project figure.
      await tx.execute(sql`
        WITH made AS (
          INSERT INTO component (identity_hash, name, version, ecosystem, purl, kind)
          SELECT hash, name, version, ecosystem, purl, 'library' FROM repository_found ORDER BY hash
          ON CONFLICT (identity_hash) DO NOTHING RETURNING id)
        INSERT INTO repository_component (component_id) SELECT id FROM made`);
      await tx.execute(sql`
        DELETE FROM repository_package rp WHERE rp.server_id = ${serverId}::uuid AND rp.repo_id = ${repoId}
           AND NOT EXISTS (SELECT 1 FROM component c JOIN repository_found f ON f.hash = c.identity_hash WHERE c.id = rp.component_id)`);
      await tx.execute(sql`
        INSERT INTO repository_package (server_id, repo_id, component_id, paths)
        SELECT ${serverId}::uuid, ${repoId}, c.id, f.paths FROM repository_found f JOIN component c ON c.identity_hash = f.hash
        ON CONFLICT (server_id, repo_id, component_id) DO UPDATE SET paths = excluded.paths`);
      await tx.execute(sql`DELETE FROM repository_lock_file WHERE ${at(serverId, repoId)}`);
      await tx.execute(sql`
        INSERT INTO repository_lock_file (server_id, repo_id, path, manager, problem, package_count, may_include_dev, left_out, build_list_id)
        SELECT ${serverId}::uuid, ${repoId}, x.path, x.manager, x.problem, x.count, x."mayIncludeDev", nullif(x."leftOut", 'null'::jsonb), x."buildList"
          FROM jsonb_to_recordset(${JSON.stringify(files)}::jsonb)
            AS x(path text, manager text, problem text, count int, "mayIncludeDev" boolean, "leftOut" jsonb, "buildList" bigint)`);
      await tx.execute(sql`
        DELETE FROM repository_build_malicious_seen s WHERE ${at(serverId, repoId)} AND NOT EXISTS (
          SELECT 1 FROM repository_lock_file f JOIN build_list_package lp ON lp.list_id = f.build_list_id
           WHERE f.server_id = s.server_id AND f.repo_id = s.repo_id AND lp.package_id = s.package_id)`);
      await tx.execute(sql`
        UPDATE repository_packages SET state = ${found.state}, reasons = ${sql.param(found.reasons)}::text[], reader = ${PACKAGES_READER},
               branch = ${look.branch}, commit_sha = ${look.commitSha}, package_count = ${packages.size}, read_at = now(), again = false, ended_at = NULL,
               build_reader = ${build ? BUILD_READER : null}::int
         WHERE ${at(serverId, repoId)}`);
    });
    await forgetLeftOver(this.deps.db);
    if (packages.size > 0 || files.some((f) => f.buildList !== null)) this.deps.checkPackages();
  }

  /**
   * Brings the choices up to date with the list: takes new repositories without a check, notes since
   * when one is no longer read, and drops results 30 days later. Asks GitLab nothing.
   */
  async tidy(now = new Date(), always = false): Promise<void> {
    if (!always && now.getTime() - this.tidied < 10 * 60_000) return;
    this.tidied = now.getTime();
    const { db } = this.deps;
    const { mode } = await this.settings();
    const look = await this.deps.look.get();
    const known = await db.execute<Row<{ n: number }>>(sql`SELECT 1 AS n FROM repository_packages LIMIT 1`);
    if (mode !== "all" && rowsOf(known).length === 0) return;
    if (mode === "all" && look.mode !== "off") {
      const rated = await this.deps.rated();
      await db.execute(sql`
        ${rated} INSERT INTO repository_packages (server_id, repo_id, auto)
        SELECT r.server_id, r.repo_id, true FROM rated r WHERE r.checked = 'none' AND r.gone IS NULL
        ON CONFLICT (server_id, repo_id) DO UPDATE SET auto = true WHERE NOT repository_packages.auto`);
      await db.execute(sql`
        ${rated} UPDATE repository_packages p SET auto = false FROM rated r
         WHERE p.auto AND r.server_id = p.server_id AND r.repo_id = p.repo_id AND r.checked = 'probably'`);
    } else if (mode === "chosen") await db.execute(sql`UPDATE repository_packages SET auto = false WHERE auto`);

    const read = sql`(${CHOSEN} AND NOT ${isLinked(sql`p`)}
      AND NOT EXISTS (SELECT 1 FROM repository_look k WHERE k.server_id = p.server_id AND k.repo_id = p.repo_id AND k.gone IS NOT NULL)
      AND NOT EXISTS (SELECT 1 FROM repository_list l WHERE l.server_id = p.server_id AND l.repo_id = p.repo_id AND ${look.mode === "off" ? sql`false` : sql`NOT ${isIncluded(look, sql`l`)}`}))`;
    await db.execute(sql`UPDATE repository_packages p SET ended_at = CASE WHEN ${read} THEN NULL ELSE now() END WHERE (p.ended_at IS NULL) <> ${read}`);
    const over = sql`(p.ended_at IS NOT NULL AND (p.state IS NULL OR p.ended_at < now() - ${sql.raw(`interval '${PACKAGES_KEPT_DAYS} days'`)}))`;
    // "Stop reading" is remembered; only its result goes.
    await db.execute(sql`DELETE FROM repository_packages p WHERE ${over} AND p.choice IS DISTINCT FROM 'stopped'`);
    for (const table of [sql`repository_package`, sql`repository_lock_file`]) {
      await db.execute(sql`DELETE FROM ${table} x USING repository_packages p WHERE x.server_id = p.server_id AND x.repo_id = p.repo_id AND ${over}`);
    }
    await db.execute(sql`
      UPDATE repository_packages p SET state = NULL, reasons = '{}', package_count = 0, commit_sha = NULL, read_at = NULL, build_reader = NULL WHERE ${over} AND p.state IS NOT NULL`);
    await forgetLeftOver(db);
  }

  // ---- for the screens -----------------------------------------------------------------------------

  /** The rows of the list, by `server:repository`. Null: nothing was chosen or read. */
  async summaries(repositories: readonly RatedRepository[]): Promise<Map<string, RepositoryPackagesSummary>> {
    const out = new Map<string, RepositoryPackagesSummary>();
    if (repositories.length === 0) return out;
    const wanted = JSON.stringify(repositories.map((r) => ({ server: r.serverId, repo: r.repoId })));
    const rows = rowsOf(
      await this.deps.db.execute<Row<StateRow>>(sql`
        SELECT p.* FROM repository_packages p JOIN json_to_recordset(${wanted}::json) AS w(server uuid, repo bigint) ON w.server = p.server_id AND w.repo = p.repo_id`),
    );
    const counted = await this.counted(sql`(rp.server_id, rp.repo_id) IN (SELECT w.server, w.repo FROM json_to_recordset(${wanted}::json) AS w(server uuid, repo bigint))`);
    const byKey = new Map(repositories.map((r) => [`${r.serverId}:${r.repoId}`, r]));
    for (const row of rows) {
      const key = `${row.server_id}:${Number(row.repo_id)}`;
      const s = this.summary(row, counted.get(key), byKey.get(key)!);
      if (s) out.set(key, s);
    }
    return out;
  }

  private summary(row: StateRow, n: Counted | undefined, r: RatedRepository): RepositoryPackagesSummary | null {
    const linked = r.checked === "checked" || r.checked === "linked";
    const chosen = row.choice === "read" || (row.choice === null && row.auto);
    const reading = chosen && !linked && r.gone === null && row.ended_at === null;
    if (!reading && row.state === null) return null;
    const why = row.choice === "stopped" ? "stopped" : linked ? "linked" : r.gone !== null ? "gone" : "not_chosen";
    return {
      reading,
      state: row.state,
      again: row.state !== null && reading && row.again,
      packages: row.package_count,
      critical: n?.critical ?? 0,
      high: n?.high ?? 0,
      otherVulnerable: n ? n.medium + n.low + n.negligible + n.unknown : 0,
      malicious: n?.malicious ?? 0,
      notChecked: n?.not_checked ?? 0,
      maliciousNotChecked: n?.not_checked_malicious ?? 0,
      end: reading ? null : { why, removedOn: new Date(new Date(row.ended_at ?? Date.now()).getTime() + PACKAGES_KEPT_DAYS * 86_400_000).toISOString() },
    };
  }

  /** Packages by their highest severity, per repository. Risks accepted for everything do not count. */
  private async counted(where: SQL): Promise<Map<string, Counted>> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ server_id: string; repo_id: string; severity: keyof SeverityCounts | null; malicious: boolean; checked: boolean; mal_checked: boolean; n: string }>>(sql`
        SELECT rp.server_id, rp.repo_id, w.severity, ${IS_MALICIOUS} AS malicious, c.vuln_scanned_at IS NOT NULL AS checked, c.mal_scanned_at IS NOT NULL AS mal_checked, count(*) AS n
          FROM repository_package rp JOIN component c ON c.id = rp.component_id
          LEFT JOIN LATERAL (
            SELECT ${highestSeverity(sql`cv.severity`)} AS severity FROM component_vulnerability cv
             WHERE cv.component_id = c.id AND NOT ${isMalwareFinding(sql`c.id`, sql`cv.vulnerability_id`)} AND ${notAccepted(sql`c.id`, sql`cv.vulnerability_id`, null)}) w ON true
         WHERE ${where} GROUP BY 1, 2, 3, 4, 5, 6`),
    );
    const out = new Map<string, Counted>();
    for (const r of rows) {
      const key = `${r.server_id}:${Number(r.repo_id)}`;
      const n = out.get(key) ?? { ...EMPTY_SEVERITY_COUNTS, malicious: 0, not_checked: 0, not_checked_malicious: 0 };
      if (r.severity) n[r.severity] += Number(r.n);
      if (r.malicious) n.malicious += Number(r.n);
      if (!r.checked) n.not_checked += Number(r.n);
      if (!r.mal_checked) n.not_checked_malicious += Number(r.n);
      out.set(key, n);
    }
    // Used for building only: malicious or not, and nothing else.
    const building = rowsOf(
      await this.deps.db.execute<Row<{ server_id: string; repo_id: string; n: string }>>(sql`
        SELECT rp.server_id, rp.repo_id, count(DISTINCT rp.package_id) AS n FROM ${BUILD_FOUND} rp WHERE ${where} GROUP BY 1, 2`),
    );
    for (const r of building) {
      const key = `${r.server_id}:${Number(r.repo_id)}`;
      const n = out.get(key) ?? { ...EMPTY_SEVERITY_COUNTS, malicious: 0, not_checked: 0, not_checked_malicious: 0 };
      n.malicious += Number(r.n);
      out.set(key, n);
    }
    return out;
  }

  async report(r: RatedRepository & { path: string; webUrl: string }): Promise<RepositoryPackagesReport> {
    const { serverId, repoId } = r;
    const { db } = this.deps;
    const row = rowsOf(await db.execute<Row<StateRow>>(sql`SELECT * FROM repository_packages WHERE ${at(serverId, repoId)}`))[0];
    const counted = (await this.counted(sql`rp.server_id = ${serverId}::uuid AND rp.repo_id = ${repoId}`)).get(`${serverId}:${repoId}`);
    const summary = row ? this.summary(row, counted, r) : null;
    const files = rowsOf(
      await db.execute<Row<{ path: string; manager: string; problem: RepositoryFileProblem | null; package_count: number; may_include_dev: boolean; left_out: SourceLeftOut | null }>>(sql`
        SELECT * FROM repository_lock_file WHERE ${at(serverId, repoId)} ORDER BY length(path) - length(replace(path, '/', '')), path`),
    );
    const malicious = rowsOf(
      await db.execute<Row<{ component_id: string; name: string; version: string | null; ecosystem: string; paths: string[]; found_at: string; reports: Array<{ id: string; summary: string | null; url: string | null }>; seen_at: string | null; seen_by: string | null; note: string | null }>>(sql`
        SELECT c.id AS component_id, c.name, c.version, c.ecosystem, rp.paths, s.seen_at, s.seen_by, s.note, min(cm.matched_at) AS found_at,
               json_agg(DISTINCT jsonb_build_object('id', mp.id, 'summary', mp.summary, 'url', mp.reference_url)) AS reports
          FROM repository_package rp JOIN component c ON c.id = rp.component_id
          JOIN component_malicious cm ON cm.component_id = c.id JOIN malicious_package mp ON mp.id = cm.malicious_package_id AND mp.withdrawn_at IS NULL
          LEFT JOIN repository_malicious_seen s ON s.server_id = rp.server_id AND s.repo_id = rp.repo_id AND s.component_id = rp.component_id
         WHERE rp.server_id = ${serverId}::uuid AND rp.repo_id = ${repoId}
         GROUP BY c.id, rp.paths, s.seen_at, s.seen_by, s.note ORDER BY c.name, c.version`),
    );
    const building = rowsOf(
      await db.execute<Row<MaliciousBuildRow>>(sql`
        SELECT rp.package_id, bp.name, bp.version, bp.ecosystem, array_agg(DISTINCT rp.path ORDER BY rp.path) AS paths, s.seen_at, s.seen_by, s.note, min(bm.matched_at) AS found_at,
               json_agg(DISTINCT jsonb_build_object('id', mp.id, 'summary', mp.summary, 'url', mp.reference_url)) AS reports
          FROM ${BUILD_FOUND} rp JOIN build_package bp ON bp.id = rp.package_id
          JOIN build_package_malicious bm ON bm.package_id = rp.package_id JOIN malicious_package mp ON mp.id = bm.malicious_package_id AND mp.withdrawn_at IS NULL
          LEFT JOIN repository_build_malicious_seen s ON s.server_id = rp.server_id AND s.repo_id = rp.repo_id AND s.package_id = rp.package_id
         WHERE rp.server_id = ${serverId}::uuid AND rp.repo_id = ${repoId}
         GROUP BY rp.package_id, bp.id, s.seen_at, s.seen_by, s.note ORDER BY bp.name, bp.version`),
    );
    const reading = summary?.reading ?? false;
    return {
      ...(summary ?? { reading, state: null, again: false, packages: 0, critical: 0, high: 0, otherVulnerable: 0, malicious: 0, notChecked: 0, maliciousNotChecked: 0, end: null }),
      serverId,
      repoId,
      path: r.path,
      webUrl: r.webUrl,
      on: await this.isOn(),
      canRead: !reading && r.checked === "none" && r.gone === null,
      branch: row?.branch ?? null,
      commitSha: row?.commit_sha ?? null,
      readAt: iso(row?.read_at ?? null),
      why: (row?.reasons ?? []).map((x) => REASONS[x] ?? x),
      counts: counted ? { critical: counted.critical, high: counted.high, medium: counted.medium, low: counted.low, negligible: counted.negligible, unknown: counted.unknown } : { ...EMPTY_SEVERITY_COUNTS },
      lockFiles: files.map((f): RepositoryLockFile => ({
        path: f.path,
        manager: f.manager,
        problem: f.problem ? PROBLEMS[f.problem] : null,
        failed: f.problem !== null && !NOTHING_IN_IT.includes(f.problem),
        packages: f.package_count,
        mayIncludeDev: f.may_include_dev,
        leftOut: f.left_out,
      })),
      buildPackages: await this.buildPackagesOf(serverId, repoId, building.length),
      maliciousPackages: [...malicious.map((m) => ({ ...m, build: false })), ...building.map((m) => ({ ...m, component_id: m.package_id, build: true }))].map((m) => ({
        componentId: Number(m.component_id),
        buildOnly: m.build,
        name: m.name,
        version: m.version,
        ecosystem: m.ecosystem,
        lockFiles: m.paths,
        foundAt: iso(m.found_at)!,
        reports: m.reports,
        seen: m.seen_at ? { at: iso(m.seen_at)!, by: m.seen_by!, note: m.note } : null,
      })),
    };
  }

  /** What is known about a repository's packages for building only; null while it was never switched on. */
  private async buildPackagesOf(serverId: string, repoId: number, malicious: number): Promise<BuildPackagesStatus | null> {
    const { on, active } = await this.deps.buildPackages();
    const row = rowsOf(
      await this.deps.db.execute<Row<{ state: string | null; reader: number | null; files: string; lists: string; cannot: string; failed: string; packages: string; unchecked: string; feed: string | null }>>(sql`
        SELECT p.state, p.build_reader AS reader, f.files, f.lists, f.cannot, f.failed, n.packages, n.unchecked, n.feed
          FROM repository_packages p
          CROSS JOIN LATERAL (
            SELECT count(*) AS files, count(f.build_list_id) AS lists, count(*) FILTER (WHERE f.may_include_dev) AS cannot,
                   count(*) FILTER (WHERE f.build_list_id IS NULL AND NOT f.may_include_dev AND f.problem IS DISTINCT FROM 'no_packages') AS failed
              FROM repository_lock_file f WHERE f.server_id = p.server_id AND f.repo_id = p.repo_id) f
          CROSS JOIN LATERAL (
            SELECT count(*) AS packages, count(*) FILTER (WHERE bp.mal_feed_built_at IS NULL) AS unchecked, min(bp.mal_feed_built_at) AS feed FROM build_package bp
             WHERE bp.id IN (SELECT lp.package_id FROM repository_lock_file f JOIN build_list_package lp ON lp.list_id = f.build_list_id WHERE f.server_id = p.server_id AND f.repo_id = p.repo_id)) n
         WHERE ${at(serverId, repoId)}`),
    )[0];
    if (!row || row.state === null || (!on && row.reader === null)) return null;
    const n = { packages: Number(row.packages), unchecked: Number(row.unchecked), failed: Number(row.failed), lists: Number(row.lists) };
    const say = (state: BuildPackagesState, why: string | null = null): BuildPackagesStatus => ({
      state, malicious, why, on, nextAttemptAt: null, canCheck: false,
      packages: row.reader !== null && n.lists > 0 ? n.packages : null,
      partly: n.lists > 0 && (Number(row.cannot) > 0 || n.failed > 0),
      feedBuiltAt: state === "checked" ? iso(row.feed) : null,
    });
    if (on && !active) return say("not_checked", "The check for malicious packages is switched off.");
    if (row.reader === null) return say("waiting", "This repository was read before build packages were checked. It waits for its turn.");
    if (Number(row.files) === 0) return say("none");
    if (n.lists === 0) return n.failed > 0 ? say("failed", "No lock file could be read for them.") : Number(row.cannot) > 0 ? say("cannot_tell") : say("none");
    if (n.unchecked > 0) return say("waiting", `${n.packages - n.unchecked} of ${n.packages} checked.`);
    return say("checked", n.failed > 0 ? "A lock file could not be read. Its build packages are not known." : null);
  }

  async list(serverId: string, repoId: number, query: RepositoryPackageListQuery): Promise<Paginated<RepositoryPackageRow>> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ id: string; name: string; version: string | null; ecosystem: string; paths: string[]; checked: boolean; total: string }>>(sql`
        SELECT c.id, c.name, c.version, c.ecosystem, rp.paths, c.vuln_scanned_at IS NOT NULL AS checked, count(*) OVER () AS total
          FROM repository_package rp JOIN component c ON c.id = rp.component_id
         WHERE rp.server_id = ${serverId}::uuid AND rp.repo_id = ${repoId} ${query.q ? sql`AND strpos(lower(c.name), ${query.q.toLowerCase()}) > 0` : sql``}
         ORDER BY lower(c.name), c.version, c.id LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}`),
    );
    const total = Number(rows[0]?.total ?? 0);
    return {
      items: rows.map((r) => ({ componentId: Number(r.id), name: r.name, version: r.version, ecosystem: r.ecosystem, lockFiles: r.paths, checked: r.checked })),
      page: query.page, pageSize: query.pageSize, total, totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
    };
  }

  async status(): Promise<RepositoryPackagesStatus> {
    const { db } = this.deps;
    const one = rowsOf(
      await db.execute<Row<{ repositories: string; packages: string; only: string; checked: string; asked: string; of_projects: string }>>(sql`
        SELECT (SELECT count(*) FROM repository_packages p WHERE ${CHOSEN} AND p.ended_at IS NULL) AS repositories,
               (SELECT count(DISTINCT rp.component_id) FROM repository_package rp) AS packages,
               o.only, o.checked, o.asked,
               (SELECT count(*) FROM component c WHERE ${ofBuilds(sql`c.id`)}) AS of_projects
          FROM (SELECT count(*) AS only, count(*) FILTER (WHERE c.vuln_scanned_at IS NOT NULL) AS checked,
                       count(*) FILTER (WHERE EXISTS (SELECT 1 FROM component_scan_result r WHERE r.component_id = c.id AND r.scanner = 'xray')) AS asked
                  FROM repository_component rc JOIN component c ON c.id = rc.component_id
                 WHERE ${onlyInRepositories(sql`c.id`)} AND ${inARepository(sql`c.id`)}) o`),
    )[0]!;
    const free = (await this.isOn())
      ? rowsOf(await db.execute<Row<{ n: string }>>(sql`${await this.deps.rated()} SELECT count(*) AS n FROM rated r WHERE ${notChosen()}`))[0]!.n
      : 0;
    return {
      settings: await this.settings(),
      on: await this.isOn(),
      repositories: Number(one.repositories),
      canChoose: Number(free),
      packages: Number(one.packages),
      onlyInRepositories: Number(one.only),
      checked: Number(one.checked),
      askedXray: (await this.deps.xrayOn()) ? Number(one.asked) : null,
      packagesOfProjects: Number(one.of_projects),
    };
  }

  /** For "Needs You": malicious packages nobody has seen, and how many repositories have a lock file that could not be read. */
  async notices(): Promise<RepositoryPackagesNotices> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ server_id: string; repo_id: string; name: string; version: string | null; path: string | null; found_at: string }>>(sql`
        SELECT rp.server_id, rp.repo_id, c.name, c.version, coalesce(l.path, k.path) AS path, min(cm.matched_at) AS found_at
          FROM repository_package rp JOIN component c ON c.id = rp.component_id
          JOIN component_malicious cm ON cm.component_id = c.id JOIN malicious_package mp ON mp.id = cm.malicious_package_id AND mp.withdrawn_at IS NULL
          LEFT JOIN repository_list l ON l.server_id = rp.server_id AND l.repo_id = rp.repo_id
          LEFT JOIN repository_look k ON k.server_id = rp.server_id AND k.repo_id = rp.repo_id
         WHERE NOT EXISTS (SELECT 1 FROM repository_malicious_seen s WHERE s.server_id = rp.server_id AND s.repo_id = rp.repo_id AND s.component_id = rp.component_id)
           AND NOT ${isLinked(sql`rp`)}
         GROUP BY rp.server_id, rp.repo_id, c.id, l.path, k.path ORDER BY found_at DESC, c.name LIMIT 50`),
    );
    const building = rowsOf(
      await this.deps.db.execute<Row<{ server_id: string; repo_id: string; name: string; version: string | null; path: string | null; found_at: string }>>(sql`
        SELECT rp.server_id, rp.repo_id, bp.name, bp.version, coalesce(l.path, k.path) AS path, min(bm.matched_at) AS found_at
          FROM ${BUILD_FOUND} rp JOIN build_package bp ON bp.id = rp.package_id JOIN build_package_malicious bm ON bm.package_id = rp.package_id
          LEFT JOIN repository_list l ON l.server_id = rp.server_id AND l.repo_id = rp.repo_id
          LEFT JOIN repository_look k ON k.server_id = rp.server_id AND k.repo_id = rp.repo_id
         WHERE NOT EXISTS (SELECT 1 FROM repository_build_malicious_seen s WHERE s.server_id = rp.server_id AND s.repo_id = rp.repo_id AND s.package_id = rp.package_id)
           AND NOT ${isLinked(sql`rp`)}
         GROUP BY rp.server_id, rp.repo_id, bp.id, l.path, k.path ORDER BY found_at DESC, bp.name LIMIT 50`),
    );
    const unreadable = rowsOf(await this.deps.db.execute<Row<{ n: string }>>(sql`SELECT count(*) AS n FROM repository_packages p WHERE p.ended_at IS NULL AND ${UNREADABLE}`))[0]!.n;
    return {
      malicious: [...rows.map((r) => ({ ...r, build: false })), ...building.map((r) => ({ ...r, build: true }))].map((r) => ({
        serverId: r.server_id, repoId: Number(r.repo_id), path: r.path ?? String(r.repo_id), name: r.name, version: r.version, foundAt: iso(r.found_at)!, buildOnly: r.build,
      })),
      unreadable: Number(unreadable),
    };
  }
}

interface MaliciousBuildRow {
  package_id: string;
  name: string;
  version: string | null;
  ecosystem: string;
  paths: string[];
  found_at: string;
  reports: Array<{ id: string; summary: string | null; url: string | null }>;
  seen_at: string | null;
  seen_by: string | null;
  note: string | null;
}

/** Malicious packages used for building only, per repository and lock file. One the repository also uses otherwise is left to `repository_package`. */
const BUILD_FOUND = sql`(
  SELECT f.server_id, f.repo_id, f.path, lp.package_id
    FROM (SELECT DISTINCT bm.package_id FROM build_package_malicious bm JOIN malicious_package mp ON mp.id = bm.malicious_package_id AND mp.withdrawn_at IS NULL) m
    JOIN build_list_package lp ON lp.package_id = m.package_id JOIN repository_lock_file f ON f.build_list_id = lp.list_id
    JOIN build_package b ON b.id = lp.package_id
   WHERE NOT EXISTS (SELECT 1 FROM repository_package o JOIN component oc ON oc.id = o.component_id
     WHERE o.server_id = f.server_id AND o.repo_id = f.repo_id AND oc.ecosystem = b.ecosystem AND oc.name = b.name AND oc.version = b.version))`;

/** Over `rp`: some live report names it. */
const IS_MALICIOUS = sql`EXISTS (SELECT 1 FROM component_malicious im JOIN malicious_package imp ON imp.id = im.malicious_package_id
  WHERE im.component_id = rp.component_id AND imp.withdrawn_at IS NULL)`;

const UNREADABLE = sql`(p.state = 'not_read' OR 'files' = ANY(p.reasons))`;

/** Over `r` (rated): no sign of a check, and its packages are not read yet. */
function notChosen(): SQL {
  return sql`(r.checked = 'none' AND r.gone IS NULL
    AND NOT EXISTS (SELECT 1 FROM repository_packages p WHERE p.server_id = r.server_id AND p.repo_id = r.repo_id AND ${CHOSEN}))`;
}

/** The list's filter over `r` (rated). */
export function packagesFilter(show: RepositoryPackagesFilter): SQL {
  if (show === "not_chosen") return notChosen();
  const p = (where: SQL) => sql`EXISTS (SELECT 1 FROM repository_packages p WHERE p.server_id = r.server_id AND p.repo_id = r.repo_id AND ${where})`;
  const has = (where: SQL) => sql`EXISTS (SELECT 1 FROM repository_package rp WHERE rp.server_id = r.server_id AND rp.repo_id = r.repo_id AND ${where})`;
  switch (show) {
    case "malicious":
      return sql`(${has(IS_MALICIOUS)} OR EXISTS (SELECT 1 FROM ${BUILD_FOUND} bf WHERE bf.server_id = r.server_id AND bf.repo_id = r.repo_id))`;
    case "vulnerable":
      return has(sql`EXISTS (SELECT 1 FROM component_vulnerability cv WHERE cv.component_id = rp.component_id
        AND NOT ${isMalwareFinding(sql`cv.component_id`, sql`cv.vulnerability_id`)} AND ${notAccepted(sql`cv.component_id`, sql`cv.vulnerability_id`, null)})`);
    case "no_lock_file":
      return p(sql`p.state = 'no_lock_file'`);
    case "not_read":
      return p(UNREADABLE);
    case "waiting":
      return sql`(r.checked NOT IN ('checked', 'linked') AND ${p(sql`${CHOSEN} AND p.ended_at IS NULL AND p.state IS NULL`)})`;
  }
}

