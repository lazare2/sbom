import { sql, type SQL } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { addDays, localDate } from "../reports/period.js";
import type { SettingsService } from "../settings/settings.service.js";
import { comparableMethodsSql, methodOf } from "../source/compare.js";
import { highestSeverity, NOT_SUPPRESSED } from "../vulnerabilities/scope.js";

/**
 * The vulnerability history behind the management report: one row per project per day in
 * `vuln_snapshot_day`, and when each finding appeared and left in `vuln_finding_span`.
 *
 * Recorded once a day, for the day that has just ended in the report time zone, from the same
 * state every other page shows: each project's latest build, today's vulnerability database,
 * accepted risks left out. A finding is one advisory on one package name in one project.
 *
 * Projects in scope are those with a build that are not deactivated. A project that leaves the
 * scope (deleted or deactivated) closes its findings as `project_removed`, which the report
 * keeps apart from fixes.
 *
 * The first time it runs with no history at all, it rebuilds the past from the build history
 * (`backfill`), judged by today's database and today's accepted risks. Those rows are marked
 * `backfilled`.
 *
 * When a build's source is not checked (`source/compare.ts`), the findings only its lock file showed
 * are paused, not fixed: their span closes as `not_checked`, so every day keeps the count that was
 * really known, and a new span opens with `came_into_view` once they are seen again. `in_source` says
 * that the last checked source had the finding. A paused one that turns out to be gone when the
 * source is next read the same way gets `fixed_unseen_on`, the day that became known.
 *
 * Nothing here may throw into the rest of the platform: a failed night is logged and retried
 * on the next heartbeat, and a missed day is simply absent (readers take the latest day on or
 * before the one they ask for).
 */

const HEARTBEAT_MS = 10 * 60_000;
/** Clear of migrations and the first requests after boot. */
const STARTUP_DELAY_MS = 2 * 60_000;

/** Projects in scope, over the `a` alias. */
const IN_SCOPE: SQL = sql`a.status <> 'inactive' AND a.latest_scan_id IS NOT NULL`;

export interface HistoryRecordResult {
  day: string;
  projects: number;
  opened: number;
  closed: number;
}

export interface BackfillResult {
  through: string;
  projects: number;
  days: number;
  spans: number;
}

export class VulnHistoryService {
  private timer: NodeJS.Timeout | null = null;
  private busy = false;

  constructor(
    private readonly deps: {
      db: Database;
      settings: SettingsService;
      logger: FastifyBaseLogger;
    },
  ) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), HEARTBEAT_MS);
    this.timer.unref();
    setTimeout(() => void this.tick(), STARTUP_DELAY_MS).unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** The day that has just ended, in the report time zone. */
  async yesterday(now: Date = new Date()): Promise<string> {
    const { timeZone } = await this.deps.settings.getReportSettings();
    return addDays(localDate(now, timeZone), -1);
  }

  /**
   * One heartbeat: backfill if there is no history at all, then record yesterday if it is
   * missing. Does nothing with vulnerability scanning off - there is nothing to record.
   */
  async tick(now: Date = new Date()): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    try {
      if (!(await this.deps.settings.vulnScanningEnabled())) return;
      const day = await this.yesterday(now);
      if (!(await this.hasAnyHistory())) {
        const result = await this.backfill(day);
        this.deps.logger.info(result, "vulnerability history rebuilt from build history");
        return;
      }
      if (await this.hasDay(day)) return;
      const result = await this.record(day);
      this.deps.logger.info(result, "vulnerability history recorded");
    } catch (err) {
      this.deps.logger.warn({ err }, "vulnerability history tick failed");
    } finally {
      this.busy = false;
    }
  }

  private async hasAnyHistory(): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ n: number }>>(
      sql`SELECT 1 AS n FROM vuln_snapshot_day LIMIT 1`,
    );
    return rowsOf(rows).length > 0;
  }

  private async hasDay(day: string): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ n: number }>>(
      sql`SELECT 1 AS n FROM vuln_snapshot_day WHERE snapshot_on >= ${day}::date LIMIT 1`,
    );
    return rowsOf(rows).length > 0;
  }

  /**
   * Records the state now as the end of `day`.
   *
   * Refuses a day earlier than one already recorded: spans are written forwards, and going
   * back would close findings before they opened.
   */
  async record(day: string): Promise<HistoryRecordResult> {
    return this.deps.db.transaction(async (tx) => {
      // One consistent view of findings, even if a database sweep commits meanwhile.
      await tx.execute(sql`SET TRANSACTION ISOLATION LEVEL REPEATABLE READ`);

      const later = await tx.execute<Row<{ d: string }>>(
        sql`SELECT max(snapshot_on)::text AS d FROM vuln_snapshot_day`,
      );
      const last = rowsOf(later)[0]?.d ?? null;
      if (last && last > day) throw new Error(`history already runs to ${last}; cannot record ${day}`);

      await tx.execute(sql`
        CREATE TEMP TABLE vh_apps ON COMMIT DROP AS
        SELECT a.id, a.environment_id, a.name, a.status, a.latest_scan_id, a.last_scan_at,
               m.method, ${comparableMethodsSql(sql`m.method`, sql`m.before`)} AS alike
        FROM project_instance a
        CROSS JOIN LATERAL (
          SELECT ${methodOf(sql`a.latest_scan_id`)} AS method,
                 (SELECT d.source_method FROM vuln_snapshot_day d
                   WHERE d.instance_id = a.id AND d.snapshot_on < ${day}::date AND d.source_method IS NOT NULL
                   ORDER BY d.snapshot_on DESC LIMIT 1) AS before
        ) m
        WHERE ${IN_SCOPE}
      `);
      await tx.execute(sql`
        CREATE TEMP TABLE vh_cur ON COMMIT DROP AS
        SELECT a.environment_id, a.id AS instance_id, v.id AS vulnerability_id,
               c.ecosystem AS package_ecosystem, lower(c.name) AS package_name,
               (array_agg(c.id ORDER BY c.id DESC))[1] AS component_id,
               (array_agg(c.version ORDER BY c.id DESC))[1] AS package_version,
               ${highestSeverity(sql`cv.severity`)} AS severity, v.known_exploited,
               bool_or(sc.in_image) AS in_image, bool_or(sc.source_paths IS NOT NULL) AS in_source
        FROM project_instance a
        JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        WHERE ${IN_SCOPE} AND ${NOT_SUPPRESSED}
        GROUP BY a.environment_id, a.id, v.id, c.ecosystem, lower(c.name)
      `);
      await tx.execute(sql`CREATE INDEX ON vh_cur (instance_id, vulnerability_id, package_ecosystem, package_name)`);

      const { opened, closed } = await this.step(tx, day, true);

      const projects = await tx.execute(sql`
        INSERT INTO vuln_snapshot_day (snapshot_on, environment_id, instance_id, project_name, status,
          scan_id, last_scan_at, critical, high, medium, low, negligible, unknown, known_exploited, db_built_at, source_method)
        SELECT ${day}::date, x.environment_id, x.id, x.name, x.status, x.latest_scan_id, x.last_scan_at,
               ${severityCounts("f")},
               (SELECT svs.db_built_at FROM scan_vuln_summary svs WHERE svs.scan_id = x.latest_scan_id),
               x.method
        FROM vh_apps x
        LEFT JOIN vh_cur f ON f.instance_id = x.id
        GROUP BY x.environment_id, x.id, x.name, x.status, x.latest_scan_id, x.last_scan_at, x.method
        ON CONFLICT (snapshot_on, instance_id) DO UPDATE SET
          project_name = excluded.project_name, status = excluded.status, scan_id = excluded.scan_id,
          last_scan_at = excluded.last_scan_at, critical = excluded.critical, high = excluded.high,
          medium = excluded.medium, low = excluded.low, negligible = excluded.negligible,
          unknown = excluded.unknown, known_exploited = excluded.known_exploited,
          db_built_at = excluded.db_built_at, source_method = excluded.source_method, backfilled = false, created_at = now()
      `);

      return {
        day,
        projects: affected(projects),
        opened,
        closed,
      };
    });
  }

  /**
   * Moves the spans to the state in `vh_apps` (projects, and how their source was checked) and
   * `vh_cur` (their findings), as of the end of `day`. `everyProject`: a project missing from
   * `vh_apps` has left; otherwise only the projects in it are looked at.
   */
  private async step(tx: Pick<Database, "execute">, day: string, everyProject: boolean): Promise<{ opened: number; closed: number }> {
    const known = everyProject ? sql`TRUE` : sql`s.instance_id IN (SELECT id FROM vh_apps)`;
    const same = sql`f.instance_id = s.instance_id AND f.vulnerability_id = s.vulnerability_id
            AND f.package_ecosystem = s.package_ecosystem AND f.package_name = s.package_name`;
    const accepted = sql`EXISTS (
                SELECT 1 FROM vulnerability_suppression sup
                WHERE sup.vulnerability_id = s.vulnerability_id
                  AND (sup.expires_at IS NULL OR sup.expires_at > now())
                  AND (sup.project_id IS NULL OR sup.project_id = (SELECT project_id FROM project_instance WHERE id = s.instance_id))
                  AND (sup.component_id IS NULL OR sup.component_id = s.component_id)
              )`;
    const withdrawn = sql`(s.component_id IS NOT NULL AND EXISTS (
                SELECT 1 FROM vh_apps x
                JOIN scan_component sc ON sc.scan_id = x.latest_scan_id
                WHERE x.id = s.instance_id AND sc.component_id = s.component_id
              ))`;
    // Paused, and nothing has said since what became of it.
    const paused = sql`s.closed_reason = 'not_checked' AND s.in_source AND s.fixed_unseen_on IS NULL`;

    const closed = await tx.execute(sql`
      UPDATE vuln_finding_span s
      SET closed_on = ${day}::date,
          closed_reason = CASE
            WHEN NOT EXISTS (SELECT 1 FROM vh_apps x WHERE x.id = s.instance_id) THEN 'project_removed'
            WHEN ${accepted} THEN 'accepted'
            WHEN ${withdrawn} THEN 'withdrawn'
            WHEN s.in_source AND NOT EXISTS (SELECT 1 FROM vh_apps x WHERE x.id = s.instance_id AND x.alike) THEN 'not_checked'
            ELSE 'fixed'
          END
      WHERE s.closed_on IS NULL AND ${known}
        AND NOT EXISTS (SELECT 1 FROM vh_cur f WHERE ${same})
    `);

    await tx.execute(sql`
      UPDATE vuln_finding_span s
      SET severity = f.severity, known_exploited = f.known_exploited,
          component_id = f.component_id, package_version = f.package_version,
          in_source = CASE WHEN x.method IS NULL THEN s.in_source ELSE f.in_source END
      FROM vh_cur f JOIN vh_apps x ON x.id = f.instance_id
      WHERE s.closed_on IS NULL AND ${same}
        AND (s.severity IS DISTINCT FROM f.severity OR s.known_exploited IS DISTINCT FROM f.known_exploited
             OR s.component_id IS DISTINCT FROM f.component_id OR (x.method IS NOT NULL AND s.in_source <> f.in_source))
    `);

    const opened = await tx.execute(sql`
      INSERT INTO vuln_finding_span (environment_id, instance_id, vulnerability_id, package_ecosystem,
        package_name, component_id, package_version, severity, known_exploited, opened_on, in_source, came_into_view)
      SELECT f.environment_id, f.instance_id, f.vulnerability_id, f.package_ecosystem, f.package_name,
             f.component_id, f.package_version, f.severity, f.known_exploited, ${day}::date,
             CASE WHEN x.method IS NULL THEN was.paused ELSE f.in_source END,
             was.paused OR NOT (f.in_image OR x.alike)
      FROM vh_cur f
      JOIN vh_apps x ON x.id = f.instance_id
      CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM vuln_finding_span s WHERE ${paused} AND ${same}) AS paused) was
      WHERE NOT EXISTS (SELECT 1 FROM vuln_finding_span s WHERE s.closed_on IS NULL AND ${same})
    `);

    // Paused ones that are back have an open span again; the others are settled once the source is read.
    await tx.execute(sql`
      UPDATE vuln_finding_span s
      SET in_source = false,
          fixed_unseen_on = CASE
            WHEN x.alike AND NOT EXISTS (SELECT 1 FROM vh_cur f WHERE ${same}) AND NOT ${accepted} AND NOT ${withdrawn} THEN ${day}::date
          END
      FROM vh_apps x
      WHERE x.id = s.instance_id AND ${paused}
        AND (x.method IS NOT NULL OR EXISTS (SELECT 1 FROM vh_cur f WHERE ${same}))
    `);
    return { opened: affected(opened), closed: affected(closed) };
  }

  /**
   * Rebuilds the history from the build history, through `through` (inclusive).
   *
   * Each project's state at the end of a day is its last build on or before that day, judged by
   * today's database and today's accepted risks. Only for an empty history: the result is the
   * starting point the nightly records continue from.
   *
   * Projects deactivated or deleted before now are left out; when they stopped is not recorded
   * anywhere, so their past cannot be told apart from the rest.
   */
  async backfill(through: string): Promise<BackfillResult> {
    const { timeZone } = await this.deps.settings.getReportSettings();
    return this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`SET TRANSACTION ISOLATION LEVEL REPEATABLE READ`);
      if (await this.hasAnyHistoryIn(tx)) throw new Error("history already exists; backfill only fills an empty history");

      // The last build of each project on each local day, numbered per project.
      await tx.execute(sql`
        CREATE TEMP TABLE vh_builds ON COMMIT DROP AS
        SELECT instance_id, environment_id, scan_id, created_at, day, ${methodOf(sql`last_per_day.scan_id`)} AS method,
               row_number() OVER (PARTITION BY instance_id ORDER BY day) AS k,
               lead(day) OVER (PARTITION BY instance_id ORDER BY day) AS next_day
        FROM (
          SELECT DISTINCT ON (instance_id, day) *
          FROM (
            SELECT s.instance_id, a.environment_id, s.id AS scan_id, s.created_at,
                   (s.created_at AT TIME ZONE ${timeZone})::date AS day
            FROM scan s
            JOIN project_instance a ON a.id = s.instance_id
            WHERE ${IN_SCOPE}
          ) by_day
          WHERE day <= ${through}::date
          ORDER BY instance_id, day, created_at DESC
        ) last_per_day
      `);
      await tx.execute(sql`
        CREATE TEMP TABLE vh_found ON COMMIT DROP AS
        SELECT b.instance_id, b.environment_id, b.k, v.id AS vulnerability_id,
               c.ecosystem AS package_ecosystem, lower(c.name) AS package_name,
               (array_agg(c.id ORDER BY c.id DESC))[1] AS component_id,
               (array_agg(c.version ORDER BY c.id DESC))[1] AS package_version,
               ${highestSeverity(sql`cv.severity`)} AS severity, v.known_exploited,
               bool_or(sc.in_image) AS in_image, bool_or(sc.source_paths IS NOT NULL) AS in_source
        FROM vh_builds b
        JOIN project_instance a ON a.id = b.instance_id
        JOIN scan_component sc ON sc.scan_id = b.scan_id
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        WHERE ${NOT_SUPPRESSED}
        GROUP BY b.instance_id, b.environment_id, b.k, v.id, c.ecosystem, lower(c.name)
      `);

      // Projects whose source was ever checked are replayed below, a build day at a time.
      await tx.execute(sql`CREATE TEMP TABLE vh_replayed ON COMMIT DROP AS SELECT DISTINCT instance_id FROM vh_builds WHERE method IS NOT NULL`);

      // Islands of consecutive builds that carry a finding become one span each. A span
      // closes on the day of the first build without it.
      const spans = await tx.execute(sql`
        WITH numbered AS (
          SELECT f.*, f.k - row_number() OVER (
                   PARTITION BY f.instance_id, f.vulnerability_id, f.package_ecosystem, f.package_name
                   ORDER BY f.k) AS island
          FROM vh_found f
          WHERE f.instance_id NOT IN (SELECT instance_id FROM vh_replayed)
        ),
        islands AS (
          SELECT instance_id, environment_id, vulnerability_id, package_ecosystem, package_name, island,
                 min(k) AS first_k, max(k) AS last_k,
                 (array_agg(component_id ORDER BY k DESC))[1] AS component_id,
                 (array_agg(package_version ORDER BY k DESC))[1] AS package_version,
                 (array_agg(severity ORDER BY k DESC))[1] AS severity,
                 bool_or(known_exploited) AS known_exploited
          FROM numbered
          GROUP BY instance_id, environment_id, vulnerability_id, package_ecosystem, package_name, island
        )
        INSERT INTO vuln_finding_span (environment_id, instance_id, vulnerability_id, package_ecosystem,
          package_name, component_id, package_version, severity, known_exploited, opened_on, closed_on,
          closed_reason, backfilled)
        SELECT i.environment_id, i.instance_id, i.vulnerability_id, i.package_ecosystem, i.package_name,
               i.component_id, i.package_version, i.severity, i.known_exploited,
               bo.day, bc.day, CASE WHEN bc.day IS NULL THEN NULL ELSE 'fixed' END, true
        FROM islands i
        JOIN vh_builds bo ON bo.instance_id = i.instance_id AND bo.k = i.first_k
        LEFT JOIN vh_builds bc ON bc.instance_id = i.instance_id AND bc.k = i.last_k + 1
      `);

      await this.replay(tx);

      // Per build, the counts; then one row per project per day from its first build on.
      const days = await tx.execute(sql`
        WITH counts AS (
          SELECT b.instance_id, b.k, ${severityCounts("f")}
          FROM vh_builds b
          LEFT JOIN vh_found f ON f.instance_id = b.instance_id AND f.k = b.k
          GROUP BY b.instance_id, b.k
        )
        INSERT INTO vuln_snapshot_day (snapshot_on, environment_id, instance_id, project_name, status,
          scan_id, last_scan_at, critical, high, medium, low, negligible, unknown, known_exploited,
          db_built_at, backfilled, source_method)
        SELECT d::date, b.environment_id, b.instance_id, a.name, a.status, b.scan_id, b.created_at,
               n.critical, n.high, n.medium, n.low, n.negligible, n.unknown, n.known_exploited,
               (SELECT svs.db_built_at FROM scan_vuln_summary svs WHERE svs.scan_id = b.scan_id),
               true, b.method
        FROM vh_builds b
        JOIN project_instance a ON a.id = b.instance_id
        JOIN counts n ON n.instance_id = b.instance_id AND n.k = b.k
        CROSS JOIN LATERAL generate_series(
          b.day, coalesce(b.next_day - 1, ${through}::date), interval '1 day') AS d
      `);

      const projects = await tx.execute<Row<{ n: number | string }>>(
        sql`SELECT count(DISTINCT instance_id) AS n FROM vh_builds`,
      );
      return {
        through,
        projects: Number(rowsOf(projects)[0]?.n ?? 0),
        days: affected(days),
        spans: affected(spans),
      };
    });
  }

  /** The spans of projects whose source was checked at some time, built the way the nights would have. */
  private async replay(tx: Pick<Database, "execute">): Promise<void> {
    const days = rowsOf(
      await tx.execute<Row<{ day: string }>>(sql`
        SELECT DISTINCT day::text AS day FROM vh_builds WHERE instance_id IN (SELECT instance_id FROM vh_replayed) ORDER BY 1`),
    );
    if (days.length === 0) return;
    await tx.execute(sql`CREATE INDEX ON vh_found (instance_id, k)`);
    await tx.execute(sql`CREATE TEMP TABLE vh_apps (id uuid, latest_scan_id uuid, method text, alike boolean, k bigint) ON COMMIT DROP`);
    await tx.execute(sql`CREATE TEMP TABLE vh_cur (LIKE vh_found) ON COMMIT DROP`);
    await tx.execute(sql`CREATE INDEX ON vh_cur (instance_id, vulnerability_id, package_ecosystem, package_name)`);
    for (const { day } of days) {
      await tx.execute(sql`TRUNCATE vh_apps, vh_cur`);
      await tx.execute(sql`
        INSERT INTO vh_apps
        SELECT b.instance_id, b.scan_id, b.method, ${comparableMethodsSql(sql`b.method`, sql`(
                 SELECT p.method FROM vh_builds p WHERE p.instance_id = b.instance_id AND p.k < b.k AND p.method IS NOT NULL ORDER BY p.k DESC LIMIT 1)`)}, b.k
          FROM vh_builds b WHERE b.day = ${day}::date AND b.instance_id IN (SELECT instance_id FROM vh_replayed)`);
      await tx.execute(sql`INSERT INTO vh_cur SELECT f.* FROM vh_found f JOIN vh_apps x ON x.id = f.instance_id AND x.k = f.k`);
      await this.step(tx, day, false);
    }
    await tx.execute(sql`UPDATE vuln_finding_span SET backfilled = true WHERE instance_id IN (SELECT instance_id FROM vh_replayed)`);
  }

  private async hasAnyHistoryIn(tx: Pick<Database, "execute">): Promise<boolean> {
    const rows = await tx.execute<Row<{ n: number }>>(sql`SELECT 1 AS n FROM vuln_snapshot_day LIMIT 1`);
    return rowsOf(rows).length > 0;
  }
}

/** The severity and known-exploited counts over findings alias `f`, as columns. */
function severityCounts(f: string): SQL {
  const a = sql.raw(f);
  return sql`
    count(${a}.vulnerability_id) FILTER (WHERE ${a}.severity = 'critical')::int AS critical,
    count(${a}.vulnerability_id) FILTER (WHERE ${a}.severity = 'high')::int AS high,
    count(${a}.vulnerability_id) FILTER (WHERE ${a}.severity = 'medium')::int AS medium,
    count(${a}.vulnerability_id) FILTER (WHERE ${a}.severity = 'low')::int AS low,
    count(${a}.vulnerability_id) FILTER (WHERE ${a}.severity = 'negligible')::int AS negligible,
    count(${a}.vulnerability_id) FILTER (WHERE ${a}.severity NOT IN ('critical','high','medium','low','negligible'))::int AS unknown,
    count(${a}.vulnerability_id) FILTER (WHERE ${a}.known_exploited)::int AS known_exploited`;
}

/** Rows touched by an INSERT or UPDATE, across the postgres drivers' result shapes. */
function affected(result: unknown): number {
  const r = result as { count?: number; rowCount?: number };
  return Number(r.count ?? r.rowCount ?? 0);
}
