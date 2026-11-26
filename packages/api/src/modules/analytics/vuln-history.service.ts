import { sql, type SQL } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { addDays, localDate } from "../reports/period.js";
import type { SettingsService } from "../settings/settings.service.js";
import { NOT_SUPPRESSED } from "../vulnerabilities/scope.js";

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
        SELECT a.id, a.environment_id, a.name, a.status, a.latest_scan_id, a.last_scan_at
        FROM application a
        WHERE ${IN_SCOPE}
      `);
      await tx.execute(sql`
        CREATE TEMP TABLE vh_cur ON COMMIT DROP AS
        SELECT a.environment_id, a.id AS application_id, v.id AS vulnerability_id,
               c.ecosystem AS package_ecosystem, lower(c.name) AS package_name,
               (array_agg(c.id ORDER BY c.id DESC))[1] AS component_id,
               (array_agg(c.version ORDER BY c.id DESC))[1] AS package_version,
               v.severity, v.known_exploited
        FROM application a
        JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        WHERE ${IN_SCOPE} AND ${NOT_SUPPRESSED}
        GROUP BY a.environment_id, a.id, v.id, c.ecosystem, lower(c.name)
      `);
      await tx.execute(sql`CREATE INDEX ON vh_cur (application_id, vulnerability_id, package_ecosystem, package_name)`);

      const closed = await tx.execute(sql`
        UPDATE vuln_finding_span s
        SET closed_on = ${day}::date,
            closed_reason = CASE
              WHEN NOT EXISTS (SELECT 1 FROM vh_apps x WHERE x.id = s.application_id) THEN 'project_removed'
              WHEN EXISTS (
                SELECT 1 FROM vulnerability_suppression sup
                WHERE sup.vulnerability_id = s.vulnerability_id
                  AND (sup.expires_at IS NULL OR sup.expires_at > now())
                  AND (sup.application_id IS NULL OR sup.application_id = s.application_id)
                  AND (sup.component_id IS NULL OR sup.component_id = s.component_id)
              ) THEN 'accepted'
              WHEN s.component_id IS NOT NULL AND EXISTS (
                SELECT 1 FROM vh_apps x
                JOIN scan_component sc ON sc.scan_id = x.latest_scan_id
                WHERE x.id = s.application_id AND sc.component_id = s.component_id
              ) THEN 'withdrawn'
              ELSE 'fixed'
            END
        WHERE s.closed_on IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM vh_cur f
            WHERE f.application_id = s.application_id AND f.vulnerability_id = s.vulnerability_id
              AND f.package_ecosystem = s.package_ecosystem AND f.package_name = s.package_name
          )
      `);

      await tx.execute(sql`
        UPDATE vuln_finding_span s
        SET severity = f.severity, known_exploited = f.known_exploited,
            component_id = f.component_id, package_version = f.package_version
        FROM vh_cur f
        WHERE s.closed_on IS NULL
          AND f.application_id = s.application_id AND f.vulnerability_id = s.vulnerability_id
          AND f.package_ecosystem = s.package_ecosystem AND f.package_name = s.package_name
          AND (s.severity IS DISTINCT FROM f.severity OR s.known_exploited IS DISTINCT FROM f.known_exploited
               OR s.component_id IS DISTINCT FROM f.component_id)
      `);

      const opened = await tx.execute(sql`
        INSERT INTO vuln_finding_span (environment_id, application_id, vulnerability_id, package_ecosystem,
          package_name, component_id, package_version, severity, known_exploited, opened_on)
        SELECT f.environment_id, f.application_id, f.vulnerability_id, f.package_ecosystem, f.package_name,
               f.component_id, f.package_version, f.severity, f.known_exploited, ${day}::date
        FROM vh_cur f
        WHERE NOT EXISTS (
          SELECT 1 FROM vuln_finding_span s
          WHERE s.closed_on IS NULL
            AND f.application_id = s.application_id AND f.vulnerability_id = s.vulnerability_id
            AND f.package_ecosystem = s.package_ecosystem AND f.package_name = s.package_name
        )
      `);

      const projects = await tx.execute(sql`
        INSERT INTO vuln_snapshot_day (snapshot_on, environment_id, application_id, application_name, status,
          scan_id, last_scan_at, critical, high, medium, low, negligible, unknown, known_exploited, db_built_at)
        SELECT ${day}::date, x.environment_id, x.id, x.name, x.status, x.latest_scan_id, x.last_scan_at,
               ${severityCounts("f")},
               (SELECT svs.db_built_at FROM scan_vuln_summary svs WHERE svs.scan_id = x.latest_scan_id)
        FROM vh_apps x
        LEFT JOIN vh_cur f ON f.application_id = x.id
        GROUP BY x.environment_id, x.id, x.name, x.status, x.latest_scan_id, x.last_scan_at
        ON CONFLICT (snapshot_on, application_id) DO UPDATE SET
          application_name = excluded.application_name, status = excluded.status, scan_id = excluded.scan_id,
          last_scan_at = excluded.last_scan_at, critical = excluded.critical, high = excluded.high,
          medium = excluded.medium, low = excluded.low, negligible = excluded.negligible,
          unknown = excluded.unknown, known_exploited = excluded.known_exploited,
          db_built_at = excluded.db_built_at, backfilled = false, created_at = now()
      `);

      return {
        day,
        projects: affected(projects),
        opened: affected(opened),
        closed: affected(closed),
      };
    });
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
        SELECT application_id, environment_id, scan_id, created_at, day,
               row_number() OVER (PARTITION BY application_id ORDER BY day) AS k,
               lead(day) OVER (PARTITION BY application_id ORDER BY day) AS next_day
        FROM (
          SELECT DISTINCT ON (application_id, day) *
          FROM (
            SELECT s.application_id, a.environment_id, s.id AS scan_id, s.created_at,
                   (s.created_at AT TIME ZONE ${timeZone})::date AS day
            FROM scan s
            JOIN application a ON a.id = s.application_id
            WHERE ${IN_SCOPE}
          ) by_day
          WHERE day <= ${through}::date
          ORDER BY application_id, day, created_at DESC
        ) last_per_day
      `);
      await tx.execute(sql`
        CREATE TEMP TABLE vh_found ON COMMIT DROP AS
        SELECT b.application_id, b.environment_id, b.k, v.id AS vulnerability_id,
               c.ecosystem AS package_ecosystem, lower(c.name) AS package_name,
               (array_agg(c.id ORDER BY c.id DESC))[1] AS component_id,
               (array_agg(c.version ORDER BY c.id DESC))[1] AS package_version,
               v.severity, v.known_exploited
        FROM vh_builds b
        JOIN application a ON a.id = b.application_id
        JOIN scan_component sc ON sc.scan_id = b.scan_id
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        WHERE ${NOT_SUPPRESSED}
        GROUP BY b.application_id, b.environment_id, b.k, v.id, c.ecosystem, lower(c.name)
      `);

      // Islands of consecutive builds that carry a finding become one span each. A span
      // closes on the day of the first build without it.
      const spans = await tx.execute(sql`
        WITH numbered AS (
          SELECT f.*, f.k - row_number() OVER (
                   PARTITION BY f.application_id, f.vulnerability_id, f.package_ecosystem, f.package_name
                   ORDER BY f.k) AS island
          FROM vh_found f
        ),
        islands AS (
          SELECT application_id, environment_id, vulnerability_id, package_ecosystem, package_name, island,
                 min(k) AS first_k, max(k) AS last_k,
                 (array_agg(component_id ORDER BY k DESC))[1] AS component_id,
                 (array_agg(package_version ORDER BY k DESC))[1] AS package_version,
                 (array_agg(severity ORDER BY k DESC))[1] AS severity,
                 bool_or(known_exploited) AS known_exploited
          FROM numbered
          GROUP BY application_id, environment_id, vulnerability_id, package_ecosystem, package_name, island
        )
        INSERT INTO vuln_finding_span (environment_id, application_id, vulnerability_id, package_ecosystem,
          package_name, component_id, package_version, severity, known_exploited, opened_on, closed_on,
          closed_reason, backfilled)
        SELECT i.environment_id, i.application_id, i.vulnerability_id, i.package_ecosystem, i.package_name,
               i.component_id, i.package_version, i.severity, i.known_exploited,
               bo.day, bc.day, CASE WHEN bc.day IS NULL THEN NULL ELSE 'fixed' END, true
        FROM islands i
        JOIN vh_builds bo ON bo.application_id = i.application_id AND bo.k = i.first_k
        LEFT JOIN vh_builds bc ON bc.application_id = i.application_id AND bc.k = i.last_k + 1
      `);

      // Per build, the counts; then one row per project per day from its first build on.
      const days = await tx.execute(sql`
        WITH counts AS (
          SELECT b.application_id, b.k, ${severityCounts("f")}
          FROM vh_builds b
          LEFT JOIN vh_found f ON f.application_id = b.application_id AND f.k = b.k
          GROUP BY b.application_id, b.k
        )
        INSERT INTO vuln_snapshot_day (snapshot_on, environment_id, application_id, application_name, status,
          scan_id, last_scan_at, critical, high, medium, low, negligible, unknown, known_exploited,
          db_built_at, backfilled)
        SELECT d::date, b.environment_id, b.application_id, a.name, a.status, b.scan_id, b.created_at,
               n.critical, n.high, n.medium, n.low, n.negligible, n.unknown, n.known_exploited,
               (SELECT svs.db_built_at FROM scan_vuln_summary svs WHERE svs.scan_id = b.scan_id),
               true
        FROM vh_builds b
        JOIN application a ON a.id = b.application_id
        JOIN counts n ON n.application_id = b.application_id AND n.k = b.k
        CROSS JOIN LATERAL generate_series(
          b.day, coalesce(b.next_day - 1, ${through}::date), interval '1 day') AS d
      `);

      const projects = await tx.execute<Row<{ n: number | string }>>(
        sql`SELECT count(DISTINCT application_id) AS n FROM vh_builds`,
      );
      return {
        through,
        projects: Number(rowsOf(projects)[0]?.n ?? 0),
        days: affected(days),
        spans: affected(spans),
      };
    });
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
