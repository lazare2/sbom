import { sql, type SQL } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import { osPackageEcosystems, type XrayFreshness, type XrayProgress } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { XRAY_RULES } from "../../services/scanner/composite.js";
import type { ScannablePackage, VulnerabilityScanner } from "../../services/scanner/index.js";
import { XrayError } from "../../services/scanner/xray-client.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import { inARepository, ofBuilds, onlyInRepositories } from "../repositories/packages/only.js";
import type { SettingsService } from "../settings/settings.service.js";
import type { SweepService } from "./sweep.service.js";

/** Packages in one background request: small, so Xray, which CI usually shares, hardly notices. */
const ROUND_BATCH = 250;
/** Packages Xray has never seen, per request it takes at the same time. */
const NEW_BATCH = 1_000;
/** The worker's heartbeat, which is as often as a background request can go out. */
const BEAT_MS = 60_000;
/** Behind schedule, after an outage or a new connection, the round runs this much faster. */
const CATCH_UP = 4;
const PAUSE_MS = 5 * 60_000;
const PAUSE_MAX_MS = 60 * 60_000;
/** How long packages wait whose request Xray took but could not finish, so the rest go on. */
const ASIDE_MS = 6 * 60 * 60_000;

/**
 * Xray's own queue, apart from the local scanners'.
 *
 * Xray is a remote service that publishes no database date, so nothing says when its answers
 * change. Asking about everything at once whenever they might have made every upload and every
 * local scanner wait for it. Instead:
 *
 *  - packages Xray has never been asked about go out at once, at full speed;
 *  - packages only repositories have follow, a small request at a time;
 *  - every other package is asked about again once per round (24 hours unless changed), the
 *    longest unchecked first, in small requests spread evenly over the round.
 *
 * When Xray does not answer, its stored answers stay in use, the lane pauses for a few minutes,
 * and catches up afterwards. Nothing else waits for it.
 */
export class XrayLane {
  private newRunning = false;
  private newAgain = false;
  private roundRunning = false;
  private nextRoundAt = 0;
  private pausedUntil = 0;
  private failures = 0;
  private problem: string | null = null;
  private readonly aside = new Map<number, number>();

  constructor(
    private readonly deps: {
      db: Database;
      scanner: VulnerabilityScanner;
      settings: SettingsService;
      sweep: SweepService;
      logger: FastifyBaseLogger;
      /** Runs the lane's clock faster; for the timing test. */
      speedup?: number;
    },
  ) {}

  private get speed(): number {
    return this.deps.speedup ?? 1;
  }

  private async on(): Promise<boolean> {
    if (!this.deps.scanner.askXray) return false;
    return (await this.deps.settings.vulnScanningEnabled()) && (await this.deps.settings.vulnScanners()).xray;
  }

  /** One heartbeat: packages never asked about, then the round's next request if it is due. */
  async beat(): Promise<void> {
    if (!(await this.on())) return;
    await this.checkNew();
    await this.nextOfRound();
  }

  /** Asks about packages Xray has never seen: after an upload, and when Xray is switched on. */
  async checkNew(): Promise<void> {
    if (this.newRunning) {
      this.newAgain = true;
      return;
    }
    this.newRunning = true;
    try {
      if (!(await this.on())) return;
      const limit = NEW_BATCH * (await this.deps.settings.xrayParallelRequests());
      do {
        this.newAgain = false;
        while (Date.now() >= this.pausedUntil) {
          const packages = await this.neverAsked(limit);
          if (packages.length === 0) break;
          if (!(await this.ask(packages))) break;
        }
      } while (this.newAgain && Date.now() >= this.pausedUntil);
    } finally {
      this.newRunning = false;
    }
  }

  /** A changed connection or a removed pause: try again now. */
  resume(): void {
    this.freshnessRead = null;
    this.pausedUntil = 0;
    this.nextRoundAt = 0;
    this.failures = 0;
    this.problem = null;
    this.aside.clear();
  }

  private async nextOfRound(): Promise<void> {
    if (this.roundRunning || this.newRunning || Date.now() < Math.max(this.nextRoundAt, this.pausedUntil)) return;
    this.roundRunning = true;
    const started = Date.now();
    try {
      const roundMs = (await this.deps.settings.xrayRoundHours()) * 3_600_000;
      const total = await this.answered();
      if (total === 0) return;
      // Usually 250 every few minutes; more at a time only when a heartbeat is too slow for that.
      const batch = Math.max(ROUND_BATCH, Math.ceil((total * BEAT_MS) / roundMs));
      const { packages, behind } = await this.longestUnchecked(batch, roundMs);
      if (packages.length === 0) return;
      const spacing = Math.min(roundMs, (roundMs * packages.length) / total) / (behind ? CATCH_UP : 1);
      if (await this.ask(packages)) this.nextRoundAt = started + spacing / this.speed;
    } finally {
      this.roundRunning = false;
    }
  }

  private async ask(packages: ScannablePackage[]): Promise<boolean> {
    try {
      const { changed } = await this.deps.scanner.askXray!(packages);
      this.failures = 0;
      this.problem = null;
      await this.deps.sweep.storeXrayAnswers(
        (await this.deps.scanner.xrayAlone?.()) ? packages.map((p) => p.componentId) : changed,
      );
      return true;
    } catch (err) {
      this.failures++;
      this.pausedUntil = Date.now() + Math.min(PAUSE_MAX_MS, PAUSE_MS * 2 ** (this.failures - 1)) / this.speed;
      this.problem = err instanceof Error ? err.message : String(err);
      // Xray is there but could not finish this request. The same packages would be first in line
      // again, so they step aside and one that Xray chokes on cannot stop the round.
      if (err instanceof XrayError && (err.code === "scan_failed" || err.code === "scan_timeout")) {
        for (const p of packages) this.aside.set(p.componentId, Date.now() + ASIDE_MS);
      }
      this.deps.logger.warn({ err, packages: packages.length, failures: this.failures }, "Xray did not answer; its stored answers stay in use");
      return false;
    }
  }

  private asideIds(): number[] {
    const now = Date.now();
    for (const [id, until] of this.aside) if (until <= now) this.aside.delete(id);
    return [...this.aside.keys()];
  }

  /** Packages of current builds first, the latest uploaded first among them; those only repositories have when nothing else is left. */
  private async neverAsked(limit: number): Promise<ScannablePackage[]> {
    const id = sql`c.id`;
    const found = await this.neverAskedOf(ofBuilds(id), limit);
    return found.length > 0 ? found : this.neverAskedOf(sql`${onlyInRepositories(id)} AND ${inARepository(id)}`, ROUND_BATCH);
  }

  private async neverAskedOf(which: SQL, limit: number): Promise<ScannablePackage[]> {
    const rows = await this.deps.db.execute<Row<PackageRow>>(sql`
      SELECT c.id, c.name, c.version, c.purl, c.ecosystem, c.cpe
      FROM component c
      WHERE NOT EXISTS (SELECT 1 FROM component_scan_result r WHERE r.component_id = c.id AND r.scanner = 'xray')
        AND c.id <> ALL(${sql.param(this.asideIds())}::bigint[]) AND ${which}
      ORDER BY ${IN_CURRENT_BUILD} DESC, c.id DESC
      LIMIT ${limit}
    `);
    return rowsOf(rows).map(toPackage);
  }

  /**
   * Answers from another connection or under older package names first, then overdue packages of
   * current builds, then simply the oldest answer.
   */
  private async longestUnchecked(limit: number, roundMs: number): Promise<{ packages: ScannablePackage[]; behind: boolean }> {
    const epoch = (await this.deps.settings.xrayAssessmentEpoch()).toISOString();
    const overdue = sql`(r.checked_at < now() - ${Math.round(roundMs / 1000)} * interval '1 second')`;
    const rows = await this.deps.db.execute<Row<PackageRow & { outdated: boolean; late: boolean }>>(sql`
      SELECT c.id, c.name, c.version, c.purl, c.ecosystem, c.cpe, o.outdated,
             r.checked_at < now() - ${Math.round((roundMs * 1.05) / 1000)} * interval '1 second' AS late
      FROM component_scan_result r
      JOIN component c ON c.id = r.component_id
      CROSS JOIN LATERAL (
        SELECT r.db_built_at < ${epoch}::timestamptz OR position(${XRAY_RULES} in r.rules) = 0 AS outdated
      ) o
      WHERE r.scanner = 'xray' AND c.id <> ALL(${sql.param(this.asideIds())}::bigint[])
      ORDER BY o.outdated DESC, (CASE WHEN ${overdue} THEN ${IN_CURRENT_BUILD} ELSE false END) DESC, r.checked_at, c.id
      LIMIT ${limit}
    `);
    const found = rowsOf(rows);
    return { packages: found.map(toPackage), behind: found.some((r) => r.outdated || r.late) };
  }

  private async answered(): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ n: number }>>(sql`
      SELECT count(*)::int AS n FROM component_scan_result WHERE scanner = 'xray'
    `);
    return Number(rowsOf(rows)[0]?.n ?? 0);
  }

  private freshnessRead: { value: Promise<XrayFreshness | null>; until: number } | null = null;

  /**
   * Whether Xray's data keeps up (see `XrayFreshness`). Reads stored answers only: no request goes
   * to Xray. Kept for ten minutes, as the page asking for it refreshes every few seconds.
   */
  freshness(): Promise<XrayFreshness | null> {
    if (!this.freshnessRead || this.freshnessRead.until < Date.now()) {
      const value = this.readFreshness().catch((err: unknown) => {
        this.deps.logger.warn({ err }, "could not judge how recent Xray's data is");
        return null;
      });
      this.freshnessRead = { value, until: Date.now() + 10 * 60_000 };
    }
    return this.freshnessRead.value;
  }

  private async readFreshness(): Promise<XrayFreshness> {
    const epoch = (await this.deps.settings.xrayAssessmentEpoch()).toISOString();
    // One vulnerability per package: several on one package Xray knows by another name would
    // otherwise pass for several misses. A week's grace, as no two databases update together.
    const rows = await this.deps.db.execute<Row<{ id: string; name: string; known: boolean }>>(sql`
      WITH recent AS (
        SELECT n.cve AS id, c.ecosystem, c.name, 'xray' = ANY(cv.found_by) AS known,
               split_part(n.cve, '-', 2)::int AS year,
               split_part(n.cve, '-', 3)::bigint AS number
        FROM component_vulnerability cv
        JOIN component c ON c.id = cv.component_id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        JOIN component_scan_result r ON r.component_id = c.id AND r.scanner = 'xray' AND NOT r.skipped
        -- Library findings are often stored under their GitHub id, with the CVE as another name.
        CROSS JOIN LATERAL (
          SELECT min(name) AS cve FROM unnest(ARRAY[v.id] || v.aliases) AS name
          WHERE name ~ '^CVE-[0-9]{4}-[0-9]{4,9}$'
        ) n
        WHERE n.cve IS NOT NULL AND ${ofBuilds(sql`c.id`)}
          AND split_part(n.cve, '-', 2)::int >= extract(year FROM now())::int - 1
          AND cardinality(array_remove(cv.found_by, 'xray')) >= 2
          AND c.ecosystem <> ALL(${sql.param([...osPackageEcosystems])}::text[])
          AND v.first_seen_at < now() - interval '7 days'
          AND r.checked_at > v.first_seen_at + interval '7 days'
          AND r.db_built_at >= ${epoch}::timestamptz
      ),
      per_vulnerability AS (
        SELECT id, year, number, min(ecosystem || ':' || name) AS package, min(name) AS name, bool_or(known) AS known
        FROM recent GROUP BY id, year, number
      ),
      per_package AS (
        SELECT DISTINCT ON (package) * FROM per_vulnerability ORDER BY package, year DESC, number DESC
      )
      SELECT id, name, known FROM per_package ORDER BY year DESC, number DESC LIMIT ${FRESHNESS_COMPARED}
    `);
    return judgeFreshness(rowsOf(rows).map((r) => ({ vulnerabilityId: r.id, packageName: r.name, known: r.known })));
  }

  /** How far Xray is, for the scanning page. Null when it is switched off. */
  async progress(): Promise<XrayProgress | null> {
    const { settings } = this.deps;
    if (!(await settings.vulnScanners()).xray) return null;
    const roundHours = await settings.xrayRoundHours();
    const epoch = (await settings.xrayAssessmentEpoch()).toISOString();
    const rows = await this.deps.db.execute<Row<{ packages: number; unnamed: number; waiting: number; recent: number; oldest: Date | string | null }>>(sql`
      SELECT count(*)::int AS packages,
             count(*) FILTER (WHERE r.skipped)::int AS unnamed,
             count(*) FILTER (WHERE r.component_id IS NULL)::int AS waiting,
             count(*) FILTER (
               WHERE NOT r.skipped AND r.db_built_at >= ${epoch}::timestamptz
                 AND r.checked_at >= now() - ${Math.round(roundHours * 3600)} * interval '1 second'
             )::int AS recent,
             min(r.checked_at) FILTER (WHERE NOT r.skipped) AS oldest
      FROM component c
      LEFT JOIN component_scan_result r ON r.component_id = c.id AND r.scanner = 'xray'
      WHERE ${ofBuilds(sql`c.id`)}
    `);
    const row = rowsOf(rows)[0]!;
    return {
      roundHours,
      packages: Number(row.packages) - Number(row.unnamed),
      checkedInRound: Number(row.recent),
      neverAsked: Number(row.waiting),
      unsupported: Number(row.unnamed),
      oldestCheckedAt: row.oldest ? new Date(row.oldest).toISOString() : null,
      problem: this.problem,
      retryAt: this.problem && this.pausedUntil > Date.now() ? new Date(this.pausedUntil).toISOString() : null,
      freshness: await this.freshness(),
    };
  }
}

/** Vulnerabilities compared, and how many of the newest Xray must all miss to be called outdated. */
const FRESHNESS_COMPARED = 10;
const FRESHNESS_MISSED = 5;

/** `newest`: recent vulnerabilities, newest first, one per package. */
export function judgeFreshness(newest: ReadonlyArray<{ vulnerabilityId: string; packageName: string; known: boolean }>): XrayFreshness {
  const missing = newest.filter((v) => !v.known).map(({ vulnerabilityId, packageName }) => ({ vulnerabilityId, packageName }));
  const state =
    newest.length < FRESHNESS_MISSED ? "unknown" : newest.slice(0, FRESHNESS_MISSED).some((v) => v.known) ? "current" : "outdated";
  return { state, compared: newest.length, known: newest.length - missing.length, missing };
}

type PackageRow = { id: number | string; name: string; version: string | null; purl: string | null; ecosystem: string; cpe: string | null };

const IN_CURRENT_BUILD = sql`EXISTS (
  SELECT 1 FROM scan_component sc
  JOIN project_instance a ON a.latest_scan_id = sc.scan_id AND a.id = sc.instance_id
  WHERE sc.component_id = c.id
)`;

function toPackage(row: PackageRow): ScannablePackage {
  return { componentId: Number(row.id), name: row.name, version: row.version, purl: row.purl, ecosystem: row.ecosystem, cpe: row.cpe };
}
