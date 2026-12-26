import type { XrayMaliciousService } from "./xray-malicious.service.js";
import { instanceInScope, type ReadScope } from "../environments/environment.service.js";
import { sql, type SQL } from "drizzle-orm";
import { COMPONENT_DEPENDANT_CAP, COMPONENT_LOCATION_PATH_CAP, corroborationOf } from "@sbom/shared";
import type {
  ListMaliciousQuery,
  MaliciousCorroboration,
  MaliciousCorroborationBreakdown,
  MaliciousAckSummary,
  MaliciousProjectImpact,
  MaliciousFinding,
  MaliciousFindingDetail,
  MaliciousMatchMode,
  MaliciousReportRef,
  MaliciousStatus,
  MaliciousSummary,
  Paginated,
  SortDirection,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { NotFoundError } from "../../lib/errors.js";
import { offsetOf, paginate, totalFromRows } from "../../lib/pagination.js";
import { direction, orderBy } from "../../lib/sorting.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import { toComponentLocation } from "../ingestion/location-row.js";
import { notCheckedSince } from "../source/compare.js";
import { instanceScopePredicate } from "../vulnerabilities/scope.js";
import type { SettingsService } from "../settings/settings.service.js";
import type { MaliciousFeedService } from "./malicious-feed.service.js";
import type { MaliciousMatchService } from "./malicious-match.service.js";
import { ofBuilds } from "../repositories/packages/only.js";
import { BUILD_STATE, hasLockFile } from "../source/build/lists.js";
import { maliciousHits, onlyForBuilding } from "./hits.js";

/**
 * Reading malicious-package findings.
 *
 * ## Current and historical are both reported, always
 *
 * Every count here comes in a pair, and nothing in this file ever collapses them. A CVE in a
 * build you replaced last month is history; a malicious package in a build you replaced last
 * month is not, because its payload ran at install time on whatever machine built it. The
 * credentials that were readable there are still compromised whether or not the package is
 * still in the tree.
 *
 * So `currentProjects` is what can be removed today, and `affectedProjects` is the set
 * whose pipeline secrets need rotating. A finding with zero current and four historical
 * projects is not a clean result -- it is four pipelines nobody has cleaned up. Reporting
 * only the first number would let this platform tell somebody they were fine when they were
 * comprehensively not.
 *
 * ## The queries start from the findings table
 *
 * `component_malicious` is small -- a handful of rows on a healthy estate -- while
 * `scan_component` is the largest table in the database. Driving from the findings side and
 * joining outward through `scan_component_search_idx` keeps every query here proportional to
 * the number of findings rather than to the size of the estate.
 */

/** Live reports only. A withdrawal must stop producing findings the moment it lands. */
const LIVE_REPORT = sql`mp.withdrawn_at IS NULL`;

/**
 * Over `cm`: which checks found this finding, comma-separated. A scanner's finding names the
 * scanners that reported the vulnerability it came from.
 */
const FOUND_BY_EXPR = sql`CASE cm.source
  WHEN 'ossf' THEN 'openssf'
  WHEN 'xray' THEN 'xray'
  ELSE coalesce((
    SELECT string_agg(array_to_string(fcv.found_by, ','), ',') FROM component_vulnerability fcv
    WHERE fcv.component_id = cm.component_id AND fcv.vulnerability_id = ANY(cm.vulnerability_ids)
  ), 'scanner')
END`;

/** Over `cm`: one package, as the builds recorded it; reports of it from every source count once. */
const PACKAGE_KEY = sql`lower(cm.ecosystem) || ':' || lower(cm.name)`;

/** Which report a package's row shows first: OpenSSF's, then a scanner's, then Xray's. */
const ORIGIN_RANK = sql`CASE h.origin WHEN 'ossf' THEN 0 WHEN 'scanner' THEN 1 ELSE 2 END`;
const ORIGIN_ORDER: Record<MaliciousReportRef["origin"], number> = { ossf: 0, scanner: 1, xray: 2 };
const FOUND_BY_ORDER = ["openssf", "grype", "trivy", "osv", "xray"];

function orderReports(first: string, ids: readonly string[], refs: Map<string, MaliciousReportRef>): MaliciousReportRef[] {
  return [...new Set(ids)]
    .map((id) => refs.get(id))
    .filter((r): r is MaliciousReportRef => r !== undefined)
    .sort((a, b) =>
      a.id === first ? -1 : b.id === first ? 1 : ORIGIN_ORDER[a.origin] - ORIGIN_ORDER[b.origin] || a.id.localeCompare(b.id),
    );
}

function orderFoundBy(list: string | null): string[] {
  const names = [...new Set((list ?? "").split(",").map((n) => n.trim()).filter(Boolean))];
  const rank = (n: string) => (FOUND_BY_ORDER.includes(n) ? FOUND_BY_ORDER.indexOf(n) : FOUND_BY_ORDER.length);
  return names.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
}

/** Over the hits `h`: the package is used for building only. */
const ONLY_BUILDING = onlyForBuilding(sql`h.build_only`, sql`h.current`);

interface GroupRow {
  build_only?: boolean;
  report_ids: string[] | null;
  found_by: string | null;
}

/**
 * Number of reporters behind a report, as a value that can be compared.
 *
 * `array_length` returns NULL for both an empty array and a NULL one, and NULL loses every
 * comparison silently. Every site that counts reporters goes through this so none of them can
 * forget the coalesce and quietly exclude the unattributed reports from its own answer.
 */
const REPORTER_COUNT = sql`coalesce(array_length(mp.sources, 1), 0)`;

/** Row filter for one evidence tier, matching `corroborationOf` in the shared contract. */
function corroborationPredicate(tier: MaliciousCorroboration): SQL {
  if (tier === "corroborated") return sql`${REPORTER_COUNT} >= 2`;
  if (tier === "single_source") return sql`${REPORTER_COUNT} = 1`;
  return sql`${REPORTER_COUNT} = 0`;
}

function findingOrderBy(sortBy: ListMaliciousQuery["sortBy"], dir: SortDirection): SQL {
  const d = direction(dir);
  switch (sortBy) {
    case "affectedProjects":
      return orderBy([sql`affected_projects ${d}`], sql`mp.id`);
    case "corroboration":
      /*
       * Ordered by the reporter count, with the estate reach as the tiebreak.
       *
       * `coalesce(..., 0)` is load-bearing: array_length of an empty or NULL array is NULL,
       * not 0, and NULLs sort to one end regardless of direction unless they are turned into
       * a real value first. Without it the 17% of reports carrying no attribution would
       * cluster at whichever end of the table the reader was not looking at.
       */
      return orderBy(
        [sql`coalesce(array_length(mp.sources, 1), 0) ${d}`, sql`current_projects ${d}`],
        sql`mp.id`,
      );
    case "packageName":
      return orderBy([sql`lower(mp.package_name) ${d}`], sql`mp.id`);
    case "publishedAt":
      return orderBy([sql`mp.published_at ${d} NULLS LAST`], sql`mp.id`);
    case "firstShippedAt":
      return orderBy([sql`first_shipped_at ${d} NULLS LAST`], sql`mp.id`);
    case "currentProjects":
    default:
      // Ties break on total reach, so among the packages you no longer ship the widest
      // historical spread still floats to the top.
      return orderBy([sql`current_projects ${d}`, sql`affected_projects ${d}`], sql`mp.id`);
  }
}

export class MaliciousService {
  constructor(
    private readonly deps: {
      db: Database;
      settings: SettingsService;
      feed: MaliciousFeedService;
      match: MaliciousMatchService;
      xray: Pick<XrayMaliciousService, "isActive">;
    },
  ) {}

  /** True when an administrator has switched detection on. */
  async isEnabled(): Promise<boolean> {
    return (await this.deps.settings.getMaliciousSettings()).enabled;
  }

  /**
   * Feature state, readable in every condition.
   *
   * Deliberately never refuses. The SPA has to tell "switched off" from "on but never
   * downloaded" from "on and broken", and each of those needs a different sentence on screen.
   */
  async status(): Promise<MaliciousStatus> {
    const settings = await this.deps.settings.getMaliciousSettings();
    const snapshot = await this.deps.feed.snapshot();

    return {
      enabled: settings.enabled,
      feedBuiltAt: snapshot.builtAt?.toISOString() ?? null,
      reportCount: snapshot.reportCount,
      intervalHours: settings.intervalHours,
      refreshing: this.deps.feed.isRefreshing,
      sweeping: this.deps.match.isRunning,
      // No snapshot means nothing to measure coverage against. Zeros here would say "nothing
      // matched yet", which is a claim about the estate rather than about the feed.
      coverage: snapshot.builtAt ? await this.deps.match.coverage(snapshot.builtAt) : null,
      lastUpdate: await this.deps.feed.lastAttempt(),
      // Same rule as coverage: no snapshot, no breakdown. Three zeros would describe a feed
      // that was fetched and found to contain nothing.
      corroboration: snapshot.builtAt ? await this.corroborationBreakdown() : null,
      xrayActive: await this.deps.xray.isActive(),
      scannersActive: await this.scannersActive(),
    };
  }

  /** Detection on, and a vulnerability scanner that reports malware switched on. */
  private async scannersActive(): Promise<boolean> {
    if (!(await this.isEnabled())) return false;
    const s = await this.deps.settings.vulnScanners();
    return s.grype || s.trivy || s.osv;
  }

  /**
   * How the installed snapshot divides by evidence tier.
   *
   * Counted over the whole snapshot rather than over matched findings, because it measures the
   * feed and not the estate. A site with nothing malicious installed still wants to know that
   * three quarters of what it is being protected by rests on one party's word -- and that
   * figure is the baseline against which adding a second feed either proves itself or does not.
   */
  private async corroborationBreakdown(): Promise<MaliciousCorroborationBreakdown> {
    const rows = await this.deps.db.execute<Row<Record<string, number>>>(sql`
      SELECT
        count(*) FILTER (WHERE ${REPORTER_COUNT} >= 2)::int AS corroborated,
        count(*) FILTER (WHERE ${REPORTER_COUNT} = 1)::int  AS single_source,
        count(*) FILTER (WHERE ${REPORTER_COUNT} = 0)::int  AS unattributed,
        (SELECT count(DISTINCT src)::int FROM malicious_package mp2, unnest(mp2.sources) AS src
          WHERE mp2.withdrawn_at IS NULL AND mp2.origin = 'ossf') AS reporters
      FROM malicious_package mp
      WHERE mp.withdrawn_at IS NULL AND mp.origin = 'ossf'
    `);
    const row = rowsOf(rows)[0];
    return {
      corroborated: Number(row?.corroborated ?? 0),
      singleSource: Number(row?.single_source ?? 0),
      unattributed: Number(row?.unattributed ?? 0),
      reporters: Number(row?.reporters ?? 0),
    };
  }

  /**
   * The estate headline, or null when there is nothing to say.
   *
   * Null rather than zeros whenever detection is off or no feed is installed. A zeroed block
   * renders as "no malicious packages", which is the single most dangerous thing this
   * platform could assert without having looked.
   */
  async summary(scope: ReadScope): Promise<MaliciousSummary | null> {
    const settings = await this.deps.settings.getMaliciousSettings();
    if (!settings.enabled) return null;

    const snapshot = await this.deps.feed.snapshot();
    // Without a feed only Xray can have found anything; without either, nothing was checked.
    const xrayActive = await this.deps.xray.isActive();
    const scannersActive = await this.scannersActive();
    if (!snapshot.builtAt && !xrayActive && !scannersActive) return null;

    /*
     * Every count here is of UNACKNOWLEDGED findings only.
     *
     * The dashboard alert is the one place in the feature that filters rather than annotates.
     * Everywhere else -- the findings list, the detail view -- an acknowledged finding stays
     * visible and marked, because the record of what was shipped must not become erasable.
     * The alert is different in kind: it exists to interrupt, and something a human has
     * already looked at and written a note about has done its interrupting.
     *
     * The filter is per (package, project) PAIR, not per package. An acknowledgement can
     * be estate-wide (`instance_id IS NULL`) or scoped to one project, and remediation
     * is genuinely per-project because the credentials to rotate belong to a particular
     * pipeline. A package cleaned up in one project and untouched in another must keep
     * alerting for the second, and counting per package would silence it for both.
     *
     * `signature` is an md5 over the ids that survive the filter. It is what lets the alert be
     * dismissible without being permanently dismissible: the client stores the signature it
     * dismissed, and a set that gains a package produces a different one, so the alert comes
     * back. Ordered inside the aggregate because an unordered string_agg would hash
     * differently between two runs over identical data and resurrect a dismissed alert at
     * random.
     */
    const rows = await this.deps.db.execute<Row<Record<string, number | string | null>>>(sql`
      SELECT
        count(DISTINCT ${PACKAGE_KEY}) FILTER (WHERE ack.id IS NULL AND cm.scan_id = a.latest_scan_id)::int
          AS current_packages,
        count(DISTINCT a.id)  FILTER (WHERE ack.id IS NULL AND cm.scan_id = a.latest_scan_id)::int
          AS current_projects,
        count(DISTINCT ${PACKAGE_KEY}) FILTER (WHERE ack.id IS NULL)::int AS ever_packages,
        count(DISTINCT a.id)  FILTER (WHERE ack.id IS NULL)::int AS ever_projects,
        /*
         * Fully acknowledged packages: everything matched, minus everything still unhandled.
         * Not "packages carrying an acknowledgement", which would double-count a package that
         * is handled in one project and outstanding in another -- it would appear in this
         * figure and in ever_packages at once, and the two are shown side by side.
         */
        (count(DISTINCT ${PACKAGE_KEY}) - count(DISTINCT ${PACKAGE_KEY}) FILTER (WHERE ack.id IS NULL))::int
          AS acknowledged_packages,
        md5(string_agg(DISTINCT mp.id, ',' ORDER BY mp.id) FILTER (WHERE ack.id IS NULL))
          AS signature
      FROM ${maliciousHits()} cm
      JOIN malicious_package mp ON mp.id = cm.malicious_package_id AND ${LIVE_REPORT}
      JOIN project_instance a ON a.id = cm.instance_id
      LEFT JOIN malicious_acknowledgement ack
        ON ack.malicious_package_id = mp.id
       AND (ack.project_id IS NULL OR ack.project_id = a.project_id)
      WHERE ${instanceInScope("a", scope)}
    `);

    const row = rowsOf(rows)[0];
    const coverage = snapshot.builtAt
      ? await this.deps.match.coverage(snapshot.builtAt)
      : { matched: 0, pending: 0 };

    return {
      currentPackages: Number(row?.current_packages ?? 0),
      currentProjects: Number(row?.current_projects ?? 0),
      everPackages: Number(row?.ever_packages ?? 0),
      everProjects: Number(row?.ever_projects ?? 0),
      acknowledgedPackages: Number(row?.acknowledged_packages ?? 0),
      feedBuiltAt: snapshot.builtAt?.toISOString() ?? null,
      matchedComponents: coverage.matched,
      pendingComponents: coverage.pending,
      xrayActive,
      scannersActive,
      // Null when nothing is outstanding. There is then no alert to dismiss, and a stored
      // dismissal of `null` must never match and suppress a later real one.
      signature: typeof row?.signature === "string" ? row.signature : null,
    };
  }

  async list(
    query: ListMaliciousQuery,
    scope: ReadScope,
  ): Promise<Paginated<MaliciousFinding>> {
    const conditions: SQL[] = [LIVE_REPORT];

    if (query.search) {
      const like = `%${query.search.replace(/[%_\\]/g, (m) => `\\${m}`)}%`;
      conditions.push(sql`(mp.package_name ILIKE ${like} OR mp.id ILIKE ${like})`);
    }
    if (query.ecosystem) conditions.push(sql`mp.ecosystem = ${query.ecosystem}`);
    if (query.corroboration) conditions.push(corroborationPredicate(query.corroboration));
    if (query.project) conditions.push(sql`a.project_id = ${query.project}::uuid`);
    /*
      Unconditional, unlike the filters around it. This used to be added only when a group
      was chosen, because with no group there was nothing to narrow -- but the predicate now
      also carries the estate, and a findings list that skipped it when no group was selected
      would show another environment's malicious packages on the default view.
    */
    conditions.push(instanceScopePredicate(query.group ?? null, scope));

    const where = sql.join([sql`WHERE `, sql.join(conditions, sql` AND `)]);

    /*
     * Presence is applied AFTER aggregation, not as a row filter.
     *
     * Filtering the joined rows instead would silently corrupt the other column: asking for
     * "current" while counting `affected_projects` over only current rows makes the
     * historical figure equal the current one, and the page would then claim a package that
     * spread through eight projects only ever touched one.
     */
    const having = [
      ...(query.presence === "current" ? [sql`count(DISTINCT h.instance_id) FILTER (WHERE h.current) > 0`] : []),
      ...(query.presence === "historical" ? [sql`count(DISTINCT h.instance_id) FILTER (WHERE h.current) = 0`] : []),
      ...(query.usedIn ? [sql`${ONLY_BUILDING} = ${query.usedIn === "build"}`] : []),
    ];
    const presence = having.length > 0 ? sql`HAVING ${sql.join(having, sql` AND `)}` : sql``;

    const unacknowledged = query.unacknowledged
      ? sql`AND NOT EXISTS (
            SELECT 1 FROM malicious_acknowledgement ack2
            WHERE ack2.malicious_package_id = mp.id
          )`
      : sql``;

    /*
     * One row per package, not per report. The feed, Xray and the vulnerability scanners can
     * each report the same package (coa: OpenSSF's MAL-, GitHub's GHSA-, Xray's XRAY-), and
     * one package listed three times would read as three incidents. The row shows its first
     * report (OpenSSF's, then a scanner's, then Xray's) and lists every report and every check
     * that found it. A package is its ecosystem and name as the builds recorded it.
     *
     * count(*) OVER () sits in the outer query, after HAVING, so the total always matches the
     * filtered rows.
     */
    const rows = await this.deps.db.execute<Row<FindingRow & GroupRow>>(sql`
      WITH h AS (
        SELECT ${PACKAGE_KEY} AS pkg, cm.name AS component_name, cm.version, cm.build_only,
               mp.id, mp.origin, a.id AS instance_id, (cm.scan_id = a.latest_scan_id) AS current,
               s.created_at, ${FOUND_BY_EXPR} AS found
        FROM ${maliciousHits()} cm
        JOIN malicious_package mp ON mp.id = cm.malicious_package_id
        JOIN project_instance a ON a.id = cm.instance_id
        JOIN scan s ON s.id = cm.scan_id
        ${where} ${unacknowledged}
      ),
      g AS (
        SELECT h.pkg,
               (array_agg(h.id ORDER BY ${ORIGIN_RANK}, h.id))[1] AS primary_id,
               min(h.component_name) AS component_name,
               count(DISTINCT h.instance_id) FILTER (WHERE h.current)::int AS current_projects,
               count(DISTINCT h.instance_id)::int AS affected_projects,
               min(h.created_at) AS first_shipped_at,
               max(h.created_at) AS last_shipped_at,
               array_remove(array_agg(DISTINCT h.version), NULL) AS observed_versions,
               array_agg(DISTINCT h.id) AS report_ids,
               string_agg(DISTINCT h.found, ',') AS found_by,
               ${ONLY_BUILDING} AS build_only
        FROM h
        GROUP BY h.pkg
        ${presence}
      )
      SELECT
        mp.id, mp.ecosystem, g.component_name AS package_name, mp.summary, mp.match_mode,
        mp.aliases, mp.sources, mp.reference_url, mp.published_at,
        g.current_projects, g.affected_projects, g.first_shipped_at, g.last_shipped_at,
        g.observed_versions, g.report_ids, g.found_by, g.build_only,
        count(*) OVER () AS total
      FROM g
      JOIN malicious_package mp ON mp.id = g.primary_id
      ${findingOrderBy(query.sortBy, query.sortDir)}
      LIMIT ${query.pageSize} OFFSET ${offsetOf(query)}
    `);

    const items = rowsOf(rows);
    const total = totalFromRows(items);
    const acks = await this.acknowledgementsFor(items.map((r) => r.id), scope);
    const reports = await this.reportRefs(items.flatMap((r) => r.report_ids ?? []));

    return paginate(
      items.map((row) => ({
        ...toFinding(row, acks.get(row.id) ?? null),
        reports: orderReports(row.id, row.report_ids ?? [], reports),
        foundBy: orderFoundBy(row.found_by),
        buildOnly: row.build_only === true,
      })),
      total,
      query,
    );
  }

  /** Over the current builds this person may see: how many have a lock file, and how many of those have build packages nobody checked. */
  async buildPackages(scope: ReadScope): Promise<{ builds: number; notChecked: number }> {
    const rows = await this.deps.db.execute<Row<{ builds: string; not_checked: string }>>(sql`
      SELECT count(*) AS builds, count(*) FILTER (WHERE x.state IN ('waiting', 'failed')) AS not_checked
        FROM (SELECT ${BUILD_STATE} AS state FROM project_instance a JOIN scan_source src ON src.scan_id = a.latest_scan_id
                LEFT JOIN scan_build_packages sb ON sb.scan_id = a.latest_scan_id
               WHERE a.status <> 'inactive' AND ${hasLockFile()} AND ${instanceInScope("a", scope)}) x`);
    const row = rowsOf(rows)[0]!;
    return { builds: Number(row.builds), notChecked: Number(row.not_checked) };
  }

  /** Id, origin and summary of each report, for the list of reports on a row or a detail page. */
  private async reportRefs(ids: string[]): Promise<Map<string, MaliciousReportRef>> {
    if (ids.length === 0) return new Map();
    const rows = await this.deps.db.execute<Row<{ id: string; origin: MaliciousReportRef["origin"]; summary: string | null; reference_url: string | null }>>(sql`
      SELECT id, origin, summary, reference_url FROM malicious_package WHERE id = ANY(${sql.param([...new Set(ids)])}::text[])
    `);
    return new Map(
      rowsOf(rows).map((r) => [r.id, { id: r.id, origin: r.origin, summary: r.summary, referenceUrl: r.reference_url }]),
    );
  }

  /** Every live report on the packages this report was found on, this one first. */
  private async siblingReports(id: string, scope: ReadScope): Promise<{ reports: MaliciousReportRef[]; foundBy: string[] }> {
    // Build packages of builds this person may see.
    const building = sql`(SELECT h.* FROM ${maliciousHits()} h JOIN project_instance a ON a.id = h.instance_id WHERE h.build_only AND ${instanceInScope("a", scope)})`;
    const rows = await this.deps.db.execute<Row<{ ids: string[] | null; found_by: string | null }>>(sql`
      WITH pk AS (
        SELECT DISTINCT lower(c.ecosystem) || ':' || lower(c.name) AS pkg
        FROM component_malicious cm JOIN component c ON c.id = cm.component_id
        WHERE cm.malicious_package_id = ${id} AND ${ofBuilds(sql`c.id`)}
        UNION
        SELECT lower(bh.ecosystem) || ':' || lower(bh.name) FROM ${building} bh WHERE bh.malicious_package_id = ${id}
      ), reported AS (
        SELECT mp.id, ${FOUND_BY_EXPR} AS found
      FROM component_malicious cm
      JOIN malicious_package mp ON mp.id = cm.malicious_package_id AND ${LIVE_REPORT}
      JOIN component c ON c.id = cm.component_id
      WHERE lower(c.ecosystem) || ':' || lower(c.name) IN (SELECT pkg FROM pk) AND ${ofBuilds(sql`c.id`)}
        UNION ALL
        SELECT mp.id, 'openssf' FROM ${building} bh JOIN malicious_package mp ON mp.id = bh.malicious_package_id AND ${LIVE_REPORT}
         WHERE lower(bh.ecosystem) || ':' || lower(bh.name) IN (SELECT pkg FROM pk)
      )
      SELECT array_agg(DISTINCT id) AS ids, string_agg(DISTINCT found, ',') AS found_by FROM reported
    `);
    const row = rowsOf(rows)[0];
    const ids = row?.ids ?? [];
    return { reports: orderReports(id, ids, await this.reportRefs(ids)), foundBy: orderFoundBy(row?.found_by ?? null) };
  }

  /**
   * One report in full, with every project it ever reached that this person may see.
   *
   * 404 rather than an empty detail when the report exists in the feed but matches nothing
   * here: the page is about a finding, and rendering a report nobody is affected by as though
   * it were one would be alarming for no reason.
   */
  async getById(id: string, scope: ReadScope): Promise<MaliciousFindingDetail> {
    const rows = await this.deps.db.execute<Row<FindingRow & DetailRow & { build_only: boolean }>>(sql`
      SELECT
        mp.id, mp.ecosystem, mp.package_name, mp.summary, mp.details, mp.match_mode,
        mp.affected_versions, mp.aliases, mp.sources, mp.reference_url,
        mp.published_at, mp.modified_at, mp.withdrawn_at,
        ${onlyForBuilding(sql`cm.build_only`, sql`cm.scan_id = a.latest_scan_id`)} AS build_only,
        count(DISTINCT a.id) FILTER (WHERE cm.scan_id = a.latest_scan_id)::int AS current_projects,
        count(DISTINCT a.id)::int AS affected_projects,
        min(s.created_at) AS first_shipped_at,
        max(s.created_at) AS last_shipped_at,
        array_remove(array_agg(DISTINCT cm.version), NULL) AS observed_versions
      FROM ${maliciousHits()} cm
      JOIN malicious_package mp ON mp.id = cm.malicious_package_id
      JOIN project_instance a ON a.id = cm.instance_id
      JOIN scan s ON s.id = cm.scan_id
      WHERE mp.id = ${id} AND ${instanceInScope("a", scope)}
      GROUP BY mp.id
    `);

    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("Malicious package finding");

    const acks = await this.acknowledgementsFor([id], scope);
    const all = await this.allAcknowledgements(id, scope);

    return {
      ...toFinding(row, acks.get(id) ?? null),
      ...(await this.siblingReports(id, scope)),
      buildOnly: row.build_only === true,
      details: row.details,
      affectedVersions: row.affected_versions ?? [],
      modifiedAt: toIso(row.modified_at),
      withdrawnAt: toIso(row.withdrawn_at),
      impacts: await this.impacts(id, scope),
      acknowledgements: all,
    };
  }

  /** Per-project detail: what was affected, when, and whether it is still shipping. */
  private async impacts(
    id: string,
    scope: ReadScope,
  ): Promise<MaliciousProjectImpact[]> {
    /*
     * Locations are unioned across every build that carried the package, not taken from the
     * latest one. A package that moved between builds was in both places, and the reader is
     * about to go looking for it - the union is what they need, and the alternative (reading
     * only the newest scan's row) would hide a second install directory precisely when a
     * partially-completed cleanup makes it most dangerous to miss.
     *
     * `unnest` of a NULL array yields no rows, so a project whose components carry no
     * paths simply does not appear in the CTE and comes back NULL through the LEFT JOIN. That
     * is the "no location recorded" case, and it stays distinguishable from an empty list.
     */
    const rows = await this.deps.db.execute<Row<ImpactRow>>(sql`
      WITH hit AS (
        SELECT cm.scan_id, cm.instance_id, cm.paths, cm.layer_id, cm.pulled_in_by, cm.in_image, cm.source_paths, cm.build_only,
               cm.version, cm.ecosystem, cm.kind, s.created_at, a.latest_scan_id
        FROM ${maliciousHits()} cm
        JOIN project_instance a ON a.id = cm.instance_id
        JOIN scan s ON s.id = cm.scan_id
        WHERE cm.malicious_package_id = ${id} AND ${instanceInScope("a", scope)}
      ),
      located AS (
        SELECT h.instance_id,
               (array_agg(DISTINCT p ORDER BY p))[1:${sql.raw(String(COMPONENT_LOCATION_PATH_CAP))}] AS paths,
               count(DISTINCT p)::int AS path_count
        FROM hit h, unnest(h.paths) AS p
        GROUP BY h.instance_id
      ),
      /*
        The same shape again for dependants, and a separate CTE rather than a second aggregate
        inside located. The two lists are independently absent: an image scan records paths for
        its npm packages and no edges at all, while an OS package is the reverse. Folding them
        together would make a project drop out of both the moment it had neither, because
        unnest over an empty array produces no rows -- so a package with a dependant but no
        recorded path would silently lose the dependant as well.

        No backticks anywhere in here: this is inside a sql template literal, where one ends
        the string and surfaces as a TS1005 pointing at a line that looks fine.
      */
      depended AS (
        SELECT h.instance_id,
               (array_agg(DISTINCT d ORDER BY d))[1:${sql.raw(String(COMPONENT_DEPENDANT_CAP))}] AS pulled_in_by,
               count(DISTINCT d)::int AS pulled_in_by_count
        FROM hit h, unnest(h.pulled_in_by) AS d
        GROUP BY h.instance_id
      )
      SELECT
        a.id AS instance_id, a.project_id, a.name AS project_name, a.status AS project_status,
        bool_or(h.scan_id = a.latest_scan_id) AS in_current_build,
        array_remove(array_agg(DISTINCT h.version), NULL) AS versions,
        count(DISTINCT h.scan_id)::int AS builds,
        min(h.created_at) AS first_seen_at,
        max(h.created_at) AS last_seen_at,
        (array_agg(h.scan_id ORDER BY h.created_at DESC))[1] AS last_scan_id,
        (array_agg(h.ecosystem ORDER BY h.created_at DESC))[1] AS ecosystem,
        (array_agg(h.kind ORDER BY h.created_at DESC))[1] AS kind,
        (array_remove(array_agg(h.layer_id ORDER BY h.created_at DESC), NULL))[1] AS layer_id,
        max(l.paths) AS paths,
        max(l.path_count)::int AS path_count,
        max(d.pulled_in_by) AS pulled_in_by,
        max(d.pulled_in_by_count)::int AS pulled_in_by_count,
        bool_or(h.in_image) AS in_image,
        ${onlyForBuilding(sql`h.build_only`, sql`h.scan_id = a.latest_scan_id`)} AS build_only,
        (SELECT array_agg(DISTINCT p ORDER BY p) FROM hit x, unnest(x.source_paths) AS p WHERE x.instance_id = a.id) AS source_paths,
        (NOT bool_or(h.scan_id = a.latest_scan_id) AND EXISTS (
          SELECT 1 FROM hit x WHERE x.instance_id = a.id AND NOT x.build_only
             AND ${notCheckedSince({ paths: sql`x.source_paths`, instanceId: sql`a.id`, scanId: sql`x.scan_id`, createdAt: sql`x.created_at` })})
          -- Gone from the product; whether the lock file still lists it for building is not known either.
          OR NOT bool_or(h.scan_id = a.latest_scan_id) AND bool_and(h.build_only) AND NOT EXISTS (
            SELECT 1 FROM scan_build_packages sb WHERE sb.scan_id = a.latest_scan_id AND sb.state = 'read')
            AND NOT EXISTS (SELECT 1 FROM scan_source ns WHERE ns.scan_id = a.latest_scan_id AND ns.state = 'no_front_end')) AS source_not_checked
      FROM hit h
      JOIN project_instance a ON a.id = h.instance_id
      LEFT JOIN located l ON l.instance_id = h.instance_id
      LEFT JOIN depended d ON d.instance_id = h.instance_id
      GROUP BY a.id, a.name, a.status
      -- Still-shipping projects first; they are the ones with work to do today.
      ORDER BY bool_or(h.scan_id = a.latest_scan_id) DESC, lower(a.name)
    `);

    const perApp = await this.acknowledgementsByProject(id, scope);

    return rowsOf(rows).map((row) => ({
      instanceId: row.instance_id,
      projectName: row.project_name,
      projectStatus: row.project_status,
      inCurrentBuild: row.in_current_build === true,
      buildOnly: row.build_only === true,
      sourceNotChecked: row.source_not_checked === true,
      versions: row.versions ?? [],
      builds: Number(row.builds),
      firstSeenAt: toIso(row.first_seen_at)!,
      lastSeenAt: toIso(row.last_seen_at)!,
      lastScanId: row.last_scan_id,
      location: toComponentLocation(row),
      acknowledgement: perApp.get(row.project_id) ?? perApp.get(GLOBAL_ACK) ?? null,
    }));
  }

  /**
   * The single acknowledgement to show against each report in a list.
   *
   * An estate-wide acknowledgement wins over a per-project one, because in a list the row
   * describes the whole report rather than any one project.
   */
  private async acknowledgementsFor(ids: string[], scope: ReadScope): Promise<Map<string, MaliciousAckSummary>> {
    if (ids.length === 0) return new Map();
    const rows = await this.deps.db.execute<Row<AckRow>>(sql`
      SELECT DISTINCT ON (ack.malicious_package_id)
        ack.id, ack.malicious_package_id, ack.project_id, ack.state, ack.note,
        ack.acknowledged_by_email, ack.created_at, p.name AS project_name
      FROM malicious_acknowledgement ack
      LEFT JOIN project p ON p.id = ack.project_id
      WHERE ack.malicious_package_id = ANY(${sql.param(ids)}::text[]) AND ${noteInScope(scope)}
      ORDER BY ack.malicious_package_id, (ack.project_id IS NULL) DESC, ack.created_at DESC
    `);
    return new Map(rowsOf(rows).map((row) => [row.malicious_package_id, toAck(row)]));
  }

  private async allAcknowledgements(id: string, scope: ReadScope): Promise<MaliciousAckSummary[]> {
    const rows = await this.deps.db.execute<Row<AckRow>>(sql`
      SELECT ack.id, ack.malicious_package_id, ack.project_id, ack.state, ack.note,
             ack.acknowledged_by_email, ack.created_at, p.name AS project_name
      FROM malicious_acknowledgement ack
      LEFT JOIN project p ON p.id = ack.project_id
      WHERE ack.malicious_package_id = ${id} AND ${noteInScope(scope)}
      ORDER BY (ack.project_id IS NULL) DESC, lower(p.name) NULLS FIRST
    `);
    return rowsOf(rows).map(toAck);
  }

  private async acknowledgementsByProject(id: string, scope: ReadScope): Promise<Map<string, MaliciousAckSummary>> {
    const map = new Map<string, MaliciousAckSummary>();
    for (const ack of await this.allAcknowledgements(id, scope)) {
      map.set(ack.projectId ?? GLOBAL_ACK, ack);
    }
    return map;
  }
}

/** A note for every project, or for one this person may see: it carries the project's name. */
const noteInScope = (scope: ReadScope): SQL => sql`(ack.project_id IS NULL OR EXISTS (
  SELECT 1 FROM project_instance na WHERE na.project_id = ack.project_id AND ${instanceInScope("na", scope)}))`;

/** Sentinel key for the acknowledgement covering every project, which has no project id. */
const GLOBAL_ACK = "\u0000global";

interface FindingRow {
  id: string;
  ecosystem: string;
  package_name: string;
  summary: string | null;
  match_mode: MaliciousMatchMode;
  aliases: string[] | null;
  sources: string[] | null;
  reference_url: string | null;
  published_at: Date | string | null;
  current_projects: number;
  affected_projects: number;
  first_shipped_at: Date | string | null;
  last_shipped_at: Date | string | null;
  observed_versions: string[] | null;
  total?: number | string;
}

interface DetailRow {
  details: string | null;
  affected_versions: string[] | null;
  modified_at: Date | string | null;
  withdrawn_at: Date | string | null;
}

interface ImpactRow {
  instance_id: string;
  project_id: string;
  project_name: string;
  project_status: string;
  in_current_build: boolean;
  versions: string[] | null;
  builds: number;
  first_seen_at: Date | string;
  last_seen_at: Date | string;
  last_scan_id: string;
  ecosystem: string;
  kind: string | null;
  paths: string[] | null;
  path_count: number | null;
  layer_id: string | null;
  pulled_in_by: string[] | null;
  pulled_in_by_count: number | null;
  in_image: boolean;
  source_paths: string[] | null;
  source_not_checked: boolean;
  build_only: boolean;
}

interface AckRow {
  id: string;
  malicious_package_id: string;
  project_id: string | null;
  project_name: string | null;
  state: string;
  note: string;
  acknowledged_by_email: string | null;
  created_at: Date | string;
}

function toAck(row: AckRow): MaliciousAckSummary {
  return {
    id: row.id,
    state: row.state as MaliciousAckSummary["state"],
    note: row.note,
    projectId: row.project_id,
    projectName: row.project_name,
    acknowledgedByEmail: row.acknowledged_by_email,
    createdAt: toIso(row.created_at)!,
  };
}

function toFinding(row: FindingRow, ack: MaliciousAckSummary | null): Omit<MaliciousFinding, "reports" | "foundBy" | "buildOnly"> {
  return {
    id: row.id,
    ecosystem: row.ecosystem,
    packageName: row.package_name,
    summary: row.summary,
    matchMode: row.match_mode,
    observedVersions: (row.observed_versions ?? []).slice().sort(),
    aliases: row.aliases ?? [],
    sources: row.sources ?? [],
    reporterCount: (row.sources ?? []).length,
    // Derived here rather than read from a column, so it needs no migration and cannot go
    // stale when a feed refresh adds a reporter to a report that previously had one.
    corroboration: corroborationOf(row.sources),
    referenceUrl: row.reference_url,
    publishedAt: toIso(row.published_at),
    currentProjects: Number(row.current_projects),
    affectedProjects: Number(row.affected_projects),
    firstShippedAt: toIso(row.first_shipped_at),
    lastShippedAt: toIso(row.last_shipped_at),
    acknowledgement: ack,
  };
}
