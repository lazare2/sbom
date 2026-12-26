import { sql, type SQL } from "drizzle-orm";
import type {
  PackageAdvisoryCounts,
  PackageProjectEntry,
  PackageDetail,
  PackageDetailQuery,
  PackageSearchQuery,
  PackageSearchResult,
  PackageSearchRow,
  PackageVersionEntry,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { offsetOf, paginate, totalFromRows } from "../../lib/pagination.js";
import { direction, orderBy } from "../../lib/sorting.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import { notCheckedSince } from "../source/compare.js";
import { seenIn } from "../ingestion/location-row.js";
import { instanceInAnyScope, type ReadScope } from "../environments/environment.service.js";
import { highestSeverity, NOT_SUPPRESSED, shownAdvisoryId } from "../vulnerabilities/scope.js";
import type { PackageAdvisoryRef, PackageSeenIn } from "@sbom/shared";
import { ofBuilds } from "../repositories/packages/only.js";

/**
 * Upper bound on distinct package versions one search considers.
 *
 * The same cap, for the same reason, as the per-project search: a two-letter substring
 * can match a large slice of the catalogue, and everything after the first stage joins the
 * largest table in the schema. Exceeding it is reported, never silently trimmed.
 */
const MATCH_CAP = 2000;

/**
 * Package-first search: which packages match, and where each one is used.
 *
 * The per-project search answers "list every project and package pair", which is
 * the right shape for an export and the wrong one for reading - a search for `log4` lists
 * projects first and makes the reader assemble the package picture themselves. This
 * service collapses that into one row per package (name within an ecosystem, per estate)
 * and a drill-down per package.
 *
 * ## Identity
 *
 * A package is `lower(name)` within an ecosystem, matching the dashboard's group-by-name
 * mode and the fragmentation report, so `React` and `react` are one package.
 *
 * ## Current and dropped, at package level
 *
 * A project *currently uses* a package when its latest build ships any version of it.
 * It *dropped* the package when an earlier build shipped it and the latest ships no version
 * at all. An upgrade from 1.0 to 1.1 is therefore neither - it is still current use, which
 * is what a reader asking "who ships log4j" means. (The per-project search counts the
 * 1.0 pair as historical; that is correct for a pair and wrong for a package.)
 *
 * ## Vulnerabilities
 *
 * A secondary column, counted over current builds only - a version a project dropped is
 * not exposure - and excluding accepted risks with the same predicate every other count uses.
 * Distinct advisories, not findings: a CVE affecting forty projects is one advisory, and
 * how many projects it reaches is its own column.
 */
export class PackageSearchService {
  constructor(private readonly deps: { db: Database }) {}

  async search(
    query: PackageSearchQuery,
    scopes: ReadScope[],
    vulnScanningEnabled: boolean,
  ): Promise<PackageSearchResult> {
    const conditions: SQL[] = [
      query.match === "exact"
        ? sql`lower(c.name) = lower(${query.name})`
        : sql`c.name ILIKE ${"%" + escapeLike(query.name) + "%"}`,
    ];
    if (query.version) conditions.push(sql`c.version = ${query.version}`);
    if (query.ecosystem) conditions.push(sql`c.ecosystem = ${query.ecosystem}`);

    const rows = await this.deps.db.execute<Row<SearchRow>>(
      packageRowsSql({
        matched: sql`
          SELECT 0 AS grp, c.id, c.name, c.version, c.ecosystem, c.kind, c.vuln_scanned_at
          FROM component c
          WHERE ${sql.join(conditions, sql` AND `)} AND ${ofBuilds(sql`c.id`)}
          ORDER BY lower(c.name) ASC, c.version ASC NULLS LAST
          LIMIT ${MATCH_CAP + 1}`,
        scopes,
        scope: query.scope,
        includeInactive: query.includeInactive,
        vulnScanningEnabled,
        tail: sql`${packageOrderBy(query.sortBy, query.sortDir)}
          LIMIT ${query.pageSize} OFFSET ${offsetOf(query)}`,
      }),
    );

    const result = rowsOf(rows);
    const matched = result[0] ? Number(result[0].matched_components) : 0;
    return {
      ...paginate(result.map((r) => toPackageRow(r, vulnScanningEnabled)), totalFromRows(result), query),
      truncated: matched > MATCH_CAP,
      vulnScanningEnabled,
    };
  }

  /**
   * One package in one estate: its versions, and every project that uses or used it.
   *
   * Two queries rather than one: the usage rows and the findings rows have different grains,
   * and folding them together in SQL would multiply each usage row by its advisory count. The
   * assembly is a pure function below, which is where the counting rules are tested.
   */
  async detail(
    query: PackageDetailQuery,
    scope: ReadScope,
    vulnScanningEnabled: boolean,
  ): Promise<PackageDetail> {
    const statusCondition = query.includeInactive ? sql`` : sql`AND a.status <> 'inactive'`;
    const base = sql`
      matched AS (
        SELECT id, name, version, vuln_scanned_at
        FROM component
        WHERE lower(name) = lower(${query.name}) AND ecosystem = ${query.ecosystem} AND ${ofBuilds(sql`component.id`)}
      ),
      usage AS (
        SELECT DISTINCT ON (sc.component_id, sc.instance_id)
               sc.component_id, sc.instance_id,
               sc.scan_id AS last_seen_scan_id, sc.created_at AS last_seen_at, sc.in_image, sc.source_paths
        FROM scan_component sc
        WHERE sc.component_id IN (SELECT id FROM matched)
        ORDER BY sc.component_id, sc.instance_id, sc.created_at DESC, sc.scan_id DESC
      ),
      pairs AS (
        SELECT m.id AS component_id, m.name, m.version, (m.vuln_scanned_at IS NOT NULL) AS assessed,
               a.id AS instance_id, a.name AS project_name, a.status AS project_status,
               (u.last_seen_scan_id = a.latest_scan_id) AS in_latest,
               u.last_seen_scan_id, u.last_seen_at, s.build_number, u.in_image, u.source_paths,
               (NOT coalesce(u.last_seen_scan_id = a.latest_scan_id, false)
          AND ${notCheckedSince({ paths: sql`u.source_paths`, instanceId: sql`a.id`, scanId: sql`u.last_seen_scan_id`, createdAt: sql`u.last_seen_at` })}) AS source_not_checked,
               -- The project's squads and tribes, the same rule as the Projects list.
               COALESCE((SELECT array_agg(ts.name ORDER BY lower(ts.name)) FROM squad_project tsp JOIN squad ts ON ts.id = tsp.squad_id
                          WHERE tsp.project_id = a.project_id), ARRAY[]::text[]) AS squads,
               COALESCE((SELECT array_agg(tt.name ORDER BY lower(tt.name)) FROM tribe_project ttp JOIN tribe tt ON tt.id = ttp.tribe_id
                          WHERE ttp.project_id = a.project_id), ARRAY[]::text[]) AS tribes
        FROM usage u
        JOIN matched m     ON m.id = u.component_id
        JOIN project_instance a ON a.id = u.instance_id
        JOIN scan s        ON s.id = u.last_seen_scan_id
        WHERE ${instanceInAnyScope("a", [scope])} ${statusCondition}
      )`;

    const pairRows = rowsOf(
      await this.deps.db.execute<Row<DetailPairRow>>(sql`WITH ${base} SELECT * FROM pairs`),
    );

    const findingRows = vulnScanningEnabled && pairRows.some((p) => p.in_latest)
      ? rowsOf(
          await this.deps.db.execute<Row<DetailFindingRow>>(sql`
            WITH ${base}
            SELECT p.instance_id, p.version, v.id AS vulnerability_id, cv.severity,
                   v.known_exploited, ${shownAdvisoryId(sql`v.id`, sql`v.aliases`)} AS display_id
            FROM pairs p
            JOIN component c ON c.id = p.component_id
            JOIN project_instance a ON a.id = p.instance_id
            JOIN component_vulnerability cv ON cv.component_id = p.component_id
            JOIN vulnerability v ON v.id = cv.vulnerability_id
            WHERE p.in_latest AND ${NOT_SUPPRESSED}
          `),
        )
      : [];

    const name = pairRows[0]?.name ?? query.name;
    return {
      name,
      ecosystem: query.ecosystem,
      environmentId: scope.id,
      environmentName: scope.name,
      vulnScanningEnabled,
      ...assemblePackageDetail(
        pairRows.map((p) => ({
          componentId: String(p.component_id),
          version: p.version,
          assessed: p.assessed === true,
          instanceId: p.instance_id,
          projectName: p.project_name,
          projectStatus: p.project_status,
          inLatest: p.in_latest === true,
          lastSeenScanId: p.last_seen_scan_id,
          lastSeenAt: toIso(p.last_seen_at) ?? "",
          lastSeenBuildNumber: p.build_number,
          seenIn: seenIn(p),
          sourceNotChecked: p.source_not_checked === true,
          squads: p.squads ?? [],
          tribes: p.tribes ?? [],
        })),
        findingRows.map((f) => ({
          instanceId: f.instance_id,
          version: f.version,
          vulnerabilityId: f.vulnerability_id,
          displayId: f.display_id,
          severity: f.severity,
          knownExploited: f.known_exploited === true,
        })),
        vulnScanningEnabled,
      ),
    };
  }
}

/**
 * The package rows query, shared by the one-package search and the list search.
 *
 * `matched` selects the components to report on, with a `grp` column: 0 for the one-package
 * search, the list line for the list search, so one package asked on two lines is counted
 * once per line. Everything after it is grouped by `grp` as well, which is what lets the list
 * search answer every line in one query with exactly the one-package search's counting rules.
 */
export function packageRowsSql(args: {
  matched: SQL;
  scopes: readonly ReadScope[];
  scope: "current" | "historical" | "all";
  includeInactive: boolean;
  vulnScanningEnabled: boolean;
  /** ORDER BY and LIMIT. */
  tail: SQL;
}): SQL {
  const statusCondition = args.includeInactive ? sql`` : sql`AND a.status <> 'inactive'`;
  const scopeCondition =
    args.scope === "current"
      ? sql`WHERE pkg.current_apps > 0`
      : args.scope === "historical"
        ? sql`WHERE pkg.historical_apps > 0`
        : sql``;

  return sql`
    WITH matched AS (${args.matched}),
    usage AS (
      SELECT DISTINCT ON (sc.component_id, sc.instance_id)
             sc.component_id, sc.instance_id, sc.scan_id AS last_seen_scan_id
      FROM scan_component sc
      WHERE sc.component_id IN (SELECT id FROM matched)
      ORDER BY sc.component_id, sc.instance_id, sc.created_at DESC, sc.scan_id DESC
    ),
    pairs AS (
      SELECT m.grp, a.environment_id, lower(m.name) AS name_key, m.ecosystem,
             m.id AS component_id, m.name, m.version, m.kind, m.vuln_scanned_at,
             a.id AS instance_id,
             (u.last_seen_scan_id = a.latest_scan_id) AS in_latest
      FROM usage u
      JOIN matched m     ON m.id = u.component_id
      JOIN project_instance a ON a.id = u.instance_id
      WHERE ${instanceInAnyScope("a", args.scopes)} ${statusCondition}
    ),
    app_pkg AS (
      SELECT grp, environment_id, name_key, ecosystem, instance_id, bool_or(in_latest) AS current
      FROM pairs
      GROUP BY grp, environment_id, name_key, ecosystem, instance_id
    ),
    pkg AS (
      SELECT grp, environment_id, name_key, ecosystem,
             count(*) FILTER (WHERE current)::int     AS current_apps,
             count(*) FILTER (WHERE NOT current)::int AS historical_apps
      FROM app_pkg
      GROUP BY grp, environment_id, name_key, ecosystem
    ),
    pkg_versions AS (
      SELECT grp, environment_id, name_key, ecosystem,
             min(name) AS name,
             -- os and runtime sort after library, so a package Syft classified as the
             -- distribution or an interpreter anywhere is labelled that way.
             max(kind) AS kind,
             count(DISTINCT coalesce(version, '')) FILTER (WHERE in_latest)::int AS versions_in_use,
             count(DISTINCT coalesce(version, ''))::int AS versions_ever,
             -- Every version in use: the row's popup lists them all.
             array_agg(DISTINCT version ORDER BY version)
                FILTER (WHERE in_latest AND version IS NOT NULL) AS version_sample,
             count(DISTINCT coalesce(version, ''))
               FILTER (WHERE in_latest AND vuln_scanned_at IS NULL)::int AS unassessed_versions,
             coalesce(bool_or(in_latest AND vuln_scanned_at IS NOT NULL), false) AS assessed
      FROM pairs
      GROUP BY grp, environment_id, name_key, ecosystem
    ),
    ${vulnCte(args.vulnScanningEnabled)}
    SELECT
      pkg.grp, pkg.environment_id, e.name AS environment_name,
      pv.name, pkg.ecosystem, pv.kind,
      pkg.current_apps, pkg.historical_apps,
      pv.versions_in_use, pv.versions_ever, pv.version_sample,
      pv.unassessed_versions, pv.assessed,
      coalesce(vu.advisories, 0)::int AS advisories,
      coalesce(vu.critical, 0)::int   AS critical,
      coalesce(vu.high, 0)::int       AS high,
      coalesce(vu.medium, 0)::int     AS medium,
      coalesce(vu.low, 0)::int        AS low,
      coalesce(vu.kev, 0)::int        AS kev,
      coalesce(vu.vulnerable_apps, 0)::int AS vulnerable_apps,
      vu.vulnerable_app_list, vu.advisory_list,
      count(*) OVER () AS total,
      (SELECT count(*) FROM matched) AS matched_components
    FROM pkg
    JOIN pkg_versions pv
      ON pv.grp = pkg.grp AND pv.environment_id = pkg.environment_id AND pv.name_key = pkg.name_key
     AND pv.ecosystem = pkg.ecosystem
    JOIN environment e ON e.id = pkg.environment_id
    LEFT JOIN vuln vu
      ON vu.grp = pkg.grp AND vu.environment_id = pkg.environment_id AND vu.name_key = pkg.name_key
     AND vu.ecosystem = pkg.ecosystem
    ${scopeCondition}
    ${args.tail}
  `;
}

/** The findings CTE, or an empty stand-in when scanning is off so the outer query is unchanged. */
function vulnCte(enabled: boolean): SQL {
  if (!enabled) {
    return sql`vuln AS (
      SELECT 0 AS grp, NULL::uuid AS environment_id, NULL::text AS name_key, NULL::text AS ecosystem,
             0 AS advisories, 0 AS critical, 0 AS high, 0 AS medium, 0 AS low, 0 AS kev, 0 AS vulnerable_apps,
             NULL::text[] AS vulnerable_app_list, NULL::jsonb AS advisory_list
      WHERE FALSE
    )`;
  }
  /*
    Joined back to component and project under the aliases NOT_SUPPRESSED expects, so the
    accepted-risk rule here is the one every other count applies, not a hand-written copy.
  */
  return sql`findings AS (
      SELECT p.grp, p.environment_id, p.name_key, p.ecosystem, p.instance_id, a.name AS project_name,
             v.id AS vulnerability_id, v.known_exploited,
             ${highestSeverity(sql`cv.severity`, sql`OVER (PARTITION BY p.grp, p.environment_id, p.name_key, p.ecosystem, v.id)`)} AS severity,
             ${shownAdvisoryId(sql`v.id`, sql`v.aliases`)} AS display_id
      FROM pairs p
      JOIN component c   ON c.id = p.component_id
      JOIN project_instance a ON a.id = p.instance_id
      JOIN component_vulnerability cv ON cv.component_id = p.component_id
      JOIN vulnerability v ON v.id = cv.vulnerability_id
      WHERE p.in_latest AND ${NOT_SUPPRESSED}
    ),
    vuln AS (
      SELECT grp, environment_id, name_key, ecosystem,
             count(DISTINCT vulnerability_id)::int AS advisories,
             count(DISTINCT vulnerability_id) FILTER (WHERE severity = 'critical')::int AS critical,
             count(DISTINCT vulnerability_id) FILTER (WHERE severity = 'high')::int AS high,
             count(DISTINCT vulnerability_id) FILTER (WHERE severity = 'medium')::int AS medium,
             count(DISTINCT vulnerability_id) FILTER (WHERE severity = 'low')::int AS low,
             count(DISTINCT vulnerability_id) FILTER (WHERE known_exploited)::int AS kev,
             count(DISTINCT instance_id)::int AS vulnerable_apps,
             array_agg(DISTINCT project_name ORDER BY project_name) AS vulnerable_app_list,
             jsonb_agg(DISTINCT jsonb_build_object('id', vulnerability_id, 'display', display_id,
                                                   'severity', severity, 'kev', known_exploited)) AS advisory_list
      FROM findings
      GROUP BY grp, environment_id, name_key, ecosystem
    )`;
}

/**
 * `%` and `_` typed into the box are literal characters in a package name, not wildcards.
 * Without this, searching `my_pkg` also matched `myXpkg`.
 */
function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

/**
 * Sort clause. The tiebreaker is the grouping key itself - unique per row - so equal counts
 * cannot swap places across page boundaries.
 */
export function packageOrderBy(sortBy: PackageSearchQuery["sortBy"], dir: PackageSearchQuery["sortDir"]): SQL {
  const d = direction(dir);
  const unique = sql`lower(pv.name), pkg.ecosystem, pkg.environment_id`;
  const byName = sql`lower(pv.name) ASC`;
  switch (sortBy) {
    case "name":
      return orderBy([sql`lower(pv.name) ${d}`], unique);
    case "ecosystem":
      return orderBy([sql`pkg.ecosystem ${d}`, byName], unique);
    case "environment":
      return orderBy([sql`lower(e.name) ${d}`, byName], unique);
    case "historicalProjects":
      return orderBy([sql`pkg.historical_apps ${d}`, byName], unique);
    case "versionsInUse":
      return orderBy([sql`pv.versions_in_use ${d}`, byName], unique);
    case "advisories":
      return orderBy([sql`coalesce(vu.advisories, 0) ${d}`, byName], unique);
    case "critical":
      return orderBy([sql`coalesce(vu.critical, 0) ${d}`, sql`coalesce(vu.high, 0) ${d}`, byName], unique);
    case "vulnerableProjects":
      return orderBy([sql`coalesce(vu.vulnerable_apps, 0) ${d}`, byName], unique);
    case "currentProjects":
    default:
      return orderBy([sql`pkg.current_apps ${d}`, sql`pkg.historical_apps ${d}`, byName], unique);
  }
}

export function toPackageRow(r: SearchRow, vulnScanningEnabled: boolean): PackageSearchRow {
  return {
    environmentId: r.environment_id,
    environmentName: r.environment_name,
    name: r.name,
    ecosystem: r.ecosystem,
    kind: r.kind,
    currentProjects: Number(r.current_apps),
    historicalProjects: Number(r.historical_apps),
    versionsInUse: Number(r.versions_in_use),
    versionsEver: Number(r.versions_ever),
    versionSample: Array.isArray(r.version_sample)
      ? r.version_sample.filter((v): v is string => typeof v === "string")
      : [],
    vulnerabilities: vulnScanningEnabled
      ? {
          assessed: r.assessed === true,
          unassessedVersions: Number(r.unassessed_versions),
          advisories: Number(r.advisories),
          critical: Number(r.critical),
          high: Number(r.high),
          medium: Number(r.medium),
          low: Number(r.low),
          knownExploited: Number(r.kev),
          vulnerableProjects: Number(r.vulnerable_apps),
          // Whole: the row's popup lists every vulnerable project (a package can be in 80 of them).
          vulnerableProjectList: r.vulnerable_app_list ?? [],
          advisoryList: advisoryListOf(r.advisory_list),
        }
      : null,
  };
}

// ---------------------------------------------------------------------------
// Detail assembly - pure, so the counting rules are testable without a database
// ---------------------------------------------------------------------------

export interface DetailPair {
  componentId: string;
  version: string | null;
  assessed: boolean;
  instanceId: string;
  projectName: string;
  projectStatus: PackageProjectEntry["projectStatus"];
  /** This component is in the project's latest build. */
  inLatest: boolean;
  lastSeenScanId: string;
  lastSeenAt: string;
  lastSeenBuildNumber: string | null;
  /** Absent in older callers: the image, checked. */
  seenIn?: PackageSeenIn;
  sourceNotChecked?: boolean;
  /** The project's squads and tribes. Absent in older callers: none. */
  squads?: string[];
  tribes?: string[];
}

export interface DetailFinding {
  instanceId: string;
  version: string | null;
  vulnerabilityId: string;
  /** See `shownAdvisoryId`. */
  displayId: string;
  severity: string;
  knownExploited: boolean;
}

const versionKey = (v: string | null) => v ?? "\u0000";

function countAdvisories(findings: DetailFinding[]): PackageAdvisoryCounts {
  // Versions of a package can differ in severity for one advisory: it counts once, at the highest.
  const severity = new Map<string, string>();
  const kev = new Set<string>();
  for (const f of findings) {
    const known = severity.get(f.vulnerabilityId);
    if (known === undefined || (SEVERITY_RANK[f.severity] ?? 9) < (SEVERITY_RANK[known] ?? 9)) severity.set(f.vulnerabilityId, f.severity);
    if (f.knownExploited) kev.add(f.vulnerabilityId);
  }
  const count = (wanted: string) => [...severity.values()].filter((s) => s === wanted).length;
  return {
    advisories: severity.size,
    critical: count("critical"),
    high: count("high"),
    medium: count("medium"),
    low: count("low"),
    knownExploited: kev.size,
  };
}

/** Newest version first, comparing digit runs numerically so 1.10 sorts above 1.9. */
export function compareVersionsDesc(a: string | null, b: string | null): number {
  if (a === b) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return b.localeCompare(a, undefined, { numeric: true, sensitivity: "base" });
}

/**
 * Folds usage and findings into the version table and the project table.
 *
 * Rules, each one a decision a reader would otherwise have to guess at:
 *  - A project is `current` when its latest build ships any version of the package; its
 *    versions are then every version in that build. Otherwise it dropped the package, and its
 *    versions are the ones in the last build that shipped it.
 *  - A version's `historicalProjects` are projects that shipped that version and no
 *    longer do - including ones that upgraded to another version. That is what "fully
 *    removed" means at version level, and why it differs from the package-level count.
 *  - Advisory counts are distinct advisories over current use only, and null rather than zero
 *    when nothing was matched yet or scanning is off.
 */
export function assemblePackageDetail(
  pairs: DetailPair[],
  findings: DetailFinding[],
  vulnScanningEnabled: boolean,
): { versions: PackageVersionEntry[]; projects: PackageProjectEntry[] } {
  // --- projects -------------------------------------------------------
  const byApp = new Map<string, DetailPair[]>();
  for (const p of pairs) {
    const list = byApp.get(p.instanceId) ?? [];
    list.push(p);
    byApp.set(p.instanceId, list);
  }

  const findingsByApp = new Map<string, DetailFinding[]>();
  for (const f of findings) {
    const list = findingsByApp.get(f.instanceId) ?? [];
    list.push(f);
    findingsByApp.set(f.instanceId, list);
  }

  const projects: PackageProjectEntry[] = [];
  for (const appPairs of byApp.values()) {
    const first = appPairs[0]!;
    const current = appPairs.filter((p) => p.inLatest);
    let shown: DetailPair[];
    if (current.length > 0) {
      shown = current;
    } else {
      // The last build that shipped it, and every version that build carried.
      const newest = appPairs.reduce((a, b) => (b.lastSeenAt > a.lastSeenAt ? b : a));
      shown = appPairs.filter((p) => p.lastSeenScanId === newest.lastSeenScanId);
    }
    const lead = shown[0]!;
    const counted = vulnScanningEnabled && current.length > 0 && current.some((p) => p.assessed);
    const appFindings = counted ? (findingsByApp.get(first.instanceId) ?? []) : [];
    projects.push({
      instanceId: first.instanceId,
      projectName: first.projectName,
      projectStatus: first.projectStatus,
      squads: first.squads ?? [],
      tribes: first.tribes ?? [],
      usage: current.length > 0 ? "current" : "historical",
      seenIn: shown.every((p) => p.seenIn === "source") ? "source" : shown.every((p) => (p.seenIn ?? "image") === "image") ? "image" : "both",
      sourceNotChecked: current.length === 0 && shown.some((p) => p.sourceNotChecked === true),
      versions: [...new Set(shown.map((p) => p.version))].sort(compareVersionsDesc),
      lastSeenScanId: lead.lastSeenScanId,
      lastSeenAt: lead.lastSeenAt,
      lastSeenBuildNumber: lead.lastSeenBuildNumber,
      vulnerabilities: counted ? countAdvisories(appFindings) : null,
      advisoryList: advisoryListOf(
        appFindings.map((f) => ({ id: f.vulnerabilityId, display: f.displayId, severity: f.severity, kev: f.knownExploited })),
      ),
    });
  }
  projects.sort((a, b) =>
    a.usage !== b.usage
      ? a.usage === "current" ? -1 : 1
      : a.projectName.localeCompare(b.projectName, undefined, { sensitivity: "base" }),
  );

  // --- versions -----------------------------------------------------------
  const byVersion = new Map<string, DetailPair[]>();
  for (const p of pairs) {
    const key = versionKey(p.version);
    const list = byVersion.get(key) ?? [];
    list.push(p);
    byVersion.set(key, list);
  }
  const findingsByVersion = new Map<string, DetailFinding[]>();
  for (const f of findings) {
    const key = versionKey(f.version);
    const list = findingsByVersion.get(key) ?? [];
    list.push(f);
    findingsByVersion.set(key, list);
  }

  const versions: PackageVersionEntry[] = [];
  for (const [key, versionPairs] of byVersion) {
    const currentApps = new Set(versionPairs.filter((p) => p.inLatest).map((p) => p.instanceId));
    const everApps = new Set(versionPairs.map((p) => p.instanceId));
    const assessed = versionPairs.some((p) => p.inLatest && p.assessed);
    versions.push({
      version: versionPairs[0]!.version,
      currentProjects: currentApps.size,
      historicalProjects: [...everApps].filter((id) => !currentApps.has(id)).length,
      assessed,
      vulnerabilities:
        vulnScanningEnabled && currentApps.size > 0 && assessed
          ? countAdvisories(findingsByVersion.get(key) ?? [])
          : null,
    });
  }
  versions.sort((a, b) => compareVersionsDesc(a.version, b.version));

  return { versions, projects };
}

export interface SearchRow {
  grp?: number | string;
  environment_id: string;
  environment_name: string;
  name: string;
  ecosystem: string;
  kind: "library" | "os" | "runtime";
  current_apps: number | string;
  historical_apps: number | string;
  versions_in_use: number | string;
  versions_ever: number | string;
  version_sample: unknown;
  unassessed_versions: number | string;
  assessed: boolean;
  advisories: number | string;
  critical: number | string;
  high: number | string;
  medium: number | string;
  low: number | string;
  kev: number | string;
  vulnerable_apps: number | string;
  vulnerable_app_list: string[] | null;
  advisory_list: Array<{ id: string; display: string; severity: string; kev: boolean }> | null;
  total?: number | string;
  matched_components: number | string;
}

interface DetailPairRow {
  component_id: number | string;
  name: string;
  version: string | null;
  assessed: boolean;
  instance_id: string;
  project_name: string;
  project_status: PackageProjectEntry["projectStatus"];
  in_latest: boolean;
  last_seen_scan_id: string;
  last_seen_at: Date | string;
  build_number: string | null;
  in_image: boolean;
  source_paths: string[] | null;
  source_not_checked: boolean;
  squads: string[] | null;
  tribes: string[] | null;
}

interface DetailFindingRow {
  instance_id: string;
  version: string | null;
  vulnerability_id: string;
  severity: string;
  known_exploited: boolean;
  display_id: string;
}

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** One entry per advisory, most severe first, then known-exploited, then by id. All of them: the popup lists each one. */
function advisoryListOf(raw: SearchRow["advisory_list"]): PackageAdvisoryRef[] {
  const seen = new Map<string, PackageAdvisoryRef>();
  // Keyed by the shown id: scanner advisories naming the same CVE are one entry, the most severe.
  for (const a of raw ?? []) {
    const prev = seen.get(a.display);
    const next = { id: a.id, display: a.display, severity: a.severity, knownExploited: a.kev === true };
    if (!prev || (SEVERITY_RANK[a.severity] ?? 9) < (SEVERITY_RANK[prev.severity] ?? 9)) {
      seen.set(a.display, { ...next, knownExploited: next.knownExploited || prev?.knownExploited === true });
    } else if (next.knownExploited) prev.knownExploited = true;
  }
  return [...seen.values()]
    .sort(
      (x, y) =>
        (SEVERITY_RANK[x.severity] ?? 9) - (SEVERITY_RANK[y.severity] ?? 9) ||
        Number(y.knownExploited) - Number(x.knownExploited) ||
        x.display.localeCompare(y.display),
    );
}
