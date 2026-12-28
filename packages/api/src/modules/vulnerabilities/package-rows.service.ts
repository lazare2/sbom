import { sql, type SQL } from "drizzle-orm";
import {
  distributionOf,
  EMPTY_SEVERITY_COUNTS,
  findingsQuerySchema,
  vulnSeverities,
  type Distribution,
  type FindingsQuery,
  type FindingSourceDetail,
  type FindingStep,
  type FixAnswer,
  type FixDetails,
  type FixRanges,
  type FixState,
  type FixTarget,
  type PackageRowsQuery,
  type PackageRowsReport,
  type ShowCounts,
  type VulnSeverity,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { paginate } from "../../lib/pagination.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { FixAdvisorService, WalkStart } from "./fix-advisor.js";
import { rulesOf, raise } from "./fix-target.js";
import { findingConditions } from "./finding-filters.js";
import { buildRows, findingKey, groupPackages, openOf, type BuiltRows, type PackageGroup, type RowFinding } from "./package-rows.js";
import { isMalwareFinding, notAccepted, SCOPE_GROUP_EXPR, undecidedFix } from "./scope.js";

type Filters = Pick<FindingsQuery, "show"> & Parameters<typeof findingConditions>[0] & { includeSuppressed: boolean };

/** What a list of findings needs from the rows: which findings to show, and the step of each. */
export interface FindingSelection {
  /** Null when the filters above the table and `?row=` leave nothing out. */
  only: Array<{ componentId: number; vulnerabilityId: string }> | null;
  steps: ReadonlyMap<string, FindingStep>;
  shows: { app: ShowCounts; os: ShowCounts };
}

/** What to do about each finding and package of a build, for the action plan and the recommendations. */
export interface BuildSteps {
  groups: PackageGroup[];
  /** By `findingKey`. */
  steps: ReadonlyMap<string, FindingStep>;
  /** By the group's key. */
  targets: ReadonlyMap<string, FixTarget>;
  /** By component id: what one package leaves open at its target. */
  staysOpen: ReadonlyMap<number, number>;
  checking: boolean;
}

/** Whose packages: a build's, or those of a repository no project checks. */
export type PackagesOf = { scanId: string; instanceId: string } | { serverId: string; repoId: number };

/** `sc`, the packages: a build's rows, or a repository's in the same shape. */
export function packagesOf(of: PackagesOf): SQL {
  if ("scanId" in of) return sql`(SELECT * FROM scan_component WHERE scan_id = ${of.scanId}::uuid) sc`;
  return sql`(
    SELECT component_id, false AS in_image, paths AS source_paths, NULL::text[] AS paths, NULL::int AS path_count, NULL::text AS layer_id,
           NULL::text[] AS pulled_in_by, NULL::int AS pulled_in_by_count
      FROM repository_package WHERE server_id = ${of.serverId}::uuid AND repo_id = ${of.repoId}) sc`;
}
/** The project whose accepted risks count. A repository has none, only those for everything. */
export const instanceOf = (of: PackagesOf): SQL | null => ("scanId" in of ? sql`${of.instanceId}::uuid` : null);

const EVERYTHING: Filters = { ...findingsQuerySchema.parse({ scope: "all" }), show: "all" };

/**
 * One build's findings by package and next step.
 *
 * All of a build's findings are read, without their texts, because the version a row names has to
 * clear what a filter hides too. Access is checked by the caller, which resolves the build.
 */
export class PackageRowsService {
  constructor(private readonly deps: { db: Database; fixAdvisor: () => Pick<FixAdvisorService, "walkForProject" | "walkSoon"> }) {}

  async report(of: PackagesOf, query: PackageRowsQuery): Promise<PackageRowsReport> {
    const { built, distribution, checking } = await this.build(of, query);
    const sides = query.scope === "all" ? (["app", "os"] as const) : ([query.scope] as const);
    return {
      distribution,
      shows: built.shows,
      sections: sides.map((side) => {
        const rows = built.rows.filter((r) => r.side === side);
        const { pageSize } = query;
        // A row accepted away can leave the last page empty: show the one before it.
        const page = Math.min(side === "app" ? query.page : query.imagePage, Math.max(1, Math.ceil(rows.length / pageSize)));
        const items = rows.slice((page - 1) * pageSize, page * pageSize).map(({ covers: _covers, ...row }) => row);
        const counts = { ...EMPTY_SEVERITY_COUNTS };
        for (const r of rows) for (const s of vulnSeverities) counts[s] += r.counts[s];
        return { side, findings: rows.reduce((n, r) => n + r.findings, 0), counts, rows: paginate(items, rows.length, { page, pageSize }) };
      }),
      checking,
    };
  }

  async select(of: PackagesOf, query: FindingsQuery): Promise<FindingSelection> {
    const { built } = await this.build(of, query);
    const filtered = query.show !== "all" || query.row !== undefined;
    const rows = query.row === undefined ? built.rows : built.rows.filter((r) => r.key === query.row);
    return {
      only: filtered ? rows.flatMap((r) => r.covers.map((f) => ({ componentId: f.componentId, vulnerabilityId: f.vulnerabilityId }))) : null,
      steps: built.steps,
      shows: built.shows,
    };
  }

  /** The same steps and versions as the table, whatever it is filtered by. */
  async stepsOf(scanId: string, instanceId: string, cachedOnly = false): Promise<BuildSteps> {
    const { built, groups, checking } = await this.build({ scanId, instanceId }, EVERYTHING, cachedOnly);
    return { groups, steps: built.steps, targets: built.targets, staysOpen: built.staysOpen, checking };
  }

  /** The versions a build's packages would go to, to be put to the scanner ahead of time. */
  async startsOf(scanId: string, instanceId: string): Promise<WalkStart[]> {
    const { findings, distribution } = await this.read({ scanId, instanceId }, EVERYTHING);
    return startsOf(groupPackages(findings, distribution));
  }

  private async build(of: PackagesOf, query: Filters, cachedOnly = false): Promise<{ built: BuiltRows; groups: PackageGroup[]; distribution: Distribution | null; checking: boolean }> {
    const { findings, distribution } = await this.read(of, query);
    const groups = groupPackages(findings, distribution);
    const advisor = this.deps.fixAdvisor();
    const { versions, checking } = await ("scanId" in of ? advisor.walkForProject(of.instanceId, startsOf(groups), cachedOnly) : advisor.walkSoon(startsOf(groups)));
    const checked = new Map([...versions].map(([key, v]) => [key, v.version]));
    const left = new Map([...versions].map(([key, v]) => [key, v.left]));
    return { built: buildRows(groups, checked, query.show, left), groups, distribution, checking };
  }

  private async read(of: PackagesOf, query: Filters): Promise<{ findings: RowFinding[]; distribution: Distribution | null }> {
    const [scans, rows] = await Promise.all([
      this.deps.db.execute<Row<{ os_name: string | null; os_version: string | null }>>(sql`SELECT os_name, os_version FROM scan WHERE id = ${"scanId" in of ? of.scanId : null}::uuid`),
      this.deps.db.execute<
        Row<{
          component_id: number | string; name: string; version: string | null; ecosystem: string; purl: string | null; side: "app" | "os";
          in_image: boolean; source_paths: string[] | null; paths: string[] | null; path_count: number | null; pulled_in_by: string[] | null;
          vulnerability_id: string; severity: VulnSeverity; known_exploited: boolean; fix_state: FixState; fix_versions: string[] | null;
          fix_answer: FixAnswer | null; fix_details: FixDetails | null; fix_boundaries: string[] | null; fix_ranges: FixRanges | null;
          sources: FindingSourceDetail[] | null; accepted: boolean; matches: boolean;
        }>
      >(sql`
        SELECT c.id AS component_id, c.name, c.version, c.ecosystem, c.purl, ${SCOPE_GROUP_EXPR} AS side,
               sc.in_image, sc.source_paths, sc.paths, sc.path_count, sc.pulled_in_by,
               v.id AS vulnerability_id, cv.severity, v.known_exploited, cv.fix_state, cv.fix_versions, cv.fix_answer, cv.fix_boundaries, cv.fix_ranges,
               CASE WHEN ${undecidedFix(sql`cv`)} OR cv.fix_answer = 'not-released' THEN cv.fix_details END AS fix_details,
               CASE WHEN cv.fix_state = 'wont-fix' OR (cv.fix_state = 'fixed' AND (
                 cv.source_details->0->'fixVersions' <> cv.source_details->1->'fixVersions'
                 OR cv.source_details->1->'fixVersions' <> cv.source_details->2->'fixVersions'
                 OR cv.source_details->2->'fixVersions' <> cv.source_details->3->'fixVersions'))
                 THEN cv.source_details END AS sources,
               NOT ${notAccepted(sql`c.id`, sql`v.id`, instanceOf(of))} AS accepted,
               coalesce(${sql.join(findingConditions(query), sql` AND `)}, false) AS matches
          FROM ${packagesOf(of)}
          JOIN component c ON c.id = sc.component_id
          JOIN component_vulnerability cv ON cv.component_id = c.id
          JOIN vulnerability v ON v.id = cv.vulnerability_id
         WHERE NOT ${isMalwareFinding(sql`c.id`, sql`v.id`)}
      `),
    ]);
    const scan = rowsOf(scans)[0];
    return {
      distribution: distributionOf(scan?.os_name, scan?.os_version),
      findings: rowsOf(rows).map((r) => ({
        componentId: Number(r.component_id), name: r.name, version: r.version, ecosystem: r.ecosystem, purl: r.purl, side: r.side,
        inImage: r.in_image !== false, inSource: r.source_paths !== null, paths: r.paths, pathCount: r.path_count, pulledInBy: r.pulled_in_by ?? [],
        vulnerabilityId: r.vulnerability_id, severity: r.severity, knownExploited: r.known_exploited === true,
        fixState: r.fix_state, fixVersions: r.fix_versions ?? [], fixAnswer: r.fix_answer, fixDetails: r.fix_details, fixBoundaries: r.fix_boundaries, fixRanges: r.fix_ranges, sources: r.sources ?? [], accepted: r.accepted === true,
        matches: r.matches === true && (query.includeSuppressed || r.accepted !== true),
      })),
    };
  }
}

/** The distribution's own fix needs no check: a rebuild takes whatever is newest. */
export function startsOf(groups: readonly PackageGroup[]): WalkStart[] {
  return groups.flatMap((g) => {
    if (g.place === "os" || g.nearest === null || g.purl === null) return [];
    const rules = rulesOf(openOf(g), g.version);
    return [{ key: g.key, name: g.name, ecosystem: g.ecosystem, purl: g.purl, start: g.nearest, lift: (v: string) => raise(v, rules) }];
  });
}

export { findingKey };
