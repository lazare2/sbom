import { instanceInAnyScope, type ReadScope } from "../environments/environment.service.js";
import { sql, type SQL } from "drizzle-orm";
import type {
  ComponentSearchHit,
  ComponentSearchQuery,
  ComponentSuggestion,
  ComponentSuggestQuery,
  Paginated,
  SortDirection,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { offsetOf, paginate, totalFromRows } from "../../lib/pagination.js";
import { direction, directionNullsLast, orderBy } from "../../lib/sorting.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import { notCheckedSince } from "../source/compare.js";
import { seenIn } from "../ingestion/location-row.js";
import { ofBuilds } from "../repositories/packages/only.js";

/**
 * Upper bound on how many distinct `component` rows a single search will consider.
 *
 * A two-character substring search can match a very large slice of the component
 * table, and joining all of it against `scan_component` is what would turn a
 * typo into a table scan over the biggest table in the system. Capping the
 * matched set keeps the join bounded and lets the API tell the user their query
 * was too broad instead of just being slow.
 */
const MATCH_CAP = 2000;

export interface ComponentSearchResult extends Paginated<ComponentSearchHit> {
  /** True when the query matched more distinct packages than MATCH_CAP. */
  truncated: boolean;
  /** Distinct packages considered, for the "N packages across M apps" summary. */
  matchedComponents: number;
}

export class ComponentsService {
  constructor(private readonly deps: { db: Database }) {}

  /**
   * Global cross-project package search.
   *
   * The query is a two-stage CTE, and the shape is deliberate:
   *
   *  1. `matched` narrows `component` by name first. That is the only stage that
   *     touches the text indexes - `component_name_lower_idx` for exact matches,
   *     the `pg_trgm` GIN index for substring matches - and it collapses the
   *     search space from millions of rows to at most MATCH_CAP.
   *
   *  2. `usage` finds, for each (component, project) pair, the most recent
   *     scan that contained it. `DISTINCT ON` with a matching ORDER BY reads
   *     straight down `scan_component_search_idx (component_id, instance_id,
   *     scan_id)`, so this never scans the table.
   *
   * The `current` vs `historical` distinction then falls out of one comparison:
   * `last_seen_scan_id = project.latest_scan_id`. If a package is in the
   * latest scan then that scan IS its most recent occurrence; if it has been
   * removed, its most recent occurrence is necessarily some earlier build. No
   * second query, no NOT EXISTS subquery over the large table.
   */
  /**
   * Search every estate the caller selected, labelling each row with the one it came from.
   *
   * `scopes` is a list rather than a single estate because this is the one view that spans
   * them deliberately -- see ComponentSearchHit. An empty list would silently return
   * nothing, so the caller resolves it before getting here and the route refuses a
   * selection naming an estate the caller cannot reach.
   */
  async search(
    query: ComponentSearchQuery,
    scopes: ReadScope[],
  ): Promise<ComponentSearchResult> {
    const { db } = this.deps;
    const environmentIds = scopes.map((s) => s.id);

    const nameCondition =
      query.match === "exact"
        ? sql`lower(c.name) = lower(${query.name})`
        : sql`c.name ILIKE ${"%" + query.name + "%"}`;

    const matchConditions: SQL[] = [nameCondition];
    if (query.version) {
      matchConditions.push(sql`c.version = ${query.version}`);
    }
    if (query.ecosystem) {
      matchConditions.push(sql`c.ecosystem = ${query.ecosystem}`);
    }
    const matchWhere = sql.join(matchConditions, sql` AND `);

    // Fetch one extra row to detect truncation without a second count.
    const matchLimit = MATCH_CAP + 1;

    const scopeCondition =
      query.scope === "current"
        ? sql`AND u.last_seen_scan_id = a.latest_scan_id`
        : query.scope === "historical"
          ? sql`AND (a.latest_scan_id IS NULL OR u.last_seen_scan_id <> a.latest_scan_id)`
          : sql``;

    const statusCondition = query.includeInactive
      ? sql``
      : sql`AND a.status <> 'inactive'`;

    const rows = await db.execute<Row<SearchRow>>(sql`
      WITH matched AS (
        SELECT c.id, c.name, c.version, c.ecosystem, c.purl
        FROM component c
        WHERE ${matchWhere} AND ${ofBuilds(sql`c.id`)}
        ORDER BY lower(c.name) ASC, c.version ASC NULLS LAST
        LIMIT ${matchLimit}
      ),
      usage AS (
        SELECT DISTINCT ON (sc.component_id, sc.instance_id)
               sc.component_id,
               sc.instance_id,
               sc.scan_id   AS last_seen_scan_id,
               sc.created_at AS last_seen_at,
               sc.in_image, sc.source_paths
        FROM scan_component sc
        WHERE sc.component_id IN (SELECT id FROM matched)
        -- Must mirror the DISTINCT ON key, then pick the newest occurrence.
        -- scan_id breaks ties when two scans share a timestamp.
        ORDER BY sc.component_id, sc.instance_id, sc.created_at DESC, sc.scan_id DESC
      )
      SELECT
        a.id      AS instance_id,
        a.environment_id,
        e.name    AS environment_name,
        a.name    AS project_name,
        a.status  AS project_status,
        m.id      AS component_id,
        m.name    AS component_name,
        m.version AS component_version,
        m.ecosystem,
        m.purl,
        (u.last_seen_scan_id = a.latest_scan_id) AS in_latest,
        u.last_seen_scan_id,
        u.last_seen_at,
        u.in_image, u.source_paths,
        (NOT coalesce(u.last_seen_scan_id = a.latest_scan_id, false)
          AND ${notCheckedSince({ paths: sql`u.source_paths`, instanceId: sql`a.id`, scanId: sql`u.last_seen_scan_id`, createdAt: sql`u.last_seen_at` })}) AS source_not_checked,
        s.build_number AS last_seen_build_number,
        count(*) OVER () AS total,
        (SELECT count(*) FROM matched) AS matched_components
      FROM usage u
      JOIN matched m     ON m.id = u.component_id
      JOIN project_instance a ON a.id = u.instance_id
      JOIN environment e ON e.id = a.environment_id
      JOIN scan s        ON s.id = u.last_seen_scan_id
      WHERE ${instanceInAnyScope("a", scopes)}
        ${scopeCondition} ${statusCondition}
      ${searchOrderBy(query.sortBy, query.sortDir)}
      LIMIT ${query.pageSize} OFFSET ${offsetOf(query)}
    `);

    const resultRows = rowsOf(rows);
    const matchedComponents = resultRows[0] ? Number(resultRows[0].matched_components) : 0;

    return {
      ...paginate(resultRows.map(toSearchHit), totalFromRows(resultRows), query),
      truncated: matchedComponents > MATCH_CAP,
      matchedComponents: Math.min(matchedComponents, MATCH_CAP),
    };
  }

  /**
   * Typeahead for the search box.
   *
   * Groups by name and ecosystem only, and never joins `scan_component` - a
   * suggestion list does not need usage counts, and keeping the query inside the
   * `component` table is what makes it fast enough to fire on every keystroke.
   */
  async suggest(query: ComponentSuggestQuery, scopes: ReadScope[]): Promise<ComponentSuggestion[]> {
    const rows = await this.deps.db.execute<Row<{
      name: string;
      ecosystem: string;
      version_count: number | string;
    }>>(sql`
      SELECT c.name, c.ecosystem, count(DISTINCT c.version)::int AS version_count
      FROM component c
      WHERE c.name ILIKE ${"%" + query.q + "%"}
        /*
          Only packages some project the caller can see has shipped. The catalogue is
          shared by every estate, so an unfiltered typeahead was a way to list the package
          names of projects the account was never granted. The EXISTS probe reads
          scan_component_search_idx (component_id first), so it stays index-only per name.
        */
        AND EXISTS (
          SELECT 1 FROM scan_component sc
          JOIN project_instance a ON a.id = sc.instance_id
          WHERE sc.component_id = c.id AND ${instanceInAnyScope("a", scopes)}
        )
      GROUP BY c.name, c.ecosystem
      -- Prefix matches first: typing "expr" should surface "express" above
      -- "my-express-wrapper".
      ORDER BY (lower(c.name) LIKE ${query.q.toLowerCase() + "%"}) DESC,
               length(c.name) ASC,
               lower(c.name) ASC
      LIMIT ${query.limit}
    `);

    return rowsOf(rows).map((r) => ({
      name: r.name,
      ecosystem: r.ecosystem,
      versionCount: Number(r.version_count),
    }));
  }

  /**
   * Ecosystems present in what the caller can see, for the filter dropdown.
   *
   * Counted through the scans of visible projects rather than over the bare catalogue:
   * the catalogue is shared by every estate, so its totals described packages the reader may
   * have no access to.
   */
  async listEcosystems(scopes: ReadScope[]): Promise<Array<{ ecosystem: string; count: number }>> {
    const rows = await this.deps.db.execute<Row<{ ecosystem: string; count: number | string }>>(sql`
      SELECT c.ecosystem, count(*)::int AS count
      FROM component c
      WHERE EXISTS (
        SELECT 1 FROM scan_component sc
        JOIN project_instance a ON a.id = sc.instance_id
        WHERE sc.component_id = c.id AND ${instanceInAnyScope("a", scopes)}
      )
      GROUP BY c.ecosystem
      ORDER BY count DESC, c.ecosystem ASC
    `);
    return rowsOf(rows).map((r) => ({
      ecosystem: r.ecosystem,
      count: Number(r.count),
    }));
  }

  /**
   * Every version of a package that appears anywhere, with how many projects
   * currently ship each one. Drives the "which version is where" view.
   */
  async listVersions(
    name: string,
    scopes: ReadScope[],
  ): Promise<
    Array<{ componentId: string; version: string | null; ecosystem: string; currentProjects: number; totalProjects: number }>
  > {
    const rows = await this.deps.db.execute<Row<{
      component_id: number | string;
      version: string | null;
      ecosystem: string;
      current_projects: number | string;
      total_projects: number | string;
    }>>(sql`
      WITH matched AS (
        SELECT id, version, ecosystem FROM component WHERE lower(name) = lower(${name})
      ),
      usage AS (
        SELECT DISTINCT ON (sc.component_id, sc.instance_id)
               sc.component_id, sc.instance_id, sc.scan_id AS last_seen_scan_id
        FROM scan_component sc
        WHERE sc.component_id IN (SELECT id FROM matched)
        ORDER BY sc.component_id, sc.instance_id, sc.created_at DESC, sc.scan_id DESC
      )
      SELECT
        m.id AS component_id,
        m.version,
        m.ecosystem,
        count(a.id) FILTER (WHERE u.last_seen_scan_id = a.latest_scan_id)::int AS current_projects,
        /*
          count(a.id), not count(*). The scope filter sits on the LEFT JOIN, so a usage row
          for a project the caller cannot see survives with a NULL project -- and
          count(*) counted it, reporting projects outside the caller's access.
        */
        count(a.id)::int AS total_projects
      FROM matched m
      LEFT JOIN usage u ON u.component_id = m.id
      /*
        Counted per estate selection, matching the search this panel sits beside. A LEFT JOIN
        so that the counts are computed over visible projects only, then the HAVING drops
        any version no visible project has ever shipped: the catalogue is shared by every
        estate, and listing its versions with a zero beside them told a reader which versions
        exist in projects they were never granted. A version some visible project
        once shipped and has since dropped keeps its row, as "fully removed".
      */
      LEFT JOIN project_instance a ON a.id = u.instance_id
        AND ${instanceInAnyScope("a", scopes)}
      GROUP BY m.id, m.version, m.ecosystem
      HAVING count(a.id) > 0
      ORDER BY m.version DESC NULLS LAST
    `);

    return rowsOf(rows).map((r) => ({
      componentId: String(r.component_id),
      version: r.version,
      ecosystem: r.ecosystem,
      currentProjects: Number(r.current_projects),
      totalProjects: Number(r.total_projects),
    }));
  }
}

interface SearchRow {
  instance_id: string;
  environment_id: string;
  environment_name: string;
  project_name: string;
  project_status: "active" | "inactive" | "pending_confirmation";
  component_id: number | string;
  component_name: string;
  component_version: string | null;
  ecosystem: string;
  purl: string | null;
  in_latest: boolean;
  last_seen_scan_id: string;
  last_seen_at: Date | string;
  last_seen_build_number: string | null;
  in_image: boolean;
  source_paths: string[] | null;
  source_not_checked: boolean;
  total?: number | string;
  matched_components: number | string;
}

/**
 * Sort clause for the search results.
 *
 * The rows are a package × project cross product, so the two obvious readings need
 * different secondary keys: sorting by package should group a project's versions
 * together underneath it, and sorting by project should group its packages. Each
 * branch therefore names the *other* axis as its secondary key.
 *
 * The final tiebreaker is the (component, project) pair, which is exactly the
 * DISTINCT ON key of the `usage` CTE and so is unique per row. Without it, an estate with
 * many same-named packages would shuffle rows across page boundaries.
 */
function searchOrderBy(sortBy: ComponentSearchQuery["sortBy"], dir: SortDirection): SQL {
  const dir_ = direction(dir);
  const nulls = directionNullsLast(dir);
  const byPackage = sql`lower(m.name) ASC, m.version ASC NULLS LAST`;
  const byApp = sql`lower(a.name) ASC`;
  const unique = sql`m.id, a.id`;

  switch (sortBy) {
    case "projectStatus":
      return orderBy([sql`a.status ${dir_}`, byApp, byPackage], unique);
    case "componentName":
      return orderBy([sql`lower(m.name) ${dir_}`, sql`m.version ASC NULLS LAST`, byApp], unique);
    case "componentVersion":
      return orderBy([sql`m.version ${nulls}`, byPackage, byApp], unique);
    case "ecosystem":
      return orderBy([sql`m.ecosystem ${dir_}`, byPackage, byApp], unique);
    case "usage":
      // `in_latest` is a boolean; sorting it descending puts current usage first, which is
      // the reading that matches the column's label.
      return orderBy([sql`(u.last_seen_scan_id = a.latest_scan_id) ${dir_}`, byApp, byPackage], unique);
    case "lastSeenAt":
      return orderBy([sql`u.last_seen_at ${nulls}`, byApp, byPackage], unique);
    case "projectName":
    default:
      return orderBy([sql`lower(a.name) ${dir_}`, byPackage], unique);
  }
}

function toSearchHit(row: SearchRow): ComponentSearchHit {
  return {
    instanceId: row.instance_id,
    environmentId: row.environment_id,
    environmentName: row.environment_name,
    projectName: row.project_name,
    projectStatus: row.project_status,
    componentId: String(row.component_id),
    componentName: row.component_name,
    componentVersion: row.component_version,
    ecosystem: row.ecosystem,
    purl: row.purl,
    usage: row.in_latest === true ? "current" : "historical",
    seenIn: seenIn(row),
    sourceNotChecked: row.source_not_checked === true,
    lastSeenScanId: row.last_seen_scan_id,
    lastSeenAt: toIso(row.last_seen_at)!,
    lastSeenBuildNumber: row.last_seen_build_number,
  };
}
