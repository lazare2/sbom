import { rowsOf, type Row } from "../../lib/rows.js";
import { sql, type SQL } from "drizzle-orm";
import type {
  ProjectRepositoryRef,
  ProjectInstanceDetail,
  ProjectInstanceStatus,
  ProjectInstanceSummary,
  ProjectVulnCounts,
  Attributes,
  ComponentRef,
  ListProjectInstancesQuery,
  ListScanComponentsQuery,
  Paginated,
  ScanComponentEntry,
  SortDirection,
} from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import type { EnvironmentAccess } from "@sbom/shared";
import { instanceInScope, instanceReadableBy, type ReadAccess, type ReadScope } from "../environments/environment.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import { NotFoundError } from "../../lib/errors.js";
import { offsetOf, paginate, totalFromRows } from "../../lib/pagination.js";
import { direction, directionNullsLast, orderBy } from "../../lib/sorting.js";
import { toComponentLocation } from "../ingestion/location-row.js";
import { SCOPE_GROUP_EXPR, scopePredicate } from "../vulnerabilities/scope.js";
import { toScanPlatform, type PlatformRow } from "../ingestion/platform-row.js";

/**
 * Read side for projects.
 *
 * Written as tagged SQL rather than the query builder for the list and search
 * paths. Two reasons: the `count(*) OVER ()` total has no builder equivalent, and
 * the attribute filters must compile to jsonb containment (`@>`) to hit the GIN
 * index - a `->>` comparison silently degrades to a sequential scan over every
 * project, which is precisely the regression that is easy to introduce and
 * hard to notice.
 */
export class ProjectInstancesService {
  constructor(
    private readonly deps: { db: Database; config: Config; settings: SettingsService },
  ) {}

  /**
   * Delegates to the settings service so the threshold has one definition.
   *
   * It used to read the environment directly, which made it a deployment constant. It is now
   * an administrator's setting, and three separate queries compare against it -- if they
   * resolved it independently the projects list could disagree with the overview about
   * which projects are stale.
   */
  private staleInterval(): Promise<SQL> {
    return this.deps.settings.staleInterval();
  }

  async list(
    query: ListProjectInstancesQuery,
    scope: ReadScope,
  ): Promise<Paginated<ProjectInstanceSummary>> {
    const { db } = this.deps;
    const staleInterval = await this.staleInterval();
    /*
      Read once per request, not per row. Findings are reported as null while scanning is off
      even though the summary rows survive being switched off: those counts were produced by
      a database of some unknown age, and presenting them as current after the feature was
      disabled would be stating a fact the platform is no longer checking.
    */
    const vulnEnabled = await this.deps.settings.vulnScanningEnabled();

    /*
      The estate filter is the first condition rather than one appended among the others,
      so it cannot be lost by an edit to the optional filters below it.
    */
    const conditions: SQL[] = [instanceInScope("a", scope)];

    /**
     * Default visibility: active plus pending_confirmation.
     *
     * Per the access model, unconfirmed projects are visible to every
     * authenticated user - a scan arriving for an unknown repo should be
     * discoverable immediately, not hidden until an admin gets to it. Inactive
     * projects are the ones that stay out of the way unless explicitly requested.
     */
    const statuses: ProjectInstanceStatus[] = query.status ?? ["active", "pending_confirmation"];
    /**
     * Built as an explicit `IN (...)` bind list rather than `= ANY($1::text[])`.
     *
     * Drizzle expands a JS array inside a `sql` template into a tuple - `($1,
     * $2)` - not a single array parameter, so the array form fails at runtime
     * with "cannot cast type record to text[]". One bind per value sidesteps the
     * ambiguity and does not depend on how the driver serialises arrays.
     */
    const statusList = sql.join(
      statuses.map((s) => sql`${s}`),
      sql`, `,
    );
    conditions.push(sql`a.status IN (${statusList})`);

    if (query.search) {
      // Name search only; component search is a separate, indexed endpoint.
      conditions.push(sql`a.name ILIKE ${"%" + query.search + "%"}`);
    }

    /*
      Squad and tribe filter on the assignments their attributes are built from, not on the
      attribute text: a project can be on several squads, and its attribute then reads
      "payments, storefront", which a containment match on "payments" would miss.
    */
    const anyOf = (parts: SQL[]) => sql`(${sql.join(parts, sql` OR `)})`;
    if (query.squad?.length) {
      conditions.push(sql`EXISTS (
        SELECT 1 FROM squad_project fsa JOIN squad fs ON fs.id = fsa.squad_id
         WHERE fsa.project_id = a.project_id AND lower(fs.name) IN (${sql.join(query.squad.map((v) => sql`lower(${v})`), sql`, `)}))`);
    }
    if (query.tribe?.length) {
      conditions.push(sql`EXISTS (
        SELECT 1 FROM tribe_project fta JOIN tribe ft ON ft.id = fta.tribe_id
         WHERE fta.project_id = a.project_id AND lower(ft.name) IN (${sql.join(query.tribe.map((v) => sql`lower(${v})`), sql`, `)}))`);
    }

    // The other attribute filters as jsonb containment so the GIN index applies.
    for (const [key, values] of [
      ["owner", query.owner],
      ["severity", query.severity],
    ] as const) {
      if (values?.length) {
        conditions.push(anyOf(values.map((v) => sql`a.attributes @> ${JSON.stringify({ [key]: v })}::jsonb`)));
      }
    }

    /*
      Admin-defined attributes, `key:value`. Compared as text, case-insensitively, so a
      number or yes/no attribute matches the label the filter shows. Values of one key are
      alternatives; keys are combined with AND.
    */
    const byKey = new Map<string, string[]>();
    for (const pair of query.attr ?? []) {
      const at = pair.indexOf(":");
      if (at <= 0) continue;
      const key = pair.slice(0, at);
      byKey.set(key, [...(byKey.get(key) ?? []), pair.slice(at + 1)]);
    }
    for (const [key, values] of byKey) {
      conditions.push(
        sql`lower(a.attributes ->> ${key}) IN (${sql.join(values.map((v) => sql`lower(${v})`), sql`, `)})`,
      );
    }

    /**
     * Platform filters, matched against the CURRENT build via the join to
     * `latest_scan_id` below. This is the "which projects are still on
     * Debian 11 or Node 18" query.
     */
    // Each value is `name` or `name|version`; several values are alternatives.
    const split = (v: string, legacyVersion?: string) => {
      const [name, version] = v.split("|");
      return { name: name!, version: version || legacyVersion };
    };
    if (query.os?.length) {
      conditions.push(
        anyOf(
          query.os.map((v) => {
            const { name, version } = split(v, query.os!.length === 1 ? query.osVersion : undefined);
            // Prefix match on the version, so `3.20` finds `3.20.3`.
            return version
              ? sql`(lower(s.os_name) = lower(${name}) AND s.os_version LIKE ${version + "%"})`
              : sql`lower(s.os_name) = lower(${name})`;
          }),
        ),
      );
    }
    if (query.runtime?.length) {
      /**
       * jsonb containment, not `->>`. The runtimes column is an ARRAY of
       * objects, and `@>` with a single-element array asks "does this array
       * contain an element with these fields" - which is both correct and the
       * only form the GIN index on the column can serve.
       */
      conditions.push(
        anyOf(
          query.runtime.map((v) => {
            const { name, version } = split(v, query.runtime!.length === 1 ? query.runtimeVersion : undefined);
            const probe = version ? [{ name: name.toLowerCase(), version }] : [{ name: name.toLowerCase() }];
            return sql`s.runtimes @> ${JSON.stringify(probe)}::jsonb`;
          }),
        ),
      );
    }

    /*
      Membership filter. EXISTS rather than a join so a project in two of the selected
      group's overlapping sets still appears once - a join would emit it per matching row.
    */
    if (query.group?.length) {
      conditions.push(sql`EXISTS (
        SELECT 1 FROM project_group_member gm
        WHERE gm.project_id = a.project_id AND gm.group_id IN (${sql.join(query.group.map((g) => sql`${g}::uuid`), sql`, `)})
      )`);
    }

    const ids = (query as { ids?: readonly string[] }).ids;
    if (ids) {
      conditions.push(ids.length === 0 ? sql`FALSE` : sql`a.id IN (${sql.join(ids.map((id) => sql`${id}::uuid`), sql`, `)})`);
    }
    if (query.repository === "linked") {
      conditions.push(sql`EXISTS (SELECT 1 FROM project_repository pr WHERE pr.project_id = a.project_id)`);
    } else if (query.repository === "unlinked") {
      conditions.push(sql`NOT EXISTS (SELECT 1 FROM project_repository pr WHERE pr.project_id = a.project_id)`);
    } else if (query.repository === "problem") {
      conditions.push(sql`EXISTS (SELECT 1 FROM project_repository pr WHERE pr.project_id = a.project_id AND pr.state <> 'ok')`);
    }
    if (query.staleOnly) {
      conditions.push(sql`a.last_scan_at IS NOT NULL AND a.last_scan_at < now() - ${staleInterval}`);
    }

    const where = sql.join([sql`WHERE `, sql.join(conditions, sql` AND `)]);

    const orderByClause = this.orderByClause(query);
    const limit = query.pageSize;
    const offset = offsetOf(query);

    const rows = await db.execute<Row<ProjectListRow>>(sql`
      SELECT
        a.id,
        a.project_id,
        a.environment_id,
        (SELECT e.name FROM environment e WHERE e.id = a.environment_id) AS environment_name,
        a.name,
        a.status,
        a.attributes,
        a.latest_scan_id,
        a.last_scan_at,
        a.scan_count,
        a.created_at,
        a.created_by_label,
        s.component_count AS latest_component_count,
        /*
          Group chips. A correlated aggregate rather than a join, for the same reason as the
          filter above: joining would multiply the row by its group count and break both the
          window-function total and the page size.
        */
        COALESCE(
          (SELECT json_agg(json_build_object('id', g.id, 'name', g.name) ORDER BY lower(g.name))
           FROM project_group_member gm
           JOIN project_group g ON g.id = gm.group_id
           WHERE gm.project_id = a.project_id),
          '[]'::json
        ) AS groups,
        s.os_name, s.os_version, s.os_pretty, s.runtimes,
        vs.app_findings, vs.os_findings,
        vs.app_critical, vs.os_critical,
        vs.app_high, vs.os_high, vs.counts AS vuln_counts,
        vs.app_known_exploited, vs.os_known_exploited,
        ${TEAM_NAMES},
        ${REPOSITORIES},
        (a.last_scan_at IS NOT NULL AND a.last_scan_at < now() - ${staleInterval}) AS is_stale,
        count(*) OVER () AS total
      FROM project_instance a
      LEFT JOIN scan s ON s.id = a.latest_scan_id
      /*
        The frozen per-scan summary, not a live join over findings. One primary-key lookup
        per row against a table with one row per scan, where the alternative is joining
        millions of scan_component rows to produce a number that is already computed.

        LEFT because a summary row only exists once the scan has been matched against the
        database. Its absence is the "not assessed" state and is preserved as null rather
        than coalesced to zero.
      */
      LEFT JOIN scan_vuln_summary vs ON vs.scan_id = a.latest_scan_id
      ${where}
      ${orderByClause}
      LIMIT ${limit} OFFSET ${offset}
    `);

    const items = rowsOf(rows).map((row) => toProjectInstanceSummary(row, vulnEnabled));
    await this.addPackageCounts(items);
    return paginate(items, totalFromRows(rowsOf(rows)), query);
  }

  /**
   * The projects with these ids, as the projects list shows them, in name order: for pages
   * that show a fixed set of projects (a squad's) in the same table as the projects list.
   */
  async summariesOf(ids: readonly string[], scope: ReadScope): Promise<ProjectInstanceSummary[]> {
    if (ids.length === 0) return [];
    const out: ProjectInstanceSummary[] = [];
    // A page at a time, by the list's own largest page size.
    for (let i = 0; i < ids.length; i += 200) {
      const page = await this.list(
        { page: 1, pageSize: 200, sortBy: "name", sortDir: "asc", status: ["active", "pending_confirmation", "inactive"], ids: ids.slice(i, i + 200) } as ListProjectInstancesQuery & { ids: readonly string[] },
        scope,
      );
      out.push(...page.items);
    }
    return out.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  }

  /**
   * Packages in each half of each project's current build. Counted for one page of projects
   * only, after the page is chosen: counting them in the list query would count every
   * project's packages on every request.
   */
  private async addPackageCounts(items: ProjectInstanceSummary[]): Promise<void> {
    const ids = items.filter((i) => i.vulnerabilities && i.latestScanId).map((i) => i.id);
    if (ids.length === 0) return;
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ id: string; app_packages: number | string; os_packages: number | string }>>(sql`
        SELECT a.id, pk.app_packages, pk.os_packages
          FROM project_instance a
          ${PACKAGE_COUNTS}
         WHERE a.id IN (${sql.join(ids.map((id) => sql`${id}::uuid`), sql`, `)})
      `),
    );
    const byId = new Map(rows.map((r) => [r.id, { app: Number(r.app_packages ?? 0), os: Number(r.os_packages ?? 0) }]));
    for (const item of items) {
      if (item.vulnerabilities) item.vulnerabilities.packages = byId.get(item.id) ?? { app: 0, os: 0 };
    }
  }

  /**
   * Sort clause for the projects list.
   *
   * A `switch` over literals, not interpolation of the incoming value: see the notes in
   * lib/sorting.ts for why the column can never come from the client and why every branch
   * ends in `a.id`.
   */
  private orderByClause(query: ListProjectInstancesQuery): SQL {
    const { sortBy, sortDir: dir } = query;
    const dir_ = direction(dir);
    const nulls = directionNullsLast(dir);
    // Case-insensitive, so `Zebra` does not sort before `apple`.
    const byName = sql`lower(a.name) ASC`;

    switch (sortBy) {
      case "attribute": {
        /*
          The only sort whose target comes from the request. Safe because a jsonb key is a
          value: `sql.param` binds it, so it cannot become SQL. Falls back to name when no
          attribute was named rather than ordering by a null expression, which would make
          the whole sort a no-op and look like the header did nothing.
        */
        if (!query.sortAttribute) return orderBy([sql`lower(a.name) ${dir_}`], sql`a.id`);
        return orderBy(
          [sql`lower(a.attributes->>${sql.param(query.sortAttribute)}) ${nulls}`, byName],
          sql`a.id`,
        );
      }
      case "createdAt":
        return orderBy([sql`a.created_at ${dir_}`], sql`a.id`);
      case "lastScanAt":
        return orderBy([sql`a.last_scan_at ${nulls}`, byName], sql`a.id`);
      case "status":
        return orderBy([sql`a.status ${dir_}`, byName], sql`a.id`);
      case "platform":
        // Sorts on the current build's OS. Projects with no scan have no platform at
        // all, which is why this is nullable rather than an empty string.
        return orderBy([sql`s.os_pretty ${nulls}`, byName], sql`a.id`);
      case "componentCount":
        return orderBy([sql`s.component_count ${nulls}`, byName], sql`a.id`);
      case "vulnFindings":
        /*
          The combined total, matching what the column displays.

          NULLS LAST in both directions. A project whose current build has no summary row
          has not been assessed, and ranking it either first or last on a numeric scale would
          assert something the data does not support - so it sorts out of the way instead,
          exactly as `lastScanAt` treats "never scanned".

          Sorting on the sum does not use `scan_vuln_summary_rank_idx`, which is on
          `app_findings` alone. That is acceptable here and nowhere else: this query is already
          limited to one page of projects, of which there are hundreds rather than
          millions. A ranking over the whole findings table must still use the index.
        */
        return orderBy([sql`(vs.app_findings + vs.os_findings) ${nulls}`, byName], sql`a.id`);
      case "critical":
        return orderBy([sql`(vs.app_critical + vs.os_critical) ${nulls}`, byName], sql`a.id`);
      case "high":
        return orderBy([sql`(vs.app_high + vs.os_high) ${nulls}`, byName], sql`a.id`);
      case "medium":
      case "low": {
        // From the per-severity counts; null (sorted last) on summaries written before them.
        const key = sql.param(sortBy);
        return orderBy(
          [sql`((vs.counts->'app'->>${key})::int + (vs.counts->'os'->>${key})::int) ${nulls}`, byName],
          sql`a.id`,
        );
      }
      case "appCritical":
        return orderBy([sql`vs.app_critical ${nulls}`, byName], sql`a.id`);
      case "appHigh":
        return orderBy([sql`vs.app_high ${nulls}`, byName], sql`a.id`);
      case "osCritical":
        return orderBy([sql`vs.os_critical ${nulls}`, byName], sql`a.id`);
      case "osHigh":
        return orderBy([sql`vs.os_high ${nulls}`, byName], sql`a.id`);
      case "appMedium":
      case "appLow":
      case "osMedium":
      case "osLow": {
        const half = sortBy.startsWith("app") ? sql`'app'` : sql`'os'`;
        const key = sql.param(sortBy.replace(/^(app|os)/, "").toLowerCase());
        return orderBy([sql`(vs.counts->${half}->>${key})::int ${nulls}`, byName], sql`a.id`);
      }
      case "appExploited":
        return orderBy([sql`vs.app_known_exploited ${nulls}`, byName], sql`a.id`);
      case "osExploited":
        return orderBy([sql`vs.os_known_exploited ${nulls}`, byName], sql`a.id`);
      case "appPackages":
      case "osPackages": {
        // Counted only when this is the sort: see addPackageCounts.
        const column = sortBy === "appPackages" ? sql`pk.app_packages` : sql`pk.os_packages`;
        return orderBy(
          [sql`(SELECT ${column} FROM (SELECT 1) one ${PACKAGE_COUNTS}) ${nulls}`, byName],
          sql`a.id`,
        );
      }
      case "squad":
        return orderBy([sql`lower((${FIRST_TEAM("squad")})) ${nulls}`, byName], sql`a.id`);
      case "tribe":
        return orderBy([sql`lower((${FIRST_TEAM("tribe")})) ${nulls}`, byName], sql`a.id`);
      case "scanCount":
        return orderBy([sql`a.scan_count ${dir_}`, byName], sql`a.id`);
      case "name":
      default:
        return orderBy([sql`lower(a.name) ${dir_}`], sql`a.id`);
    }
  }

  async getById(id: string, access: ReadAccess): Promise<ProjectInstanceDetail> {
    const { db } = this.deps;
    const staleInterval = await this.staleInterval();

    const rows = await db.execute<Row<ProjectListRow & { aliases: string[] | null; updated_at: Date; attributes_updated_at: Date }>>(sql`
      SELECT
        a.id,
        a.project_id,
        a.environment_id,
        (SELECT e.name FROM environment e WHERE e.id = a.environment_id) AS environment_name,
        a.name,
        a.status,
        a.attributes,
        a.latest_scan_id,
        a.last_scan_at,
        a.scan_count,
        a.created_at,
        a.created_by_label,
        a.updated_at,
        (SELECT p.attributes_updated_at FROM project p WHERE p.id = a.project_id) AS attributes_updated_at,
        s.component_count AS latest_component_count,
        /*
          Group chips. A correlated aggregate rather than a join, for the same reason as the
          filter above: joining would multiply the row by its group count and break both the
          window-function total and the page size.
        */
        COALESCE(
          (SELECT json_agg(json_build_object('id', g.id, 'name', g.name) ORDER BY lower(g.name))
           FROM project_group_member gm
           JOIN project_group g ON g.id = gm.group_id
           WHERE gm.project_id = a.project_id),
          '[]'::json
        ) AS groups,
        s.os_name, s.os_version, s.os_pretty, s.runtimes,
        vs.app_findings, vs.os_findings,
        vs.app_critical, vs.os_critical,
        vs.app_high, vs.os_high, vs.counts AS vuln_counts,
        vs.app_known_exploited, vs.os_known_exploited,
        ${TEAM_NAMES},
        ${REPOSITORIES},
        (a.last_scan_at IS NOT NULL AND a.last_scan_at < now() - ${staleInterval}) AS is_stale,
        COALESCE(
          (SELECT array_agg(al.alias_name ORDER BY al.alias_name)
           FROM project_alias al WHERE al.instance_id = a.id),
          ARRAY[]::text[]
        ) AS aliases
      FROM project_instance a
      LEFT JOIN scan s ON s.id = a.latest_scan_id
      LEFT JOIN scan_vuln_summary vs ON vs.scan_id = a.latest_scan_id
      WHERE a.id = ${id}::uuid AND ${instanceReadableBy("a", access)}
    `);

    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("Project");

    return {
      ...toProjectInstanceSummary(row, await this.deps.settings.vulnScanningEnabled()),
      aliases: row.aliases ?? [],
      updatedAt: new Date(row.updated_at).toISOString(),
      attributesUpdatedAt: new Date(row.attributes_updated_at).toISOString(),
    };
  }

  /**
   * Components of the project's current state.
   *
   * Resolves `latest_scan_id` and delegates, so "current dependencies" and
   * "dependencies of scan X" run the identical query and cannot disagree.
   */
  async listLatestComponents(
    instanceId: string,
    query: ListScanComponentsQuery,
    access: ReadAccess,
  ): Promise<
    Paginated<ScanComponentEntry> & {
      scanId: string | null;
      locationsExtractedAt: string | null;
      dependenciesExtractedAt: string | null;
    }
  > {
    const { db } = this.deps;

    /*
     * The extraction marker travels with the page, not with the project.
     *
     * It describes the scan these components came from, and it is the only thing that lets the
     * page tell "this SBOM had no locations" from "nobody has extracted this SBOM's locations
     * yet". Returning it here means the caller never has to fetch the scan separately just to
     * know which sentence to print under an empty path column.
     */
    const appRows = await db.execute<
      Row<{
        latest_scan_id: string | null;
        locations_extracted_at: Date | string | null;
        dependencies_extracted_at: Date | string | null;
      }>
    >(sql`
      SELECT a.latest_scan_id, s.locations_extracted_at, s.dependencies_extracted_at
      FROM project_instance a
      LEFT JOIN scan s ON s.id = a.latest_scan_id
      WHERE a.id = ${instanceId}::uuid AND ${instanceReadableBy("a", access)}
    `);
    const app = rowsOf(appRows)[0];
    if (!app) throw new NotFoundError("Project");

    if (!app.latest_scan_id) {
      // Pre-registered but never scanned. An empty page is the honest answer;
      // a 404 would wrongly imply the project does not exist.
      return {
        ...paginate<ScanComponentEntry>([], 0, query),
        scanId: null,
        locationsExtractedAt: null,
        dependenciesExtractedAt: null,
      };
    }

    const page = await this.listComponentsOfScan(app.latest_scan_id, query, access);
    return {
      ...page,
      scanId: app.latest_scan_id,
      locationsExtractedAt: toIso(app.locations_extracted_at ?? null),
      dependenciesExtractedAt: toIso(app.dependencies_extracted_at ?? null),
    };
  }

  /** Shared by the current-state view and the historical-scan view. */
  async listComponentsOfScan(
    scanId: string,
    query: ListScanComponentsQuery,
    access: ReadAccess,
  ): Promise<Paginated<ScanComponentEntry>> {
    const { db } = this.deps;

    const conditions: SQL[] = [
      sql`sc.scan_id = ${scanId}::uuid`,
      /*
        Joined through the project rather than trusting that the caller reached this
        scan id legitimately. A scan id is a uuid somebody can paste, and the components of
        a build are the build.
      */
      instanceReadableBy("a", access),
    ];

    if (query.search) {
      // A single scan is a bounded set (thousands, not millions), so a plain
      // ILIKE is the right tool here - the trigram index exists for the global
      // search that spans every component in the organization.
      conditions.push(sql`c.name ILIKE ${"%" + query.search + "%"}`);
    }
    if (query.ecosystem) {
      conditions.push(sql`c.ecosystem = ${query.ecosystem}`);
    }
    // The same split as the vulnerability pages, so "Runtime image" means one thing everywhere.
    if (query.scope) {
      conditions.push(scopePredicate(query.scope));
    }

    const where = sql.join([sql`WHERE `, sql.join(conditions, sql` AND `)]);

    const rows = await db.execute<Row<ScanComponentQueryRow>>(sql`
      SELECT c.id, c.name, c.version, c.ecosystem, c.purl, c.kind,
             sc.paths, sc.path_count, sc.layer_id, sc.pulled_in_by, sc.pulled_in_by_count, sc.in_image, sc.source_paths,
             count(*) OVER () AS total
      FROM scan_component sc
      JOIN component c ON c.id = sc.component_id
      JOIN project_instance a ON a.id = sc.instance_id
      ${where}
      ${componentOrderBy(query.sortBy, query.sortDir)}
      LIMIT ${query.pageSize} OFFSET ${offsetOf(query)}
    `);

    return paginate(rowsOf(rows).map(toScanComponentEntry), totalFromRows(rowsOf(rows)), query);
  }

  /** Distinct ecosystems present in a scan, for the filter dropdown. */
  async listEcosystemsOfScan(
    scanId: string,
    access: ReadAccess,
  ): Promise<Array<{ ecosystem: string; count: number }>> {
    const rows = await this.deps.db.execute<Row<{ ecosystem: string; count: number }>>(sql`
      SELECT c.ecosystem, count(*)::int AS count
      FROM scan_component sc
      JOIN component c ON c.id = sc.component_id
      JOIN project_instance a ON a.id = sc.instance_id
      WHERE sc.scan_id = ${scanId}::uuid AND ${instanceReadableBy("a", access)}
      GROUP BY c.ecosystem
      ORDER BY count DESC, c.ecosystem ASC
    `);
    return rowsOf(rows).map((r) => ({ ecosystem: r.ecosystem, count: Number(r.count) }));
  }

  /** Distinct attribute values across all projects, for filter dropdowns. */
  async listAttributeValues(key: string, scope: ReadScope): Promise<string[]> {
    // One entry per squad or tribe rather than per distinct attribute text, which for an
    // project on two squads would offer "payments, storefront" as a value of its own.
    if (key === "squad" || key === "tribe") {
      const teamRows = await this.deps.db.execute<Row<{ value: string }>>(
        key === "squad"
          ? sql`SELECT DISTINCT t.name AS value
                  FROM squad_project x JOIN squad t ON t.id = x.squad_id
                  JOIN project_instance a ON a.project_id = x.project_id
                 WHERE ${instanceInScope("a", scope)}
                 ORDER BY value ASC LIMIT 500`
          : sql`SELECT DISTINCT t.name AS value
                  FROM tribe_project x JOIN tribe t ON t.id = x.tribe_id
                  JOIN project_instance a ON a.project_id = x.project_id
                 WHERE ${instanceInScope("a", scope)}
                 ORDER BY value ASC LIMIT 500`,
      );
      return rowsOf(teamRows).map((r) => r.value);
    }

    // `key` reaches SQL as a bind parameter, never interpolated.
    const rows = await this.deps.db.execute<Row<{ value: string }>>(sql`
      SELECT DISTINCT a.attributes ->> ${key} AS value
      FROM project_instance a
      WHERE a.attributes ? ${key} AND a.attributes ->> ${key} <> ''
        AND ${instanceInScope("a", scope)}
      ORDER BY value ASC
      LIMIT 500
    `);
    return rowsOf(rows)
      .map((r) => r.value)
      .filter((v): v is string => v !== null);
  }
}

/**
 * Sort clause for a component list - a scan's inventory, or a project's history.
 *
 * Exported and shared by every component table rather than repeated per query: they are
 * the same columns over the same join, and one function is what stops the same header
 * sorting differently on two pages. `c.id` is the unique tail, since a package name
 * repeats across its versions.
 */
export function componentOrderBy(sortBy: ListScanComponentsQuery["sortBy"], dir: SortDirection): SQL {
  const dir_ = direction(dir);
  const nulls = directionNullsLast(dir);
  const byName = sql`lower(c.name) ASC, c.version ASC NULLS LAST`;

  switch (sortBy) {
    case "version":
      return orderBy([sql`c.version ${nulls}`, sql`lower(c.name) ASC`], sql`c.id`);
    case "ecosystem":
      return orderBy([sql`c.ecosystem ${dir_}`, byName], sql`c.id`);
    case "purl":
      return orderBy([sql`c.purl ${nulls}`, byName], sql`c.id`);
    case "name":
    default:
      return orderBy([sql`lower(c.name) ${dir_}`, sql`c.version ASC NULLS LAST`], sql`c.id`);
  }
}

// ---------------------------------------------------------------------------
// Row mapping
// ---------------------------------------------------------------------------

/*
 * Re-exported from lib/rows so the many modules importing them from here keep working.
 * The implementation moved out to break an import cycle with environment.service.
 */
export { rowsOf, type Row } from "../../lib/rows.js";

interface ProjectListRow extends PlatformRow {
  id: string;
  project_id: string;
  environment_id: string;
  environment_name: string;
  name: string;
  status: ProjectInstanceStatus;
  attributes: Attributes | null;
  latest_scan_id: string | null;
  last_scan_at: Date | string | null;
  scan_count: number | string;
  created_at: Date | string;
  created_by_label?: string | null;
  latest_component_count: number | string | null;
  /** Always an array - the aggregate coalesces to `[]` rather than null for an ungrouped app. */
  groups: Array<{ id: string; name: string }> | null;
  /*
    All six are null together when the current build has no summary row, which is the
    "not assessed" state. Typed as `number | string` because the driver returns integers
    as strings on some column types and every other count here is normalised the same way.
  */
  app_findings: number | string | null;
  os_findings: number | string | null;
  app_critical: number | string | null;
  os_critical: number | string | null;
  app_high: number | string | null;
  os_high: number | string | null;
  /** Every severity per half; null on summaries written before it was stored. */
  vuln_counts?: { app?: Partial<Record<string, number>>; os?: Partial<Record<string, number>> } | null;
  app_known_exploited?: number | string | null;
  os_known_exploited?: number | string | null;
  squads?: string[] | null;
  tribes?: string[] | null;
  repositories?: ProjectRepositoryRef[] | null;
  is_stale: boolean;
  total?: number | string;
}

/** Squad and tribe names a project is given to, in name order; for the list's two columns. */
const TEAM_NAMES = sql`
  COALESCE((SELECT array_agg(ts.name ORDER BY lower(ts.name)) FROM squad_project tsp JOIN squad ts ON ts.id = tsp.squad_id
             WHERE tsp.project_id = a.project_id), ARRAY[]::text[]) AS squads,
  COALESCE((SELECT array_agg(tt.name ORDER BY lower(tt.name)) FROM tribe_project ttp JOIN tribe tt ON tt.id = ttp.tribe_id
             WHERE ttp.project_id = a.project_id), ARRAY[]::text[]) AS tribes`;

/**
 * The project's repositories, path order. Project-level (the same in every environment), so keyed
 * on the project; a correlated aggregate like the group chips, so rows are not multiplied.
 */
export const REPOSITORIES = sql`
  COALESCE((SELECT json_agg(json_build_object('id', pr.id, 'serverName', rs.name, 'path', pr.path, 'webUrl', pr.web_url, 'state', pr.state)
                            ORDER BY lower(pr.path))
              FROM project_repository pr JOIN repository_server rs ON rs.id = pr.server_id
             WHERE pr.project_id = a.project_id), '[]'::json) AS repositories`;

/** The first squad or tribe name, for sorting on those columns. */
function FIRST_TEAM(kind: "squad" | "tribe"): SQL {
  return kind === "squad"
    ? sql`SELECT min(fs2.name) FROM squad_project fsp2 JOIN squad fs2 ON fs2.id = fsp2.squad_id WHERE fsp2.project_id = a.project_id`
    : sql`SELECT min(ft2.name) FROM tribe_project ftp2 JOIN tribe ft2 ON ft2.id = ftp2.tribe_id WHERE ftp2.project_id = a.project_id`;
}

/** Every package of a project's current build, in its own dependencies and in its runtime image. */
const PACKAGE_COUNTS = sql`
  LEFT JOIN LATERAL (
    SELECT count(DISTINCT c.id) FILTER (WHERE ${SCOPE_GROUP_EXPR} = 'app')::int AS app_packages,
           count(DISTINCT c.id) FILTER (WHERE ${SCOPE_GROUP_EXPR} = 'os')::int AS os_packages
      FROM scan_component sc
      JOIN component c ON c.id = sc.component_id
     WHERE sc.scan_id = a.latest_scan_id
  ) pk ON TRUE`;

interface ComponentQueryRow {
  id: number | string;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  total?: number | string;
}

interface ScanComponentQueryRow extends ComponentQueryRow {
  kind: string | null;
  paths: string[] | null;
  path_count: number | null;
  layer_id: string | null;
  pulled_in_by: string[] | null;
  pulled_in_by_count: number | null;
  in_image: boolean;
  source_paths: string[] | null;
}

function toIso(value: Date | string | null): string | null {
  if (value === null) return null;
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

/**
 * Findings of the current build, or null when the number is not known.
 *
 * Exported for the unit tests, which is the only way to reach it: the query it belongs to
 * needs a database, while the mapping from "no summary row" to "not assessed" is the part
 * that would break silently and is pure.
 *
 * The three null branches are deliberately not distinguished in the payload. A reader does
 * not act differently on "the sweep has not run yet" than on "scanning is off"; what matters
 * is that neither is reported as zero, because zero is a clean bill of health.
 */
export function toVulnCounts(
  row: Pick<
    ProjectListRow,
    | "app_findings" | "os_findings" | "app_critical" | "os_critical" | "app_high" | "os_high" | "vuln_counts"
    | "app_known_exploited" | "os_known_exploited"
  >,
  vulnEnabled: boolean,
): ProjectVulnCounts | null {
  if (!vulnEnabled) return null;
  // The whole row is absent or present together, so one column decides it.
  if (row.app_findings === null || row.app_findings === undefined) return null;

  const app = Number(row.app_findings);
  const os = Number(row.os_findings ?? 0);
  const side = sides(row);

  return {
    total: app + os,
    app,
    os,
    // Spanning both halves, to match `total`. A critical in the base image is still a
    // critical; which half it came from is what `app` and `os` are for.
    critical: Number(row.app_critical ?? 0) + Number(row.os_critical ?? 0),
    high: Number(row.app_high ?? 0) + Number(row.os_high ?? 0),
    medium: side ? side.app.medium + side.os.medium : null,
    low: side ? side.app.low + side.os.low : null,
    bySide: side,
    exploited: { app: Number(row.app_known_exploited ?? 0), os: Number(row.os_known_exploited ?? 0) },
    packages: null,
  };
}

/** The per-severity counts of each half, or null when the summary predates them. */
function sides(
  row: Pick<ProjectListRow, "app_critical" | "os_critical" | "app_high" | "os_high" | "vuln_counts">,
): ProjectVulnCounts["bySide"] {
  const c = row.vuln_counts;
  if (!c?.app || !c?.os) return null;
  const half = (h: Partial<Record<string, number>>, critical: unknown, high: unknown) => ({
    // The columns are what the rest of the list shows; the JSON adds medium and low.
    critical: Number(critical ?? h.critical ?? 0),
    high: Number(high ?? h.high ?? 0),
    medium: Number(h.medium ?? 0),
    low: Number(h.low ?? 0),
  });
  return { app: half(c.app, row.app_critical, row.app_high), os: half(c.os, row.os_critical, row.os_high) };
}

function toProjectInstanceSummary(row: ProjectListRow, vulnEnabled: boolean): ProjectInstanceSummary {
  return {
    id: row.id,
    projectId: row.project_id,
    environment: { id: row.environment_id, name: row.environment_name },
    name: row.name,
    status: row.status,
    attributes: row.attributes ?? {},
    latestScanId: row.latest_scan_id,
    lastScanAt: toIso(row.last_scan_at),
    latestComponentCount:
      row.latest_component_count === null || row.latest_component_count === undefined
        ? null
        : Number(row.latest_component_count),
    scanCount: Number(row.scan_count),
    vulnerabilities: toVulnCounts(row, vulnEnabled),
    groups: row.groups ?? [],
    squads: row.squads ?? [],
    tribes: row.tribes ?? [],
    repositories: row.repositories ?? [],
    isStale: row.is_stale === true,
    createdAt: toIso(row.created_at)!,
    createdBy: row.created_by_label ?? null,
    // Null when the project has never been scanned. Distinct from a scan
    // whose SBOM revealed no platform, which yields an object of nulls - a
    // scratch image is not the same as no data.
    platform: row.latest_scan_id === null ? null : toScanPlatform(row),
  };
}

/**
 * A scan's component, with where it was found in that scan.
 *
 * `origin` is derived here rather than stored, so the classifier can be corrected in a release
 * without touching the millions of rows in `scan_component`.
 */
function toScanComponentEntry(row: ScanComponentQueryRow): ScanComponentEntry {
  return {
    ...toComponentRef(row),
    location: toComponentLocation(row),
  };
}

function toComponentRef(row: ComponentQueryRow): ComponentRef {
  return {
    // bigint ids cross the wire as strings so they survive JSON round-tripping
    // regardless of how large the component table eventually grows.
    id: String(row.id),
    name: row.name,
    version: row.version,
    ecosystem: row.ecosystem,
    purl: row.purl,
  };
}

export { toIso };
