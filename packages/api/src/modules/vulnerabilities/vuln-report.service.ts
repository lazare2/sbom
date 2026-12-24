import { compareVersions } from "../../services/scanner/versions.js";
import { listCapSql } from "../../lib/list-detail.js";
import type { ReadScope } from "../environments/environment.service.js";
import { sql, type SQL } from "drizzle-orm";
import {
  EXPANDABLE_LIST_CAP,
  scopeIncludes,
  severitiesForBuckets,
  vulnSeverities,
  type SeverityCounts,
  type TopVulnerableProject,
  type TopVulnerablePackage,
  type VulnerabilityReport,
  type VulnFilterState,
  type VulnScopeTotals,
  type VulnSeverity,
  type FindingSourceDetail,
  type FixState,
} from "@sbom/shared";
import type { ProjectRepositoryRef } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { sourceCoverage } from "../source/coverage.js";
import { REPOSITORIES, rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import { fixOf, looseFinding, looseSteps } from "./package-rows.js";
import {
  instanceScopePredicate,
  NOT_SUPPRESSED,
  SCOPE_GROUP_EXPR,
  scopePredicate,
  severityBucketPredicate,
} from "./scope.js";

/**
 * Estate-wide vulnerability posture, filtered.
 *
 * Lives apart from `AnalyticsService` because it answers a different kind of question:
 * everything there counts SBOM contents, everything here counts what Grype matched
 * against them. Keeping it next to `scope.ts` also keeps the app/base-image split and the
 * queries that depend on it in the same directory.
 *
 * ## Where each figure comes from
 *
 * Two sources, and each figure has exactly one of them - never a fast estimate and a slow
 * exact version of the same number, because the first time those disagreed nobody would
 * be able to say which was right.
 *
 *   Severity counts, projectsAffected, base-image exposure
 *     From `scan_vuln_summary.counts`, one jsonb row per project. It already holds
 *     all six severities for both halves of the split, so a severity filter over estate
 *     totals is arithmetic over one row per project rather than a join across
 *     millions of findings.
 *
 *   fixable, knownExploited, affectedPackages
 *     From the findings tables, because the snapshot stores them as flat scalars that are
 *     not severity-split. Under a severity filter a snapshot value would describe all
 *     severities while the count beside it described four - two numbers on one row that
 *     do not belong to each other. This query runs unconditionally, filter or not: the
 *     estate has always needed it for `affectedPackages` (a package in forty services is
 *     one affected package, not forty, so it cannot be summed from per-scan rows), and
 *     adding two counters to a join that was already happening costs nothing.
 *
 * ## What the filter does not do
 *
 * It never changes the rule that rankings are computed on one half of the split rather
 * than the sum. Measured on a realistic container SBOM, base-image packages were 2,817 of
 * 2,845 findings; a combined ranking is a base-image-age ranking whatever its heading
 * says. So the rankings follow `rankedScope` - application dependencies, unless the
 * filter asks for base image alone, in which case there is no application half left to
 * rank. Every per-row count describes that same half.
 *
 * ## Consistency with the snapshots
 *
 * Every query is restricted to projects that have a `scan_vuln_summary` row, which
 * the sweep only writes once every component in that scan has been matched. Without that
 * restriction the findings-side figures would include half-matched builds while the
 * snapshot-side ones did not, and the two would drift apart on exactly the estates where
 * it matters - the ones in the middle of a sweep.
 */

/** Every severity, for the unfiltered reference figures. */
const ALL_SEVERITIES: readonly VulnSeverity[] = vulnSeverities;


/**
 * Sums selected severities out of one half of the snapshot's jsonb breakdown.
 *
 * The severity names are bound as parameters rather than interpolated. They arrive from a
 * validated enum so injection is not the live risk, but a query built by string
 * concatenation invites the next person to pass something less trustworthy through it.
 */
function jsonbSeveritySum(group: "app" | "os", severities: readonly VulnSeverity[]): SQL {
  if (severities.length === 0) return sql`0`;
  const key = group === "app" ? sql`'app'` : sql`'os'`;
  return sql.join(
    severities.map((severity) => sql`COALESCE((vs.counts->${key}->>${severity}::text)::int, 0)`),
    sql` + `,
  );
}

interface SnapshotRow {
  db_built_at: Date | string | null;
  apps_scanned: number | string;
  apps_pending: number | string;
  apps_affected: number | string;
}

interface TopProjectRow {
  instance_id: string;
  name: string;
  status: string;
  db_built_at: Date | string | null;
  app_findings: number | string;
  os_findings: number | string;
  ranked_critical: number | string;
  ranked_high: number | string;
  ranked_fixable: number | string;
  ranked_kev: number | string;
  ranked_packages: number | string;
  app_packages: number | string;
  app_vulnerable_packages: number | string;
  app_critical_high: number | string;
  app_kev: number | string;
  os_packages: number | string;
  os_vulnerable_packages: number | string;
  os_critical_high: number | string;
  os_kev: number | string;
  app_critical: number | string;
  app_high: number | string;
  app_medium: number | string;
  app_low: number | string;
  os_critical: number | string;
  os_high: number | string;
  os_medium: number | string;
  os_low: number | string;
}

/**
 * Every package in each project's current build, split into its own dependencies and its
 * runtime image - the "of N" beside the vulnerable-package counts. Over `a` (project).
 */
const PACKAGE_TOTALS = sql`
  LEFT JOIN LATERAL (
    SELECT count(DISTINCT c.id) FILTER (WHERE ${SCOPE_GROUP_EXPR} = 'app')::int AS app_packages,
           count(DISTINCT c.id) FILTER (WHERE ${SCOPE_GROUP_EXPR} = 'os')::int AS os_packages
      FROM scan_component sc
      JOIN component c ON c.id = sc.component_id
     WHERE sc.scan_id = a.latest_scan_id
  ) pk ON TRUE`;

/**
 * The ecosystems a base image is built from.
 *
 * Kept here rather than imported from `osPackageEcosystems`, which is a wider list used to
 * classify a package. This is the narrower question of which ecosystems a *coverage probe*
 * reports on, and the two lists moving together by accident would silently change what
 * counts as an unassessable base image.
 */
const OS_ECOSYSTEMS = ["deb", "rpm", "apk"] as const;

export class VulnReportService {
  constructor(
    private readonly deps: {
      db: Database;
      /**
       * Which package ecosystems the active database has no data for.
       *
       * Consulted so a figure whose packages are all in those ecosystems is reported as not
       * assessed rather than as zero. Under Grype this is always empty -- it matches
       * everything it is handed -- so the behaviour below is inert until Xray is selected.
       */
      uncoveredEcosystems: () => Promise<string[]>;
    },
  ) {}

  async report(
    filter: VulnFilterState,
    limit: number,
    scope: ReadScope,
    /** How many projects to rank; the overview lists every one, page by page. */
    projectLimit: number = limit,
  ): Promise<VulnerabilityReport> {
    /*
     * With base image selected alone there is no application half to rank, so the
     * rankings switch to it. With anything else - including "all packages" - they stay on
     * application dependencies, for the reason in the class comment.
     */
    const rankedScope: "app" | "os" = filter.scope === "os" ? "os" : "app";

    const [meta, counts, findingSide, topVulnerableProjects, topVulnerablePackages, exposure, coverage] =
      await Promise.all([
        this.snapshotMeta(filter, scope),
        this.severityCounts(filter, scope),
        this.findingTotals(filter, scope),
        this.topProjects(filter, rankedScope, projectLimit, scope),
        this.topPackages(filter, rankedScope, limit, scope),
        scopeIncludes(filter.scope, "os")
          ? this.baseImageExposure(filter, scope)
          : Promise.resolve(null),
        sourceCoverage(this.deps.db, instanceScopePredicate(filter.group, scope)),
      ]);

    /*
      Whether the base-image half of this report can be believed at all.

      The operating-system ecosystems are the ones the base image is made of. If the active
      database has data for none of them, every figure on that side would be a zero produced
      by not asking -- so the block is withheld rather than filled in.

      Any one of them being covered is enough to report: a mixed estate of Debian and Alpine
      images where only Debian is covered still yields real Debian numbers, and withholding
      those would be its own kind of dishonesty.
    */
    const uncovered = new Set(await this.deps.uncoveredEcosystems());
    const baseImageAssessable = OS_ECOSYSTEMS.some((eco) => !uncovered.has(eco));

    const builtAt = meta.dbBuiltAt;
    const scopeTotals = (group: "app" | "os"): VulnScopeTotals | null =>
      scopeIncludes(filter.scope, group)
        ? {
            counts: counts.filtered[group],
            fixable: findingSide[group].fixable,
            knownExploited: findingSide[group].knownExploited,
            affectedPackages: findingSide[group].affectedPackages,
          }
        : null;

    return {
      dbBuiltAt: builtAt,
      dbAgeHours:
        builtAt === null
          ? null
          : Math.round(((Date.now() - new Date(builtAt).getTime()) / 3_600_000) * 10) / 10,
      projectsScanned: meta.projectsScanned,
      projectsPending: meta.projectsPending,
      filter,
      app: scopeTotals("app"),
      /*
        Null, not zero, when the active database cannot see operating-system packages.

        Xray answers an ecosystem it holds no data for exactly the way it answers a clean
        package: with nothing. Reporting that as a base image with no vulnerabilities is the
        strongest claim this platform can make, made without having looked -- and on a
        container image the OS packages are most of the component list.

        The whole block goes null rather than its numbers going null, so the existing
        "not assessed" rendering applies unchanged everywhere it is shown.
      */
      baseImage: baseImageAssessable ? scopeTotals("os") : null,
      projectsAffected: meta.projectsAffected,
      topVulnerableProjects,
      topVulnerablePackages,
      baseImageExposure: baseImageAssessable ? exposure : null,
      /*
       * Only when something was narrowed. Carrying it unconditionally would duplicate the
       * figures above and invite a reader to compare a number with itself.
       */
      unfiltered: filter.active
        ? { app: counts.unfiltered.app, baseImage: counts.unfiltered.os }
        : null,
      sourceCoverage: coverage,
    };
  }

  /**
   * Coverage and provenance, plus how many projects the filter actually reaches.
   *
   * `projectsPending` is the honest qualifier on everything else: a partially swept
   * estate's totals are a floor, and a catch-up in progress would otherwise read as an
   * improvement in exposure.
   */
  private async snapshotMeta(
    filter: VulnFilterState,
    scope: ReadScope,
  ): Promise<{
    dbBuiltAt: string | null;
    projectsScanned: number;
    projectsPending: number;
    projectsAffected: number;
  }> {
    const severities = severitiesForBuckets(filter.severities);
    const groupIn = instanceScopePredicate(filter.group, scope);

    /*
     * "Reached by the filter" means at least one finding in a selected severity, on a
     * selected side of the split. Summing only the in-scope halves is what makes the
     * figure mean the same thing under every filter.
     */
    const inScope = sql.join(
      [
        ...(scopeIncludes(filter.scope, "app") ? [jsonbSeveritySum("app", severities)] : []),
        ...(scopeIncludes(filter.scope, "os") ? [jsonbSeveritySum("os", severities)] : []),
      ],
      sql` + `,
    );

    const rows = await this.deps.db.execute<Row<SnapshotRow>>(sql`
      WITH current_summaries AS (
        SELECT vs.*
        FROM scan_vuln_summary vs
        JOIN project_instance a ON a.latest_scan_id = vs.scan_id
        WHERE a.status <> 'inactive' AND ${groupIn}
      )
      SELECT
        (SELECT max(db_built_at) FROM current_summaries) AS db_built_at,
        (SELECT count(*) FROM current_summaries)::int AS apps_scanned,
        (SELECT count(*) FROM project_instance a
          WHERE a.status <> 'inactive' AND ${groupIn} AND a.latest_scan_id IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM scan_vuln_summary vs WHERE vs.scan_id = a.latest_scan_id)
        )::int AS apps_pending,
        (SELECT count(*) FROM current_summaries vs WHERE (${inScope}) > 0)::int AS apps_affected
    `);

    const row = rowsOf(rows)[0];
    return {
      dbBuiltAt: toIso(row?.db_built_at ?? null),
      projectsScanned: Number(row?.apps_scanned ?? 0),
      projectsPending: Number(row?.apps_pending ?? 0),
      projectsAffected: Number(row?.apps_affected ?? 0),
    };
  }

  /**
   * Severity totals for both halves, filtered and unfiltered, in one pass.
   *
   * Both come from the same rows, so the filtered figures and the reference figures they
   * are compared against cannot be computed over different populations.
   */
  private async severityCounts(
    filter: VulnFilterState,
    scope: ReadScope,
  ): Promise<{
    filtered: { app: SeverityCounts; os: SeverityCounts };
    unfiltered: { app: SeverityCounts; os: SeverityCounts };
  }> {
    const selected = new Set(severitiesForBuckets(filter.severities));
    const groupIn = instanceScopePredicate(filter.group, scope);


    const columns = (["app", "os"] as const).flatMap((group) =>
      ALL_SEVERITIES.map(
        (severity) =>
          sql`COALESCE(sum(${jsonbSeveritySum(group, [severity])}), 0)::int AS ${sql.identifier(
            `${group}_${severity}`,
          )}`,
      ),
    );

    const rows = await this.deps.db.execute<Row<Record<string, number | string>>>(sql`
      SELECT ${sql.join(columns, sql`, `)}
      FROM scan_vuln_summary vs
      JOIN project_instance a ON a.latest_scan_id = vs.scan_id
      WHERE a.status <> 'inactive' AND ${groupIn}
    `);

    const row = rowsOf(rows)[0] ?? {};
    const read = (group: "app" | "os", onlySelected: boolean): SeverityCounts => {
      const counts = {} as Record<VulnSeverity, number>;
      for (const severity of ALL_SEVERITIES) {
        counts[severity] =
          onlySelected && !selected.has(severity)
            ? 0
            : Number(row[`${group}_${severity}`] ?? 0);
      }
      return counts;
    };

    return {
      filtered: { app: read("app", true), os: read("os", true) },
      unfiltered: { app: read("app", false), os: read("os", false) },
    };
  }

  /**
   * Fix availability, known-exploited status and distinct affected packages.
   *
   * From the findings tables, for the reason in the class comment. Both halves come back
   * regardless of the scope filter - the extra `FILTER` clauses are free once the join has
   * been paid for, and computing them together means the two halves are always counted
   * over one population.
   */
  private async findingTotals(
    filter: VulnFilterState,
    scope: ReadScope,
  ): Promise<
    Record<"app" | "os", { fixable: number; knownExploited: number; affectedPackages: number }>
  > {
    const groupIn = instanceScopePredicate(filter.group, scope);
    const rows = await this.deps.db.execute<
      Row<{
        scope_group: string;
        fixable: number | string;
        known_exploited: number | string;
        affected_packages: number | string;
      }>
    >(sql`
      SELECT
        ${SCOPE_GROUP_EXPR} AS scope_group,
        count(*) FILTER (WHERE cv.fix_state = 'fixed')::int AS fixable,
        count(*) FILTER (WHERE v.known_exploited)::int AS known_exploited,
        count(DISTINCT c.id)::int AS affected_packages
      FROM project_instance a
      JOIN scan_vuln_summary vs ON vs.scan_id = a.latest_scan_id
      JOIN scan_component sc ON sc.scan_id = vs.scan_id
      JOIN component c ON c.id = sc.component_id
      JOIN component_vulnerability cv ON cv.component_id = c.id
      JOIN vulnerability v ON v.id = cv.vulnerability_id
      WHERE a.status <> 'inactive' AND ${groupIn}
        AND ${severityBucketPredicate(filter.severities)}
        AND ${NOT_SUPPRESSED}
      GROUP BY 1
    `);

    const empty = { fixable: 0, knownExploited: 0, affectedPackages: 0 };
    const out: Record<"app" | "os", typeof empty> = { app: { ...empty }, os: { ...empty } };
    for (const row of rowsOf(rows)) {
      const group = row.scope_group === "os" ? "os" : "app";
      out[group] = {
        fixable: Number(row.fixable),
        knownExploited: Number(row.known_exploited),
        affectedPackages: Number(row.affected_packages),
      };
    }
    return out;
  }

  /**
   * Top vulnerable projects.
   *
   * Two paths producing identical row shapes. With no severity filter the per-scan
   * snapshot already holds every figure a row needs, which is one indexed row per
   * project. With a severity filter it does not - the snapshot's `fixable` and
   * `known_exploited` are not severity-split - so the ranking is computed over the
   * findings themselves. Slower, and correct: a row where the findings count is filtered
   * and the fixable count beside it is not would be worse than a slow page.
   */
  private async topProjects(
    filter: VulnFilterState,
    rankedScope: "app" | "os",
    limit: number,
    scope: ReadScope,
  ): Promise<TopVulnerableProject[]> {
    const rows =
      filter.severities.length === 0
        ? await this.topProjectsFromSnapshot(rankedScope, limit, scope, filter.group)
        : await this.topProjectsFromFindings(filter, rankedScope, limit, scope);
    const teams = await this.teamsOf(rows.map((row) => row.instance_id));

    return rows.map((row) => ({
      instanceId: row.instance_id,
      name: row.name,
      status: row.status,
      squads: teams.get(row.instance_id)?.squads ?? [],
      tribes: teams.get(row.instance_id)?.tribes ?? [],
      repositories: teams.get(row.instance_id)?.repositories ?? [],
      /*
       * Null, not zero, for a half the filter excluded. The merged "app / base image"
       * column renders null as an em dash: "not counted" and "counted, found none" are
       * different answers and a dash is the only one of the two that reads as neither.
       */
      findings: scopeIncludes(filter.scope, "app") ? Number(row.app_findings) : null,
      baseImageFindings: scopeIncludes(filter.scope, "os") ? Number(row.os_findings) : null,
      rankedBy: rankedScope,
      critical: Number(row.ranked_critical),
      high: Number(row.ranked_high),
      fixable: Number(row.ranked_fixable),
      knownExploited: Number(row.ranked_kev),
      affectedPackages: Number(row.ranked_packages),
      dbBuiltAt: toIso(row.db_built_at),
      app: scopeIncludes(filter.scope, "app")
        ? {
            packages: Number(row.app_packages),
            vulnerablePackages: Number(row.app_vulnerable_packages),
            findings: Number(row.app_findings),
            criticalHigh: Number(row.app_critical_high),
            bySeverity: {
              critical: Number(row.app_critical),
              high: Number(row.app_high),
              medium: Number(row.app_medium),
              low: Number(row.app_low),
            },
            exploited: Number(row.app_kev),
          }
        : null,
      runtimeImage: scopeIncludes(filter.scope, "os")
        ? {
            packages: Number(row.os_packages),
            vulnerablePackages: Number(row.os_vulnerable_packages),
            findings: Number(row.os_findings),
            criticalHigh: Number(row.os_critical_high),
            bySeverity: {
              critical: Number(row.os_critical),
              high: Number(row.os_high),
              medium: Number(row.os_medium),
              low: Number(row.os_low),
            },
            exploited: Number(row.os_kev),
          }
        : null,
    }));
  }

  /** Squads, tribes and repositories of each project, for the ranking's name and team columns. */
  private async teamsOf(ids: string[]): Promise<Map<string, TeamsAndRepositories>> {
    const out = new Map<string, TeamsAndRepositories>();
    if (ids.length === 0) return out;
    const rows = await this.deps.db.execute<
      Row<{ id: string; squads: string[] | null; tribes: string[] | null; repositories: ProjectRepositoryRef[] | null }>
    >(sql`
      SELECT a.id,
             (SELECT array_agg(s.name ORDER BY s.name) FROM squad_project sp JOIN squad s ON s.id = sp.squad_id
               WHERE sp.project_id = a.project_id) AS squads,
             (SELECT array_agg(t.name ORDER BY t.name) FROM tribe_project tp JOIN tribe t ON t.id = tp.tribe_id
               WHERE tp.project_id = a.project_id) AS tribes,
             ${REPOSITORIES}
      FROM project_instance a
      WHERE a.id = ANY(${sql.param([...new Set(ids)])}::uuid[])
    `);
    for (const r of rowsOf(rows)) out.set(r.id, { squads: r.squads ?? [], tribes: r.tribes ?? [], repositories: r.repositories ?? [] });
    return out;
  }

  private async topProjectsFromSnapshot(
    rankedScope: "app" | "os",
    limit: number,
    /*
      Passed separately because this variant takes no filter: it is the fast path chosen
      precisely when no severity filter is set. The group restriction is not a severity
      filter and must narrow this path too, or selecting a group would leave the ranking
      showing the whole estate while every other card on the page was scoped.
    */
    scope: ReadScope,
    groupId: string | null,
  ): Promise<TopProjectRow[]> {
    const groupIn = instanceScopePredicate(groupId, scope);
    // Column set for the ranked half. The snapshot is symmetric, so this is a choice of
    // prefix rather than two separate queries.
    const ranked =
      rankedScope === "app"
        ? {
            findings: sql`vs.app_findings`,
            critical: sql`vs.app_critical`,
            high: sql`vs.app_high`,
            fixable: sql`vs.app_fixable`,
            kev: sql`vs.app_known_exploited`,
            packages: sql`vs.app_affected_packages`,
          }
        : {
            findings: sql`vs.os_findings`,
            critical: sql`vs.os_critical`,
            high: sql`vs.os_high`,
            fixable: sql`vs.os_fixable`,
            kev: sql`vs.os_known_exploited`,
            packages: sql`vs.os_affected_packages`,
          };
    // The other half breaks ties, so a project with no critical or high of its own still
    // lists above one with nothing at all when its runtime image has them.
    const other =
      rankedScope === "app"
        ? { findings: sql`vs.os_findings`, critical: sql`vs.os_critical`, high: sql`vs.os_high` }
        : { findings: sql`vs.app_findings`, critical: sql`vs.app_critical`, high: sql`vs.app_high` };

    const rows = await this.deps.db.execute<Row<TopProjectRow>>(sql`
      SELECT
        a.id AS instance_id, a.name, a.status, vs.db_built_at,
        vs.app_findings, vs.os_findings,
        ${ranked.critical} AS ranked_critical,
        ${ranked.high} AS ranked_high,
        ${ranked.fixable} AS ranked_fixable,
        ${ranked.kev} AS ranked_kev,
        ${ranked.packages} AS ranked_packages,
        coalesce(pk.app_packages, 0) AS app_packages, vs.app_affected_packages AS app_vulnerable_packages,
        vs.app_critical + vs.app_high AS app_critical_high, vs.app_known_exploited AS app_kev,
        coalesce(pk.os_packages, 0) AS os_packages, vs.os_affected_packages AS os_vulnerable_packages,
        vs.os_critical + vs.os_high AS os_critical_high, vs.os_known_exploited AS os_kev,
        vs.app_critical, vs.app_high,
        coalesce((vs.counts->'app'->>'medium')::int, 0) AS app_medium,
        coalesce((vs.counts->'app'->>'low')::int, 0) AS app_low,
        vs.os_critical, vs.os_high,
        coalesce((vs.counts->'os'->>'medium')::int, 0) AS os_medium,
        coalesce((vs.counts->'os'->>'low')::int, 0) AS os_low
      FROM scan_vuln_summary vs
      JOIN project_instance a ON a.latest_scan_id = vs.scan_id
      ${PACKAGE_TOTALS}
      WHERE a.status <> 'inactive' AND ${groupIn} AND ${ranked.findings} + ${other.findings} > 0
      ORDER BY ${ranked.critical} + ${ranked.high} DESC, ${other.critical} + ${other.high} DESC,
               ${ranked.findings} DESC, a.name ASC
      LIMIT ${limit}
    `);
    return rowsOf(rows);
  }

  private async topProjectsFromFindings(
    filter: VulnFilterState,
    rankedScope: "app" | "os",
    limit: number,
    scope: ReadScope,
  ): Promise<TopProjectRow[]> {
    const groupIn = instanceScopePredicate(filter.group, scope);
    const rows = await this.deps.db.execute<Row<TopProjectRow>>(sql`
      WITH matched AS (
        SELECT
          a.id AS instance_id, a.name, a.status, vs.db_built_at,
          ${SCOPE_GROUP_EXPR} AS scope_group,
          c.id AS component_id, v.known_exploited, cv.severity, cv.fix_state,
          coalesce(pk.app_packages, 0) AS app_packages, coalesce(pk.os_packages, 0) AS os_packages
        FROM project_instance a
        JOIN scan_vuln_summary vs ON vs.scan_id = a.latest_scan_id
        ${PACKAGE_TOTALS}
        JOIN scan_component sc ON sc.scan_id = vs.scan_id
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        WHERE a.status <> 'inactive' AND ${groupIn}
          AND ${severityBucketPredicate(filter.severities)}
          AND ${NOT_SUPPRESSED}
      )
      SELECT
        instance_id, name, status, db_built_at,
        count(*) FILTER (WHERE scope_group = 'app')::int AS app_findings,
        count(*) FILTER (WHERE scope_group = 'os')::int AS os_findings,
        count(*) FILTER (WHERE scope_group = ${rankedScope})::int AS ranked_findings,
        count(*) FILTER (WHERE scope_group = ${rankedScope} AND severity = 'critical')::int AS ranked_critical,
        count(*) FILTER (WHERE scope_group = ${rankedScope} AND severity = 'high')::int AS ranked_high,
        count(*) FILTER (WHERE scope_group = ${rankedScope} AND fix_state = 'fixed')::int AS ranked_fixable,
        count(*) FILTER (WHERE scope_group = ${rankedScope} AND known_exploited)::int AS ranked_kev,
        count(DISTINCT component_id) FILTER (WHERE scope_group = ${rankedScope})::int AS ranked_packages,
        max(app_packages) AS app_packages, max(os_packages) AS os_packages,
        count(DISTINCT component_id) FILTER (WHERE scope_group = 'app')::int AS app_vulnerable_packages,
        count(DISTINCT component_id) FILTER (WHERE scope_group = 'os')::int AS os_vulnerable_packages,
        count(*) FILTER (WHERE scope_group = 'app' AND severity IN ('critical', 'high'))::int AS app_critical_high,
        count(*) FILTER (WHERE scope_group = 'os' AND severity IN ('critical', 'high'))::int AS os_critical_high,
        count(*) FILTER (WHERE scope_group = 'app' AND known_exploited)::int AS app_kev,
        count(*) FILTER (WHERE scope_group = 'os' AND known_exploited)::int AS os_kev,
        count(*) FILTER (WHERE scope_group = 'app' AND severity = 'critical')::int AS app_critical,
        count(*) FILTER (WHERE scope_group = 'app' AND severity = 'high')::int AS app_high,
        count(*) FILTER (WHERE scope_group = 'app' AND severity = 'medium')::int AS app_medium,
        count(*) FILTER (WHERE scope_group = 'app' AND severity = 'low')::int AS app_low,
        count(*) FILTER (WHERE scope_group = 'os' AND severity = 'critical')::int AS os_critical,
        count(*) FILTER (WHERE scope_group = 'os' AND severity = 'high')::int AS os_high,
        count(*) FILTER (WHERE scope_group = 'os' AND severity = 'medium')::int AS os_medium,
        count(*) FILTER (WHERE scope_group = 'os' AND severity = 'low')::int AS os_low,
        count(*) FILTER (WHERE scope_group <> ${rankedScope} AND severity IN ('critical', 'high'))::int AS other_critical_high
      FROM matched
      GROUP BY instance_id, name, status, db_built_at
      HAVING count(*) > 0
      ORDER BY count(*) FILTER (WHERE scope_group = ${rankedScope} AND severity IN ('critical', 'high')) DESC,
               other_critical_high DESC, ranked_findings DESC, name ASC
      LIMIT ${limit}
    `);
    return rowsOf(rows);
  }

  /**
   * Top vulnerable packages in current use.
   *
   * "In use now" is what makes the list actionable: a package version no project
   * still ships is history, not work. Restricted to the ranked half rather than the
   * filter's full scope - with both halves in one list, distribution packages would take
   * every row and the ranking would stop naming anything a team can act on.
   */
  private async topPackages(
    filter: VulnFilterState,
    rankedScope: "app" | "os",
    limit: number,
    scope: ReadScope,
  ): Promise<TopVulnerablePackage[]> {
    const groupIn = instanceScopePredicate(filter.group, scope);
    const rows = await this.deps.db.execute<
      Row<{
        component_id: number | string;
        name: string;
        version: string | null;
        ecosystem: string;
        base_image: boolean;
        findings: number | string;
        critical: number | string;
        high: number | string;
        kev: number | string;
        projects: number | string;
        project_list: string[] | null;
        fix_available: boolean;
        fix_versions: string[] | null;
        purl: string | null;
        fixes: Array<{ id: string; state: FixState; versions: string[]; sources: FindingSourceDetail[] | null; kev: boolean }>;
      }>
    >(sql`
      SELECT
        c.id AS component_id, c.name, c.version, c.ecosystem, c.purl,
        jsonb_agg(DISTINCT jsonb_build_object('id', v.id, 'state', cv.fix_state, 'versions', coalesce(cv.fix_versions, '{}'), 'kev', v.known_exploited,
          'sources', CASE WHEN cv.fix_state = 'wont-fix' THEN cv.source_details END)) AS fixes,
        ${SCOPE_GROUP_EXPR} = 'os' AS base_image,
        count(DISTINCT v.id)::int AS findings,
        count(DISTINCT v.id) FILTER (WHERE cv.severity = 'critical')::int AS critical,
        count(DISTINCT v.id) FILTER (WHERE cv.severity = 'high')::int AS high,
        count(DISTINCT v.id) FILTER (WHERE v.known_exploited)::int AS kev,
        count(DISTINCT a.id)::int AS projects,
        -- Same joins, same WHERE, same grouping as the count directly above, so the
        -- expandable list on the row cannot disagree with the number it opens from.
        (array_agg(DISTINCT a.name ORDER BY a.name))[1:${listCapSql()}] AS project_list,
        bool_or(cv.fix_state = 'fixed') AS fix_available,
        array_remove(array_agg(DISTINCT fv), NULL) AS fix_versions
      FROM component_vulnerability cv
      JOIN vulnerability v ON v.id = cv.vulnerability_id
      JOIN component c ON c.id = cv.component_id
      JOIN scan_component sc ON sc.component_id = c.id
      JOIN scan_vuln_summary vs ON vs.scan_id = sc.scan_id
      JOIN project_instance a ON a.latest_scan_id = sc.scan_id
      LEFT JOIN LATERAL unnest(cv.fix_versions) AS fv ON TRUE
      WHERE a.status <> 'inactive' AND ${groupIn}
        AND ${scopePredicate(rankedScope)}
        AND ${severityBucketPredicate(filter.severities)}
        AND ${NOT_SUPPRESSED}
      GROUP BY c.id, c.name, c.version, c.ecosystem, c.kind, c.purl
      ORDER BY findings DESC, critical DESC, projects DESC, lower(c.name) ASC
      LIMIT ${limit}
    `);

    return rowsOf(rows).map((row) => ({
      componentId: Number(row.component_id),
      name: row.name,
      version: row.version,
      ecosystem: row.ecosystem,
      projectList: row.project_list ?? [],
      baseImage: row.base_image === true,
      findings: Number(row.findings),
      critical: Number(row.critical),
      high: Number(row.high),
      knownExploited: Number(row.kev),
      projects: Number(row.projects),
      fixAvailable: row.fix_available === true,
      fixVersions: [...(row.fix_versions ?? [])].sort(compareVersions).slice(0, 5),
      ...nearestOfPackage(row),
    }));
  }

  /**
   * Base-image exposure, grouped by distribution.
   *
   * The separate home for the 99% of findings that come from base packages. Grouped by
   * image rather than by project because that is the actionable unit: twelve services
   * on Debian 11 are one base-image upgrade, not twelve pieces of work.
   *
   * Read from the jsonb breakdown rather than the snapshot's integer columns so it can
   * follow a severity filter - the integer columns only carry critical and high.
   */
  private async baseImageExposure(
    filter: VulnFilterState,
    scope: ReadScope,
  ): Promise<NonNullable<VulnerabilityReport["baseImageExposure"]>> {
    const severities = severitiesForBuckets(filter.severities);
    const groupIn = instanceScopePredicate(filter.group, scope);
    const selected = jsonbSeveritySum("os", severities);
    const critical = jsonbSeveritySum("os", severities.includes("critical") ? ["critical"] : []);
    const high = jsonbSeveritySum("os", severities.includes("high") ? ["high"] : []);

    const rows = await this.deps.db.execute<
      Row<{
        os_name: string | null;
        os_version: string | null;
        projects: number | string;
        findings: number | string;
        critical: number | string;
        high: number | string;
      }>
    >(sql`
      SELECT
        s.os_name, s.os_version,
        count(DISTINCT a.id)::int AS projects,
        COALESCE(sum(${selected}), 0)::int AS findings,
        COALESCE(sum(${critical}), 0)::int AS critical,
        COALESCE(sum(${high}), 0)::int AS high
      FROM project_instance a
      JOIN scan s ON s.id = a.latest_scan_id
      JOIN scan_vuln_summary vs ON vs.scan_id = s.id
      WHERE a.status <> 'inactive' AND ${groupIn}
      GROUP BY s.os_name, s.os_version
      HAVING COALESCE(sum(${selected}), 0) > 0
      ORDER BY findings DESC, projects DESC
      LIMIT 20
    `);

    return rowsOf(rows).map((row) => ({
      osName: row.os_name,
      osVersion: row.os_version,
      projects: Number(row.projects),
      findings: Number(row.findings),
      critical: Number(row.critical),
      high: Number(row.high),
    }));
  }
}

/** The version that clears every advisory on one package version, as a project's own table works it out. */
function nearestOfPackage(row: {
  component_id: number | string; name: string; version: string | null; ecosystem: string; purl: string | null; base_image: boolean;
  fixes: Array<{ id: string; state: FixState; versions: string[]; sources: FindingSourceDetail[] | null; kev: boolean }>;
}): Pick<TopVulnerablePackage, "nearestFix" | "majorUpgrade" | "noFix"> {
  const { groups, steps } = looseSteps(
    row.fixes.map((f) =>
      looseFinding({
        componentId: Number(row.component_id), name: row.name, version: row.version, ecosystem: row.ecosystem, purl: row.purl,
        side: row.base_image ? "os" : "app", vulnerabilityId: f.id, fixState: f.state, fixVersions: f.versions, sources: f.sources ?? [], knownExploited: f.kev,
      }),
    ),
    null,
  );
  const { versions, majorUpgrade, noFix } = fixOf(groups, steps);
  return { nearestFix: versions[versions.length - 1] ?? null, majorUpgrade, noFix };
}

interface TeamsAndRepositories {
  squads: string[];
  tribes: string[];
  repositories: ProjectRepositoryRef[];
}
