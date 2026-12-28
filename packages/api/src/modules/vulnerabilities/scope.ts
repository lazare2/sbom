import { instanceInScope, type ReadScope } from "../environments/environment.service.js";
import { sql, type SQL } from "drizzle-orm";
import { ofBuilds } from "../repositories/packages/only.js";
import {
  endedReleasePattern,
  osPackageEcosystems,
  programFileEcosystems,
  severitiesForBuckets,
  undecidedFixAnswers,
  type DashboardSeverityBucket,
  type VulnScope,
} from "@sbom/shared";

/**
 * The application-dependency vs base-image split, defined once.
 *
 * Every count, ranking, filter and snapshot in this feature derives from these two
 * fragments. They exist as shared expressions rather than being written inline at each
 * site because there are a dozen such sites, and two hand-written copies of a
 * four-clause predicate is how a package ends up counted as a dependency in the ranking
 * and as base image in the detail view.
 *
 * The rule, and why it is not simply `kind = 'library'`:
 *
 *   A real Syft SBOM of a Debian image contains one `operating-system` component (the
 *   distro marker, stored as `kind = 'os'`) and roughly fifteen hundred ordinary
 *   `library` components carrying `pkg:deb/debian/...` purls. Those fifteen hundred are
 *   the base image, and they are `kind = 'library'`. Splitting on `kind` alone would
 *   file all of them as application dependencies - and since base-image packages
 *   outnumber real dependencies by around a hundred to one (measured: 2,817 of 2,845
 *   findings), the "application dependencies" ranking would become a base-image-age
 *   ranking wearing the wrong label. Which is the precise outcome the split exists to
 *   prevent.
 */

/** Expression assumed to be available as `c` (the component table alias). */
export const BASE_IMAGE_PREDICATE: SQL = sql`(
  c.kind IN ('os', 'runtime')
  OR lower(c.ecosystem) = ANY(${sql.param([...osPackageEcosystems, ...programFileEcosystems])}::text[])
)`;

export const APP_DEPENDENCY_PREDICATE: SQL = sql`NOT ${BASE_IMAGE_PREDICATE}`;

/**
 * `'app'` / `'os'` label for grouping, matching the two predicates above.
 *
 * Used where a query needs to bucket rows rather than filter them, so a GROUP BY and a
 * WHERE in the same file cannot disagree about which side a package falls on.
 */
export const SCOPE_GROUP_EXPR: SQL = sql`CASE WHEN ${BASE_IMAGE_PREDICATE} THEN 'os' ELSE 'app' END`;

/** Filter for the `scope` query parameter. */
export function scopePredicate(scope: VulnScope): SQL {
  if (scope === "app") return APP_DEPENDENCY_PREDICATE;
  if (scope === "os") return BASE_IMAGE_PREDICATE;
  return sql`TRUE`;
}

/**
 * Severity as a number, 1 (unknown) to 6 (critical). The column is text, so ordering it directly
 * would put critical below low.
 */
export function severityRank(severity: SQL): SQL {
  return sql`array_position(${SEVERITIES_LOWEST_FIRST}, ${severity})`;
}

/**
 * The highest severity in a group of findings.
 *
 * Severity belongs to the finding (`cv.severity`), so packages can differ for one advisory. A place
 * that shows or counts an advisory once takes the highest; counting it per severity without this
 * would count it once as critical and again as high. `over` makes it a window: `OVER (PARTITION BY ...)`.
 */
export function highestSeverity(severity: SQL, over: SQL = sql``): SQL {
  return sql`(${SEVERITIES_LOWEST_FIRST})[max(${severityRank(severity)}) ${over}]`;
}

const SEVERITIES_LOWEST_FIRST = sql.raw(`ARRAY['unknown','negligible','low','medium','high','critical']::text[]`);

/** The CVSS score or vector that goes with `highestSeverity`, in a query grouped by advisory, over `cv`. */
export function highestCvss(column: "cvss_base_score" | "cvss_vector"): SQL {
  return sql`(array_agg(cv.${sql.raw(column)} ORDER BY ${severityRank(sql`cv.severity`)} DESC, cv.cvss_base_score DESC NULLS LAST, cv.cvss_vector)
    FILTER (WHERE cv.cvss_base_score IS NOT NULL OR cv.cvss_vector IS NOT NULL))[1]`;
}

/**
 * Filter for the dashboard's severity buckets, over `cv` (the finding).
 *
 * An empty selection means every severity, and returns `TRUE` rather than a six-way `IN`
 * list. That is not only tidier: `TRUE` is what lets the caller recognise an inert filter
 * and take the pre-aggregated snapshot path instead of joining over findings.
 */
export function severityBucketPredicate(buckets: readonly DashboardSeverityBucket[]): SQL {
  if (buckets.length === 0) return sql`TRUE`;
  return sql`cv.severity = ANY(${sql.param(severitiesForBuckets(buckets))}::text[])`;
}

/**
 * Whether the finding (component, advisory) is malware rather than a vulnerability.
 *
 * Malware a vulnerability scanner reported (a MAL- id, weakness CWE-506, or an issue JFrog Xray
 * flags) is listed under Malicious Packages, with the finding it came from. Every
 * vulnerability list and count leaves such a finding out, so it is never counted twice.
 * Nothing is deleted: when the malicious-package check is switched off, or a marker goes, the
 * row in component_malicious goes and the finding is back without a new sweep.
 */
export function isMalwareFinding(componentExpr: SQL, vulnExpr: SQL): SQL {
  return sql`EXISTS (
    SELECT 1 FROM component_malicious mwf
    WHERE mwf.component_id = ${componentExpr} AND ${vulnExpr} = ANY(mwf.vulnerability_ids)
  )`;
}

/** `isMalwareFinding` over `c` and `v`, negated: the finding counts as a vulnerability. */
export const NOT_MALWARE: SQL = sql`NOT ${isMalwareFinding(sql`c.id`, sql`v.id`)}`;

/**
 * Suppression exclusion, over `v` (vulnerability), `c` (component) and `a` (project). It also
 * leaves out malware findings (`NOT_MALWARE`): neither is counted as an open vulnerability.
 *
 * Lives here rather than beside any one query because it is the rule that decides whether an
 * accepted risk is counted, and it is now asked by three independent readers: the sweep that
 * freezes per-scan summaries, the dashboard's findings-side figures, and a group's distinct
 * advisory count. Two hand-written copies is how a suppressed CVE ends up excluded from one
 * panel and included in the one beside it - which reads as a bug in the suppression feature
 * rather than in the query, and sends whoever investigates to the wrong file.
 *
 * Nullable columns widen the scope rather than narrow it: both ids null suppresses estate-
 * wide, `component_id` limits it to one package version, `instance_id` to one project.
 */
export const NOT_SUPPRESSED: SQL = sql`(NOT EXISTS (
  SELECT 1 FROM vulnerability_suppression sup
  WHERE sup.vulnerability_id = v.id
    AND (sup.expires_at IS NULL OR sup.expires_at > now())
    AND (sup.component_id IS NULL OR sup.component_id = c.id)
    AND (sup.project_id IS NULL OR sup.project_id = a.project_id)
) AND ${NOT_MALWARE})`;

/** A version is named somewhere, but not one to install: `isUndecidedFix` in SQL. `cv` is the finding's row. */
export const undecidedFix = (cv: SQL): SQL => sql`coalesce(${cv}.fix_answer = ANY(${sql.param([...undecidedFixAnswers])}::text[]), false)`;

/**
 * No fix, and waiting is not the answer: the SQL twin of `stepGroup(stepOf(...)) === "decision"` in
 * @sbom/shared, for lists and counts over many projects. `scan` is the build the package was found in.
 */
export function needsDecision(of: { component: SQL; finding: SQL; knownExploited: SQL; scan: SQL | null }): SQL {
  const { component: c, finding: cv } = of;
  const build = of.scan ? sql`(SELECT s2.os_name || '-' || s2.os_version FROM scan s2 WHERE s2.id = ${of.scan})` : sql`NULL`;
  return sql`(${cv}.fix_state <> 'fixed' AND (${of.knownExploited} OR ${cv}.fix_state = 'wont-fix' OR ${undecidedFix(cv)} OR (
    lower(${c}.ecosystem) = ANY(${sql.param([...osPackageEcosystems])}::text[])
    AND coalesce(lower(coalesce(substring(${c}.purl from '[?&]distro=([^&#]+-[0-9][^&#-]*)'), ${build})) ~ ${endedReleasePattern()}::text, false)
  )))`;
}

/** Only the accepted-risk half of `NOT_SUPPRESSED`, for a given instance, for the column that says a finding was accepted. */
export function notAccepted(componentExpr: SQL, vulnExpr: SQL, instanceExpr: SQL | null): SQL {
  const appMatch = instanceExpr
    ? sql`(sup.project_id IS NULL OR sup.project_id = (SELECT project_id FROM project_instance WHERE id = ${instanceExpr}))`
    : sql`sup.project_id IS NULL`;
  return sql`NOT EXISTS (
    SELECT 1 FROM vulnerability_suppression sup
    WHERE sup.vulnerability_id = ${vulnExpr}
      AND (sup.expires_at IS NULL OR sup.expires_at > now())
      AND (sup.component_id IS NULL OR sup.component_id = ${componentExpr})
      AND ${appMatch}
  )`;
}

/**
 * The id an advisory is shown and grouped under: the CVE it is about, else its own id.
 *
 * Its own id first when that is a CVE. Aliases cannot be trusted over it: Debian bulletins link
 * every CVE they fix, so CVE-2026-28387 lists CVE-2026-28388 as an alias although they are two
 * flaws. For the same reason an alias counts only when it is the one CVE named.
 */
export function shownAdvisoryId(id: SQL, aliases: SQL): SQL {
  return sql`CASE
    WHEN ${id} LIKE 'CVE-%' THEN ${id}
    ELSE coalesce((SELECT min(al) FROM unnest(${aliases}) al WHERE al LIKE 'CVE-%' HAVING count(DISTINCT al) = 1), ${id})
  END`;
}

/**
 * Restricts an aggregate to the projects in one group, over the `project_instance` alias given.
 *
 * `TRUE` for no group, which is the same trick `severityBucketPredicate` uses: an inert filter
 * that is still a valid expression means every call site interpolates it unconditionally, and
 * a site that forgot to is a compile error rather than a silently unscoped figure.
 *
 * EXISTS rather than a join, at every site, for a reason that bites specifically here. Several
 * of these queries carry `count(*) OVER ()` for pagination or aggregate over `scan_component`;
 * joining the membership table would multiply each project row by its group count and
 * inflate both. Membership is also indexed from the project side
 * (`project_group_member_instance_idx`), so the EXISTS is a lookup rather than a scan.
 *
 * The alias is passed because these queries do not agree on one - the analytics estate query
 * self-joins as `a2` - and hardcoding `a` would produce a predicate that silently referenced
 * the wrong row.
 *
 * Renamed from `instanceScopePredicate` when environments arrived. The old name described half
 * of what it does, and a name mentioning only groups would hide the estate filter from every
 * reader of the 24 queries that depend on it.
 */
export function instanceScopePredicate(
  groupId: string | null | undefined,
  scope: ReadScope,
  alias = "a",
): SQL {
  /*
    The scope filter is unconditional and comes first. It used to be that this helper
    answered only "is this project in the selected group", and a query that passed no
    group got `TRUE` -- every project in the deployment. Under environments that is a
    query reading somebody else's estate, so there is no longer any argument combination
    that yields an unrestricted predicate.

    Scope is a required parameter rather than an optional one for the same reason: the 20
    call sites for this helper are most of the platform's aggregate queries, and an optional
    parameter is one a refactor can drop without the compiler noticing.

    `instanceInScope` rather than a hand-written estate comparison, so that the viewer's
    project access lands here too. That single substitution is what scopes every
    dashboard figure, every analytics table and every vulnerability ranking to what the
    reader may actually open -- and writing the estate check inline again, which is exactly
    what it said before, would silently leave all twenty of them counting projects the
    reader cannot see.
  */
  const inScope = instanceInScope(alias, scope);
  if (!groupId) return inScope;

  /*
    The group *filter* is a different question from the group *grant* above, and both apply.
    A reader who selects a group they were granted sees that group; one who names a group
    they were not granted sees nothing, because the visibility filter has already removed
    every project the group could have contributed.
  */
  return sql`${inScope} AND EXISTS (
    SELECT 1 FROM project_group_member gm
    WHERE gm.project_id = ${sql.raw(alias)}.project_id AND gm.group_id = ${groupId}::uuid
  )`;
}

/**
 * Whether the advisory `v` was reported as malware for some package: the notice on its page,
 * for whoever reaches it through a link or a search.
 */
export const MALWARE_ADVISORY = sql`EXISTS (
  SELECT 1 FROM component_malicious mwa WHERE v.id = ANY(mwa.vulnerability_ids) AND ${ofBuilds(sql`mwa.component_id`)}
)`;
