import { sql } from "drizzle-orm";
import type { FixRanges, VulnSeverity } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import { planPackages, type FixAdvisorService, type Walked, type WalkStart } from "./fix-advisor.js";
import type { PackageRowsService } from "./package-rows.service.js";
import { goneIn } from "./fix-target.js";
import { isMalwareFinding, scopePredicate } from "./scope.js";

/**
 * The one recommended version per package, in one environment.
 *
 * For the package page, which speaks about every project at once. A project's own table, action plan and
 * recommendations name its nearest version instead (`fix-target.ts`), which can be lower: the lowest version that clears every advisory with a fix reported
 * against any version of the package in a current build anywhere in the environment, and never
 * below the newest version already shipped there (recommending it would be advising a
 * downgrade). Accepted risks do not lower it: a risk accepted in one project is not a reason to
 * recommend a version that is still affected for the next one.
 *
 * Reads every project in the environment, not only those the reader may open: the answer is a
 * version number, and it has to be the same for everybody who asks.
 */
export interface Recommendation {
  version: string | null;
  /**
   * True when the version was put to the scanner and nothing with a fix remains against it.
   * False when the scanner could not be asked: the version then clears what is reported today
   * but may itself be affected.
   */
  checked: boolean;
  /** Fixes are named, but no version is known to clear them all. */
  noCommon: boolean;
  /** Advisories with a fix that the version clears. */
  clears: number;
  /** Advisories with no fix anywhere: no version clears these. */
  withoutFix: number;
  /** Those that stay open at `version`: only what is known to be gone there is left out (`goneIn`). */
  staysOpen: number;
}

export function packageKey(ecosystem: string, name: string): string {
  return `${ecosystem.toLowerCase()}:${name.toLowerCase()}`;
}

export async function recommendedVersions(
  db: Database,
  environmentId: string,
  packages: ReadonlyArray<{ ecosystem: string; name: string }>,
  /** Walks candidates forward through the scanner (FixAdvisorService.walkMany). */
  walk?: (packages: readonly WalkStart[]) => Promise<Map<string, Walked>>,
): Promise<Map<string, Recommendation>> {
  const out = new Map<string, Recommendation>();
  if (packages.length === 0) return out;
  const keys = [...new Set(packages.map((p) => packageKey(p.ecosystem, p.name)))];
  const rows = await db.execute<
    Row<{
      component_id: number | string;
      name: string;
      version: string | null;
      ecosystem: string;
      purl: string | null;
      vulnerability_id: string;
      severity: VulnSeverity;
      known_exploited: boolean;
      fix_state: string;
      fix_versions: string[] | null;
      fix_boundaries: string[] | null;
      fix_ranges: FixRanges | null;
    }>
  >(sql`
    SELECT DISTINCT c.id AS component_id, c.name, c.version, c.ecosystem, c.purl,
           v.id AS vulnerability_id, cv.severity, v.known_exploited, cv.fix_state, cv.fix_versions, cv.fix_boundaries, cv.fix_ranges
      FROM project_instance a
      JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
      JOIN component c ON c.id = sc.component_id
      JOIN component_vulnerability cv ON cv.component_id = c.id
      JOIN vulnerability v ON v.id = cv.vulnerability_id
     WHERE a.environment_id = ${environmentId}::uuid
       AND a.status <> 'inactive'
       AND NOT ${isMalwareFinding(sql`c.id`, sql`v.id`)}
       AND lower(c.ecosystem) || ':' || lower(c.name) = ANY(${sql.param(keys)}::text[])
  `);
  /** The same advisory on several installed versions: each has its own ranges. */
  const reported = new Map<string, Parameters<typeof goneIn>[0][]>();
  for (const r of rowsOf(rows)) {
    const key = `${packageKey(r.ecosystem, r.name)}|${r.vulnerability_id}`;
    reported.set(key, [...(reported.get(key) ?? []), { vulnerabilityId: r.vulnerability_id, fixState: r.fix_state, fixVersions: [], fixRanges: r.fix_ranges }]);
  }
  const plans = planPackages(
    rowsOf(rows).map((r) => ({
      componentId: Number(r.component_id),
      name: r.name,
      version: r.version,
      ecosystem: r.ecosystem,
      purl: r.purl,
      origin: "app" as const,
      vulnerabilityId: r.vulnerability_id,
      severity: r.severity,
      knownExploited: r.known_exploited === true,
      fixState: r.fix_state,
      fixVersions: r.fix_versions ?? [],
      fixBoundaries: r.fix_boundaries,
      fixRanges: r.fix_ranges,
    })),
  );
  /*
    The minimum clears what is reported today; it can itself be affected by advisories that never
    applied to the versions in use. So, as on the Recommendations tab, it is put to the scanner and
    moved forward while something with a later fix remains.
  */
  const walkable = plans
    .filter((p) => p.minimumVersion !== null && p.purl !== null)
    .map((p) => ({ key: p.key, name: p.name, ecosystem: p.ecosystem, purl: p.purl!, start: p.minimumVersion!, lift: p.lift }));
  const walked = walk ? await walk(walkable) : new Map<string, Walked>();
  for (const plan of plans) {
    const w = walked.get(plan.key);
    const unfixed = [...new Set(plan.advisories.filter((a) => a.fixedIn === null).map((a) => a.vulnerabilityId))];
    const version = w?.version ?? plan.minimumVersion;
    out.set(plan.key, {
      version,
      checked: w?.checked ?? false,
      clears: plan.minimumVersion === null ? 0 : new Set(plan.advisories.filter((a) => a.fixedIn !== null).map((a) => a.vulnerabilityId)).size,
      noCommon: plan.noCommon,
      withoutFix: unfixed.length,
      staysOpen: version === null ? 0 : unfixed.filter((id) => !(reported.get(`${plan.key}|${id}`) ?? []).every((f) => goneIn(f, version, w?.left))).length,
    });
  }
  return out;
}

/**
 * Checks the recommended version of every application package in every environment, so the action
 * plans and package pages find their answers stored. One batch per environment: a scanner run is
 * mostly loading its database, so the whole estate costs about what one project does.
 */
export async function checkAllRecommendations(db: Database, walk: FixAdvisorService["walkMany"], packageRows: Pick<PackageRowsService, "startsOf">): Promise<void> {
  const rows = await db.execute<Row<{ environment_id: string; ecosystem: string; name: string }>>(sql`
    SELECT DISTINCT a.environment_id, c.ecosystem, c.name
      FROM project_instance a
      JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
      JOIN component c ON c.id = sc.component_id
     WHERE a.status <> 'inactive'
       AND ${scopePredicate("app")}
       AND EXISTS (SELECT 1 FROM component_vulnerability cv WHERE cv.component_id = c.id)
  `);
  const byEnvironment = new Map<string, Array<{ ecosystem: string; name: string }>>();
  for (const r of rowsOf(rows)) {
    const list = byEnvironment.get(r.environment_id);
    if (list) list.push(r);
    else byEnvironment.set(r.environment_id, [r]);
  }
  for (const [environmentId, packages] of byEnvironment) await recommendedVersions(db, environmentId, packages, walk);

  // Each project's own nearest versions, which its table and action plan name. Asked together, each once.
  const builds = await db.execute<Row<{ id: string; scan_id: string }>>(sql`
    SELECT id, latest_scan_id AS scan_id FROM project_instance WHERE status <> 'inactive' AND latest_scan_id IS NOT NULL
  `);
  const starts = new Map<string, WalkStart>();
  for (const b of rowsOf(builds)) {
    for (const s of await packageRows.startsOf(b.scan_id, b.id)) starts.set(`${s.purl} ${s.start}`, { ...s, key: `${s.purl} ${s.start}` });
  }
  await walk([...starts.values()]);
}
