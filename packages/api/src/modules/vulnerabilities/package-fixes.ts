import { sql } from "drizzle-orm";
import type { FindingSourceDetail, FixAnswer, FixDetails, FixRanges, FixState, SmallerStep, VulnSeverity } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Walked, WalkStored } from "./fix-advisor.js";
import { smallerStep } from "./fix-target.js";
import { startsOf } from "./package-rows.service.js";
import { fixOf, looseFinding, looseSteps, openOf, stayingOpen, type RowFinding } from "./package-rows.js";
import { isMalwareFinding, notAccepted, SCOPE_GROUP_EXPR } from "./scope.js";

/** Every finding of some packages, for lists over many projects. A risk accepted for everything is left out. */
export async function findingsOfPackages(db: Database, componentIds: readonly number[]): Promise<Map<number, RowFinding[]>> {
  const out = new Map<number, RowFinding[]>();
  if (componentIds.length === 0) return out;
  const rows = await db.execute<
    Row<{
      component_id: number | string; name: string; version: string | null; ecosystem: string; purl: string | null; side: "app" | "os";
      id: string; severity: VulnSeverity; kev: boolean; fix_state: FixState; fix_versions: string[] | null; sources: FindingSourceDetail[] | null;
      fix_answer: FixAnswer | null; fix_details: FixDetails | null; fix_boundaries: string[] | null; fix_ranges: FixRanges | null;
    }>
  >(sql`
    SELECT c.id AS component_id, c.name, c.version, c.ecosystem, c.purl, ${SCOPE_GROUP_EXPR} AS side,
           v.id, cv.severity, v.known_exploited AS kev, cv.fix_state, cv.fix_versions,
           CASE WHEN cv.fix_state = 'wont-fix' THEN cv.source_details END AS sources,
           cv.fix_answer, cv.fix_details, cv.fix_boundaries, cv.fix_ranges
      FROM component c JOIN component_vulnerability cv ON cv.component_id = c.id JOIN vulnerability v ON v.id = cv.vulnerability_id
     WHERE c.id = ANY(${sql.param([...componentIds])}::bigint[])
       AND NOT ${isMalwareFinding(sql`c.id`, sql`v.id`)} AND ${notAccepted(sql`c.id`, sql`v.id`, null)}
     ORDER BY c.id, v.id
  `);
  for (const r of rowsOf(rows)) {
    const componentId = Number(r.component_id);
    const finding = looseFinding({
      componentId, name: r.name, version: r.version, ecosystem: r.ecosystem, purl: r.purl, side: r.side,
      vulnerabilityId: r.id, severity: r.severity, knownExploited: r.kev === true, fixState: r.fix_state, fixVersions: r.fix_versions ?? [], sources: r.sources ?? [],
      fixAnswer: r.fix_answer, fixDetails: r.fix_details, fixBoundaries: r.fix_boundaries, fixRanges: r.fix_ranges,
    });
    const list = out.get(componentId);
    if (list) list.push(finding);
    else out.set(componentId, [finding]);
  }
  return out;
}

export interface PackageFix {
  /** The version for each installed one, lowest first. Each clears every finding that has a fix. */
  versions: string[];
  majorUpgrade: boolean;
  /** Without a version: why. */
  noFix: string | null;
  /** Vulnerabilities these versions do not clear, because no fix is known. */
  staysOpen: number;
  smallerSteps: SmallerStep[];
}

const urgent = (f: RowFinding) => f.severity === "critical" || f.severity === "high" || f.knownExploited;

/**
 * What to show as "Fixed in" for lists that are about some findings of a package, such as the critical
 * ones. Whether there is a fix is about those; the version named has to clear all others with a fix too,
 * and is the one a project's own table names: `walk` is the scanner's check of it, from stored answers.
 */
export async function fixesForAll<K>(
  wanted: ReadonlyMap<K, { all: readonly RowFinding[]; listed: (f: RowFinding) => boolean }>,
  walk: WalkStored | undefined,
): Promise<Map<K, PackageFix>> {
  const entries = [...wanted].map(([key, { all, listed }], i) => {
    const about = looseSteps(all.filter(listed), null);
    const fixable = new Set(about.groups.filter((g) => g.findings.some((f) => f.fixState === "fixed")).flatMap((g) => g.findings.map((f) => f.componentId)));
    // One package can be in two lists with other findings: its key is made apart for each.
    const { groups } = looseSteps(all, null);
    const { steps } = looseSteps(all.filter((f) => fixable.has(f.componentId)), null);
    return { key, about, fixable, steps, groups: groups.map((g) => ({ ...g, key: `${i}|${g.key}` })) };
  });
  const starts = entries.flatMap((e) => (e.fixable.size === 0 ? [] : startsOf(e.groups)));
  const walked: ReadonlyMap<string, Walked> = walk && starts.length > 0 ? await walk(starts) : new Map();

  return new Map(entries.map(({ key, about, fixable, steps, groups }): [K, PackageFix] => {
    if (fixable.size === 0) return [key, { ...fixOf(about.groups, about.steps), staysOpen: 0, smallerSteps: [] }];
    const open = groups.map((g) => ({ ...g, nearest: walked.get(g.key)?.version ?? g.nearest }));
    const named = open.filter((g) => g.findings.some((f) => fixable.has(f.componentId)));
    const fix = fixOf(named, steps);
    const left = open.flatMap((g) => (g.nearest === null ? g.findings : stayingOpen(g, g.nearest, walked.get(g.key)?.left)));
    return [key, {
      ...fix,
      staysOpen: fix.versions.length === 0 ? 0 : new Set(left.map((f) => f.vulnerabilityId)).size,
      smallerSteps: named.flatMap((g) => (g.place === "os" || g.place === "tool" ? [] : (smallerStep(openOf(g), g.version, g.nearest, urgent) ?? []))),
    }];
  }));
}
