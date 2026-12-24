import type { FindingSourceDetail, FixState, VulnScanner, VulnSeverity } from "@sbom/shared";
import { vulnScanners } from "@sbom/shared";
import type { ParsedFinding } from "./grype-output.js";
import { compareVersions } from "./versions.js";

/**
 * Merging what several scanners reported about the same packages.
 *
 * ## When two findings are the same finding
 *
 * When they are against the same component and share a name: the advisory id one scanner
 * uses, or any alias either lists. Grype's GHSA-9qf2-26p9-2q2q with alias CVE-2026-47892,
 * Trivy's CVE-2026-47892 with vendor id GHSA-9qf2-26p9-2q2q and OSV's GHSA-9qf2-26p9-2q2q are
 * one finding.
 *
 * Two guards keep that from over-reaching:
 *
 *   - A CVE links findings only when it is the one CVE a finding is about. An advisory that
 *     covers several (a distro bulletin, the odd multi-CVE GHSA) would otherwise chain
 *     unrelated findings into one and undercount.
 *   - Two findings from the same scanner stay two, whatever their aliases say, with one
 *     exception. Grype reports some flaws twice on one package: under the CVE (from NVD) and
 *     under the GitHub advisory for it. Those two are one finding when the advisory is the
 *     only one that scanner has there for that CVE, and neither names any other CVE.
 *
 * ## Which id the merged finding keeps
 *
 * One with an accepted risk in force, so merging never brings back a flaw somebody accepted
 * under its other id. Then the one the platform already knows, when any of its names is already a stored advisory -
 * so history and links keep pointing at it. Then Grype's, the scanner this
 * platform has always reported under. Then a GHSA, then a CVE.
 *
 * ## What the merged finding says
 *
 * The highest severity any scanner gave. Every fix version any scanner named, lowest first,
 * and "fixed" when any of them names one. The longest description and every alias, CWE and
 * reference. Per-scanner detail is kept in `sources`, so a disagreement stays visible.
 */

export const SEVERITY_RANK: Record<VulnSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  negligible: 1,
  unknown: 0,
};

const ORDER: readonly VulnScanner[] = vulnScanners;

const CVE = /^CVE-\d{4}-\d+$/i;

/** Every name a finding goes by, in its original case. Compare them upper-cased. */
function names(f: ParsedFinding): string[] {
  return [f.vulnerabilityId, ...f.aliases];
}

/** The names that may link this finding to another one; see the module comment. */
function linkKeys(f: ParsedFinding): string[] {
  return linkNames(f.vulnerabilityId, f.aliases);
}

/** The same for any advisory, stored ones included. */
export function linkNames(id: string, aliases: readonly string[]): string[] {
  const all = [...new Set([id, ...aliases])];
  const cves = all.filter((n) => CVE.test(n));
  return all.filter((n) => !CVE.test(n) || cves.length === 1);
}

/**
 * Scanner order, then a scanner's own advisory before its bare CVE record: the advisory is
 * written for the package, and it is the id Grype uses for everything it reports once.
 */
function byPreference(a: ParsedFinding, b: ParsedFinding): number {
  return (
    ORDER.indexOf(a.source) - ORDER.indexOf(b.source) ||
    Number(CVE.test(a.vulnerabilityId)) - Number(CVE.test(b.vulnerabilityId)) ||
    a.vulnerabilityId.localeCompare(b.vulnerabilityId)
  );
}

function mergeFixState(states: FixState[]): FixState {
  if (states.includes("fixed")) return "fixed";
  if (states.includes("wont-fix")) return "wont-fix";
  if (states.includes("not-fixed")) return "not-fixed";
  return "unknown";
}

/**
 * Choose the merged id.
 *
 * `known` maps any upper-cased name to the id of a stored advisory that carries it, as the id
 * or as an alias.
 */
function canonicalId(group: ParsedFinding[], known: ReadonlyMap<string, string>, accepted: ReadonlySet<string>): string {
  const bySource = [...group].sort(byPreference);
  const acceptedOne = bySource.find((f) => accepted.has(f.vulnerabilityId.toUpperCase()));
  if (acceptedOne) return acceptedOne.vulnerabilityId;
  for (const f of bySource) {
    const stored = known.get(f.vulnerabilityId.toUpperCase());
    if (stored) return stored;
  }
  // Through aliases only by the names that may link: a bulletin naming two CVEs must not
  // take the id of the first one, or it lands on that CVE's own finding.
  for (const f of bySource) {
    for (const n of linkKeys(f)) {
      const stored = known.get(n.toUpperCase());
      if (stored) return stored;
    }
  }
  const grype = bySource.find((f) => f.source === "grype");
  if (grype) return grype.vulnerabilityId;
  const all = [...new Set(group.flatMap((f) => [f.vulnerabilityId, ...linkKeys(f)]))].sort();
  return (
    all.find((n) => /^GHSA-/i.test(n)) ??
    all.find((n) => CVE.test(n)) ??
    bySource[0]!.vulnerabilityId
  );
}

function mergeGroup(group: ParsedFinding[], id: string): ParsedFinding {
  const bySource = [...group].sort(byPreference);
  const top = Math.max(...group.map((f) => SEVERITY_RANK[f.severity]));
  const severest = bySource.filter((f) => SEVERITY_RANK[f.severity] === top);
  // The score shown beside a severity should be one that produced it.
  const scored = [...bySource]
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .find((f) => f.cvssBaseScore !== null);
  const epss = bySource.filter((f) => f.epssScore !== null).sort((a, b) => b.epssScore! - a.epssScore!)[0];
  const describedBest = [...bySource].sort((a, b) => (b.description?.length ?? 0) - (a.description?.length ?? 0))[0]!;
  const titled = bySource.find((f) => f.summary !== null);
  const fixVersions = [...new Set(group.flatMap((f) => f.fixVersions))].sort(compareVersions).slice(0, 16);

  const description = describedBest.description;
  const summaryCandidate = titled?.summary ?? null;

  return {
    componentId: group[0]!.componentId,
    vulnerabilityId: id,
    severity: severest[0]!.severity,
    aliases: [...new Set(group.flatMap((f) => [f.vulnerabilityId, ...f.aliases]))].filter((n) => n !== id).sort(),
    cvssBaseScore: scored?.cvssBaseScore ?? null,
    cvssVector: scored?.cvssVector ?? null,
    epssScore: epss?.epssScore ?? null,
    epssPercentile: epss?.epssPercentile ?? null,
    knownExploited: group.some((f) => f.knownExploited),
    description,
    summary: summaryCandidate && summaryCandidate !== description ? summaryCandidate : null,
    cwes: [...new Set(group.flatMap((f) => f.cwes))].sort(),
    dataSource: bySource.find((f) => f.dataSource !== null)?.dataSource ?? null,
    namespace: bySource.find((f) => f.namespace !== null)?.namespace ?? null,
    urls: [...new Set(bySource.flatMap((f) => f.urls))].slice(0, 32),
    fixState: fixVersions.length > 0 ? "fixed" : mergeFixState(group.map((f) => f.fixState)),
    fixVersions,
    matchType: bySource.find((f) => f.matchType !== null)?.matchType ?? null,
    source: bySource[0]!.source,
    affectedRange: bySource.find((f) => f.affectedRange !== null)?.affectedRange ?? null,
    foundBy: [...new Set(bySource.map((f) => f.source))],
    sources: bySource.map(
      (f): FindingSourceDetail => ({
        scanner: f.source,
        advisoryId: f.vulnerabilityId,
        severity: f.severity,
        fixState: f.fixState,
        ...(f.fixReason ? { fixReason: f.fixReason } : {}),
        fixVersions: f.fixVersions,
        affectedRange: f.affectedRange,
      }),
    ),
  };
}

/** The one CVE a finding is about, upper-cased; null when it names none or several. */
function soleCve(f: ParsedFinding): string | null {
  const cves = new Set(names(f).filter((n) => CVE.test(n)).map((n) => n.toUpperCase()));
  return cves.size === 1 ? [...cves][0]! : null;
}

/**
 * Whether two sets of findings on one component may become one finding.
 *
 * Always, unless a scanner would end up in it under two ids. Then only for the one case in
 * the module comment: a CVE record and the only other advisory that scanner has for exactly
 * that CVE, with nothing else in the result naming a different CVE.
 */
function mayMerge(a: ParsedFinding[], b: ParsedFinding[], onComponent: readonly ParsedFinding[]): boolean {
  const all = [...a, ...b];
  for (const scanner of new Set(all.map((f) => f.source))) {
    const own = all.filter((f) => f.source === scanner);
    const ids = new Set(own.map((f) => f.vulnerabilityId.toUpperCase()));
    if (ids.size === 1) continue;
    const cve = soleCve(own[0]!);
    if (cve === null || ids.size !== 2 || !ids.has(cve)) return false;
    if (own.some((f) => soleCve(f) !== cve)) return false;
    if (all.some((f) => names(f).some((n) => CVE.test(n) && n.toUpperCase() !== cve))) return false;
    // Two advisories for one CVE: which of them the CVE record repeats cannot be told.
    const others = new Set(
      onComponent
        .filter((f) => f.source === scanner && names(f).some((n) => n.toUpperCase() === cve))
        .map((f) => f.vulnerabilityId.toUpperCase())
        .filter((id) => id !== cve),
    );
    if (others.size !== 1) return false;
  }
  return true;
}

/**
 * Merge the findings of several scanners into one finding per (component, flaw).
 *
 * `known` maps upper-cased advisory names to stored advisory ids, and `accepted` holds the
 * upper-cased ids with an accepted risk in force - see `canonicalId`. Leave both empty to
 * merge without reference to what is stored.
 */
export function mergeFindings(
  findings: readonly ParsedFinding[],
  known: ReadonlyMap<string, string> = new Map(),
  accepted: ReadonlySet<string> = new Set(),
): ParsedFinding[] {
  const byComponent = new Map<number, ParsedFinding[]>();
  for (const f of findings) {
    const list = byComponent.get(f.componentId);
    if (list) list.push(f);
    else byComponent.set(f.componentId, [f]);
  }

  const out: ParsedFinding[] = [];
  for (const unsorted of byComponent.values()) {
    // Grype first, so its findings anchor the groups the others join.
    const list = [...unsorted].sort(byPreference);
    const groupOf = new Map<ParsedFinding, ParsedFinding[]>(list.map((f) => [f, [f]]));
    const owner = new Map<string, ParsedFinding>();
    for (const f of list) {
      for (const key of linkKeys(f).map((n) => n.toUpperCase())) {
        const first = owner.get(key);
        if (first === undefined) {
          owner.set(key, f);
          continue;
        }
        const a = groupOf.get(first)!;
        const b = groupOf.get(f)!;
        if (a === b || !mayMerge(a, b, list)) continue;
        a.push(...b);
        for (const member of b) groupOf.set(member, a);
      }
    }

    // Groups reported under the id they end up with go first: one that only resolved to that
    // id through an alias gives way to them when the two may not merge.
    const groups = [...new Set(groupOf.values())].map((group) => ({ group, id: canonicalId(group, known, accepted) }));
    const direct = (g: (typeof groups)[number]) => (g.group.some((f) => f.vulnerabilityId === g.id) ? 0 : 1);
    groups.sort((x, y) => direct(x) - direct(y));

    const merged = new Map<string, ParsedFinding[]>();
    for (const { group, id } of groups) {
      const taken = merged.get(id);
      const key = taken && !mayMerge(taken, group, list) ? canonicalId(group, new Map(), new Set()) : id;
      merged.set(key, [...(merged.get(key) ?? []), ...group]);
    }
    for (const [id, group] of merged) out.push(mergeGroup(group, id));
  }
  return out;
}
