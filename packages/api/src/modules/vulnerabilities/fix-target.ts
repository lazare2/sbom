import { isMajorUpgrade, NO_TARGET, type FixTarget } from "@sbom/shared";
import { compareVersions, normalizeVersion } from "./fix-advisor.js";

/**
 * Which version clears a set of findings on one installed version of a package.
 *
 * An advisory names one fixed version per release line. So "newer than the nearest fix" is not
 * enough: 8.0.0 does not clear a flaw that is fixed in 7.7.3 and 8.19.2. `clears` knows that, and
 * the target is raised until every finding with a fix is cleared.
 */
export interface TargetFinding {
  fixState: string;
  fixVersions: readonly string[];
}

const numbers = (v: string): number[] => (normalizeVersion(v) ?? "").replace(/^\d+:/, "").match(/\d+/g)?.map(Number) ?? [];
const majorOf = (v: string | null): number | null => (v === null ? null : (numbers(v)[0] ?? null));

/** How many leading numbers two versions share: 6.2.8 and 6.2.0 share two. */
function shared(a: string, b: string): number {
  const x = numbers(a);
  const y = numbers(b);
  let n = 0;
  while (n < x.length && n < y.length && x[n] === y[n]) n++;
  return n;
}

/** The named fixes newer than what is installed, lowest first. */
export function newerFixes(f: TargetFinding, installed: string | null): string[] {
  return [...new Set(f.fixVersions.map(normalizeVersion).filter((v): v is string => v !== null))]
    .filter((v) => installed === null || compareVersions(v, installed) > 0)
    .sort(compareVersions);
}

/** Whether a version holds the fix: on the same release line as it, or on a newer line than the last one fixed. */
export function clears(version: string, fixes: readonly string[]): boolean {
  const reached = fixes.filter((f) => compareVersions(f, version) <= 0).pop();
  if (reached === undefined) return false;
  const next = fixes.find((f) => compareVersions(f, version) > 0);
  return next === undefined || shared(reached, version) >= shared(next, version);
}

/** The lowest version from `start` up that clears all, raised one named fix at a time. */
function raise(start: string, all: readonly string[][]): string | null {
  let version = start;
  for (let i = 0; i < 100; i++) {
    const open = all.filter((fixes) => !clears(version, fixes));
    if (open.length === 0) return version;
    const next = open.map((fixes) => fixes.find((f) => compareVersions(f, version) > 0));
    if (next.some((v) => v === undefined)) return null;
    version = next.reduce((a, b) => (compareVersions(a!, b!) >= 0 ? a : b))!;
  }
  return null;
}

const highest = (versions: readonly string[]) => versions.reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b));

/** Patch 0, minor 1, major 2. */
function stepSize(from: string, to: string): number {
  const same = shared(from, to);
  return same === 0 ? 2 : same === 1 ? 1 : 0;
}

/** The nearest version that clears every finding that has a fix. Null when none names a usable one. */
export function nearestTarget(findings: readonly TargetFinding[], installed: string | null): string | null {
  const all = findings.filter((f) => f.fixState === "fixed").map((f) => newerFixes(f, installed)).filter((f) => f.length > 0);
  if (all.length === 0) return null;
  const start = highest(all.map((f) => f[0]!));
  return raise(start, all) ?? start;
}

/**
 * The target and what to say about it. `version` is the nearest one, or where the scanner's check of
 * it ended (`FixAdvisorService`), which can be further.
 */
export function describeTarget(findings: readonly TargetFinding[], installed: string | null, version: string | null): FixTarget {
  if (version === null) return NO_TARGET;
  const fixable = findings.filter((f) => f.fixState === "fixed");
  const all = fixable.map((f) => newerFixes(f, installed)).filter((f) => f.length > 0);
  const from = majorOf(installed);
  const to = majorOf(version);
  const major = isMajorUpgrade(installed, version);

  // Another major version than the target, newer, that clears everything as well.
  let newestLine: string | null = null;
  for (const line of [...new Set(all.flat().map(majorOf))].filter((m): m is number => m !== null && to !== null && m > to)) {
    const inLine = all.flatMap((fixes) => fixes.filter((f) => majorOf(f) === line).slice(0, 1));
    const candidate = raise(highest(inLine), all);
    if (candidate !== null && majorOf(candidate) === line && (newestLine === null || compareVersions(candidate, newestLine) > 0)) newestLine = candidate;
  }

  // A smaller step that already helps: named only when it is smaller in kind, not 2.4.0 before 2.4.1.
  let partial: FixTarget["partial"] = null;
  if (installed !== null) {
    for (const v of [...new Set(all.map((f) => f[0]!))].sort(compareVersions)) {
      if (compareVersions(v, version) >= 0 || stepSize(installed, v) >= stepSize(installed, version)) continue;
      const count = all.filter((fixes) => clears(v, fixes)).length;
      if (count < fixable.length && count > (partial?.clears ?? 0)) partial = { version: v, clears: count, of: fixable.length };
    }
  }

  const named = all.length > 0 && all.length === fixable.length;
  return {
    version,
    major,
    noFixIn: major && named && !all.flat().some((v) => majorOf(v) === from) ? `${from}.x` : null,
    newestLine,
    partial,
    belowOne: from === 0 && installed !== null && stepSize(installed, version) >= 1,
  };
}

/** The nearest fix of one finding is in another major version. Never said below 1.0. */
export function isMajorFix(f: TargetFinding, installed: string | null): boolean {
  return f.fixState === "fixed" && isMajorUpgrade(installed, newerFixes(f, installed)[0] ?? null);
}
