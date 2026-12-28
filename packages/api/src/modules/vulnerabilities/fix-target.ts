import { isMajorUpgrade, NO_TARGET, type Availability, type FixDetails, type FixRanges, type FixTarget, type SmallerStep } from "@sbom/shared";
import { knownOutside } from "../../services/scanner/ranges.js";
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
  /** Versions that may be offered. */
  fixVersions: readonly string[];
  /** Every version named as fixed, offered or not. Null or absent: the same. */
  fixBoundaries?: readonly string[] | null;
  /** The affected ranges, where the advisory gives this package no fixed version, or the finding has no fix. */
  fixRanges?: FixRanges | null;
  /** What is known about versions that are named and not offered. */
  fixDetails?: FixDetails | null;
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

const rangesOf = ({ fixRanges: r }: TargetFinding) => (r ? [...r.own, ...r.owner, ...(r.record ?? [])] : []);

/**
 * Whether a finding without a fix is gone in `version`. The scanners not reporting it is not enough:
 * they know nothing after a "last affected" version. It has to be outside every affected range too.
 */
export function goneIn(f: TargetFinding & { vulnerabilityId: string }, version: string, left: ReadonlySet<string> | null | undefined): boolean {
  if (!left || left.has(f.vulnerabilityId)) return false;
  const ranges = rangesOf(f);
  return ranges.length > 0 && knownOutside(version, ranges, ranges.flatMap((r) => r.fixed ?? []));
}

/** What a version has to meet for one finding. */
export interface FixRule {
  /** The versions that may be offered, lowest first. */
  offered: string[];
  clears(version: string): boolean;
}

export function ruleOf(f: TargetFinding, installed: string | null): FixRule {
  const offered = newerFixes(f, installed);
  const named = f.fixBoundaries ? newerFixes({ ...f, fixVersions: f.fixBoundaries }, installed) : offered;
  const ranges = rangesOf(f);
  return {
    offered,
    clears: (version) =>
      offered.some((v) => compareVersions(v, version) === 0) ||
      // The advisory gives this package no fixed version: a version nobody names has to be known as not affected.
      (clears(version, named) && (ranges.length === 0 || knownOutside(version, ranges, named))),
  };
}

/** The lowest version from `start` up that clears all, raised one offered fix at a time. Null when none is known. */
export function raise(start: string, all: readonly FixRule[]): string | null {
  const clearsAll = (version: string) => all.every((r) => r.clears(version));
  let version: string | undefined = start;
  for (let i = 0; i < 100 && version !== undefined; i++) {
    const at: string = version;
    const open = all.filter((r) => !r.clears(at));
    if (open.length === 0) return at;
    const next = open.map((r) => r.offered.find((f) => compareVersions(f, at) > 0));
    version = next.includes(undefined) ? undefined : (next as string[]).reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b));
  }
  // One finding names nothing higher, but a version offered for another can clear it too.
  return [...new Set(all.flatMap((r) => r.offered))].filter((v) => compareVersions(v, start) > 0).sort(compareVersions).find(clearsAll) ?? null;
}

const highest = (versions: readonly string[]) => versions.reduce((a, b) => (compareVersions(a, b) >= 0 ? a : b));

/** Patch 0, minor 1, major 2. */
function stepSize(from: string, to: string): number {
  const same = shared(from, to);
  return same === 0 ? 2 : same === 1 ? 1 : 0;
}

/** The rules of the findings that name a version. */
export const rulesOf = (findings: readonly TargetFinding[], installed: string | null): FixRule[] =>
  findings.filter((f) => f.fixState === "fixed").map((f) => ruleOf(f, installed)).filter((r) => r.offered.length > 0);

/** The nearest version that clears every finding that has a fix. Null when none names a usable one, or none clears all. */
export function nearestTarget(findings: readonly TargetFinding[], installed: string | null): string | null {
  const all = rulesOf(findings, installed);
  return all.length === 0 ? null : raise(highest(all.map((r) => r.offered[0]!)), all);
}

/**
 * What to say about the installed major version when nothing in it is offered. A version of it can be
 * named all the same, by a scanner or the vendor's record: then "no fix exists" would not be true.
 * Null: say nothing, the own repository has one and the details name it.
 */
function lineWithoutFix(findings: readonly TargetFinding[], installed: string | null, line: number | null): Pick<FixTarget, "noFixIn" | "noFixInWhy"> {
  const states: Array<Availability | undefined> = [];
  for (const { fixDetails: d } of findings) {
    const known = d?.availability ?? [];
    const versions = new Set([...known.map((a) => a.version), ...(d?.record?.versions ?? [])]);
    for (const v of versions) {
      if (majorOf(v) === line && (installed === null || compareVersions(v, installed) > 0)) states.push(known.find((a) => a.version === v)?.state);
    }
  }
  if (states.includes("own")) return { noFixIn: null };
  const noFixIn = `${line}.x`;
  if (states.length === 0) return { noFixIn };
  return { noFixIn, noFixInWhy: states.every((s) => s === "not-public" || s === "withdrawn") ? "not-public" : "not-checked" };
}

/**
 * The target and what to say about it. `version` is the nearest one, or where the scanner's check of
 * it ended (`FixAdvisorService`), which can be further.
 */
export function describeTarget(findings: readonly TargetFinding[], installed: string | null, version: string | null): FixTarget {
  const fixable = findings.filter((f) => f.fixState === "fixed");
  const all = rulesOf(fixable, installed);
  if (version === null) return all.length > 0 ? { ...NO_TARGET, noCommon: true } : NO_TARGET;
  const offered = all.flatMap((r) => r.offered);
  const from = majorOf(installed);
  const to = majorOf(version);
  const major = isMajorUpgrade(installed, version);

  // Another major version than the target, newer, that clears everything as well.
  let newestLine: string | null = null;
  for (const line of [...new Set(offered.map(majorOf))].filter((m): m is number => m !== null && to !== null && m > to)) {
    const inLine = all.flatMap((r) => r.offered.filter((f) => majorOf(f) === line).slice(0, 1));
    const candidate = raise(highest(inLine), all);
    if (candidate !== null && majorOf(candidate) === line && (newestLine === null || compareVersions(candidate, newestLine) > 0)) newestLine = candidate;
  }

  // A smaller step that already helps: named only when it is smaller in kind, not 2.4.0 before 2.4.1.
  let partial: FixTarget["partial"] = null;
  if (installed !== null) {
    for (const v of [...new Set(all.map((r) => r.offered[0]!))].sort(compareVersions)) {
      if (compareVersions(v, version) >= 0 || stepSize(installed, v) >= stepSize(installed, version)) continue;
      const count = all.filter((r) => r.clears(v)).length;
      if (count < fixable.length && count > (partial?.clears ?? 0)) partial = { version: v, clears: count, of: fixable.length };
    }
  }

  const named = all.length > 0 && all.length === fixable.length;
  return {
    version,
    major,
    ...(major && named && !offered.some((v) => majorOf(v) === from) ? lineWithoutFix(fixable, installed, from) : { noFixIn: null }),
    newestLine,
    partial,
    belowOne: from === 0 && installed !== null && stepSize(installed, version) >= 1,
  };
}

/** Whether a finding names a fix that is newer than what is installed. The others stay open whatever version is taken. */
export const hasFix = (f: TargetFinding, installed: string | null): boolean => f.fixState === "fixed" && newerFixes(f, installed).length > 0;

/** A version before `version`, by more than its last number, that clears every urgent finding with a fix. Or null. */
export function smallerStep<T extends TargetFinding>(findings: readonly T[], installed: string | null, version: string | null, urgent: (f: T) => boolean): SmallerStep | null {
  if (installed === null || version === null) return null;
  const all = rulesOf(findings, installed);
  const first = nearestTarget(findings.filter(urgent), installed);
  if (first === null || compareVersions(first, version) >= 0 || stepSize(first, version) === 0) return null;
  const count = all.filter((r) => r.clears(first)).length;
  return count < all.length ? { from: installed, version: first, clears: count, of: all.length } : null;
}

/** The nearest fix of one finding is in another major version. Never said below 1.0. */
export function isMajorFix(f: TargetFinding, installed: string | null): boolean {
  return f.fixState === "fixed" && isMajorUpgrade(installed, newerFixes(f, installed)[0] ?? null);
}
