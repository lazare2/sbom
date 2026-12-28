import type { AffectedRange } from "@sbom/shared";
import { compareVersions } from "./versions.js";

/** Versions against the affected ranges of an advisory. Where something is not sure, the version counts as affected. */

const PRE_RELEASE = /(?:^|[\d.\-_+])(?:alpha|beta|rc|cr|pre|preview|dev|snapshot|milestone|m|a|b)(?:[\d.\-_+]|$)/i;
export const isPreRelease = (version: string): boolean => PRE_RELEASE.test(version);
export const same = (a: string, b: string): boolean => compareVersions(a, b) === 0;
/** 13.0 and 13.0.0, 15.1.5 and 15.1.5.Final: only where taking them as one gives the weaker answer. */
const plainVersion = (v: string) => v.trim().replace(/^v(?=\d)/i, "").replace(/\.(?:final|release|ga)$/i, "").replace(/(?:\.0)+$/, "");
export const aboutSame = (a: string, b: string) => same(plainVersion(a), plainVersion(b));

/** 4.0 for 4.0.10. */
export const releaseLine = (version: string): string => (version.replace(/^\d+:/, "").match(/\d+/g) ?? []).slice(0, 2).map(Number).concat(0).slice(0, 2).join(".");

/** Null: the two have no order. */
export type Compare = (a: string, b: string) => number | null;

export function isInside(version: string, r: AffectedRange, compare: Compare = compareVersions): boolean {
  // "From 1.0.0" and "up to 1.0" hold 1.0 and 1.0.0 both, although the one is written longer.
  if (r.from !== null && !aboutSame(version, r.from) && (compare(version, r.from) ?? 0) < 0) return false;
  if (r.from !== null && r.above && (compare(version, r.from) === 0 || aboutSame(version, r.from))) return false;
  if (r.fixed !== undefined) return (compare(version, r.fixed) ?? -1) < 0;
  return r.last === undefined || aboutSame(version, r.last) || (compare(version, r.last) ?? 0) <= 0;
}

/**
 * Whether a version is known to be outside every range. After a "last affected" version nothing is
 * known on its release line, unless a version named as fixed there has been reached.
 */
export function knownOutside(version: string, ranges: readonly AffectedRange[], named: readonly string[], compare: Compare = compareVersions): boolean {
  return ranges.every((r) => {
    if (isInside(version, r, compare)) return false;
    if (r.last === undefined || (compare(version, r.last) ?? 0) < 0 || releaseLine(version) !== releaseLine(r.last)) return true;
    return named.some((f) => releaseLine(f) === releaseLine(version) && (compare(f, version) ?? 1) <= 0);
  });
}
