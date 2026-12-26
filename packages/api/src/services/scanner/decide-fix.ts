import type { AffectedRange, FixAnswer, FixDetails, FixedElsewhere, FixRanges, FixRelation, FixState } from "@sbom/shared";
import { osvPackage, packageNameKey, type AdvisoryRecord, type PackageName } from "./advisories.js";
import { compareVersions, upgradeFixes } from "./versions.js";

/**
 * Which fix a finding gets, and where it comes from.
 *
 * Pure: what the scanners said, the advisory, and later the vendor's CVE record and the published
 * versions go in; the answer comes out. A version that is too low is the worst mistake, because it
 * looks fixed and is not. In doubt this gives the weaker answer.
 *
 * A scanner's fix always wins, and an operating system package keeps its distribution's answer.
 */
export interface FixInput {
  /** The scanners' answers put together, before the description is read. */
  base: { state: FixState; versions: readonly string[] };
  /** What the description names for the installed major version. */
  described: string | null;
  installed: string | null;
  purl: string | null;
  /** OSV's records about this finding. Empty when they are not known. */
  advisories: readonly AdvisoryRecord[];
}

/** What a source could not be asked about. Never the same as "no". */
export type NotChecked = "not-checked";

export interface FixSources {
  /** The switch "Use fixes named for other packages of the same advisory". */
  otherPackages: boolean;
  /** Keys (`packageNameKey`) of packages on the malicious list: never suggested. */
  malicious: ReadonlySet<string>;
  /** Fixed versions the vendor's CVE record names, when the record is about this package. */
  cveRecord: NotChecked | { fixed: readonly string[] };
  /** Whether this package itself is published in a version. */
  published: NotChecked | ((version: string) => boolean);
}

export const NO_SOURCES: FixSources = { otherPackages: false, malicious: new Set(), cveRecord: "not-checked", published: "not-checked" };

export interface FixDecision {
  answer: FixAnswer | null;
  state: FixState;
  /** Versions that may be offered. */
  versions: string[];
  boundaries: string[] | null;
  ranges: FixRanges | null;
  details: FixDetails | null;
}

/** Shown in the details; the rest is counted. */
const MAX_PACKAGES = 5;
const MAX_VERSIONS = 6;

const PRE_RELEASE = /(?:^|[\d.\-_+])(?:alpha|beta|rc|cr|pre|preview|dev|snapshot|milestone|m|a|b)(?:[\d.\-_+]|$)/i;
export const isPreRelease = (version: string): boolean => PRE_RELEASE.test(version);
const same = (a: string, b: string): boolean => compareVersions(a, b) === 0;
/** 13.0 and 13.0.0, 15.1.5 and 15.1.5.Final: only where taking them as one gives the weaker answer. */
const plainVersion = (v: string) => v.trim().replace(/^v(?=\d)/i, "").replace(/\.(?:final|release|ga)$/i, "").replace(/(?:\.0)+$/, "");
const aboutSame = (a: string, b: string) => same(plainVersion(a), plainVersion(b));

/** 4.0 for 4.0.10. */
export const releaseLine = (version: string): string => (version.replace(/^\d+:/, "").match(/\d+/g) ?? []).slice(0, 2).map(Number).concat(0).slice(0, 2).join(".");

export function isInside(version: string, r: AffectedRange): boolean {
  if (r.from !== null && compareVersions(version, r.from) < 0) return false;
  if (r.fixed !== undefined) return compareVersions(version, r.fixed) < 0;
  return r.last === undefined || compareVersions(version, r.last) <= 0;
}

/**
 * Whether a version is known to be outside every range. After a "last affected" version nothing is
 * known on its release line, unless a version named as fixed there has been reached.
 */
export function knownOutside(version: string, ranges: readonly AffectedRange[], named: readonly string[]): boolean {
  return ranges.every((r) => {
    if (isInside(version, r)) return false;
    if (r.last === undefined || compareVersions(version, r.last) < 0 || releaseLine(version) !== releaseLine(r.last)) return true;
    return named.some((f) => releaseLine(f) === releaseLine(version) && compareVersions(f, version) <= 0);
  });
}

const owners: Record<string, (name: string) => string | null> = {
  Maven: (n) => n.split(":")[0]!,
  npm: (n) => (n.startsWith("@") ? n.split("/")[0]!.toLowerCase() : null),
  NuGet: (n) => (n.includes(".") ? n.toLowerCase().split(".").slice(0, 2).join(".") : null),
};
const lastPart = (p: PackageName) => {
  const name = p.ecosystem === "Go" ? modulePath(p.name) : p.name;
  return name.slice(Math.max(name.lastIndexOf("/"), name.lastIndexOf(":")) + 1).toLowerCase();
};
/** A Go module without its major version suffix. */
const modulePath = (name: string) => name.replace(/\/v\d+$/, "");

function relationOf(own: PackageName, other: PackageName, onlyLastAffected: boolean): FixRelation {
  if (own.ecosystem !== other.ecosystem) return "other";
  if (own.ecosystem === "Go" && modulePath(own.name) === modulePath(other.name)) return "module-path";
  const owner = owners[own.ecosystem];
  const mine = owner?.(own.name) ?? null;
  const sameOwner = mine !== null && mine === owner!(other.name);
  if (!sameOwner && onlyLastAffected && lastPart(own) === lastPart(other)) return "renamed";
  return sameOwner ? "same-owner" : "other";
}

const PREFERENCE: readonly FixRelation[] = ["module-path", "renamed", "same-owner", "other"];

export function decideFix(input: FixInput, sources: FixSources): FixDecision {
  const { base, installed } = input;
  const own = osvPackage(input.purl);
  const plain = (answer: FixAnswer | null, versions: readonly string[], state: FixState = base.state): FixDecision => ({
    answer, state, versions: [...versions], boundaries: null, ranges: null, details: null,
  });
  if (own === null || base.state === "wont-fix") {
    // A distribution's package, or one no advisory can be about: today's answer.
    if (base.versions.length > 0 || base.state === "wont-fix" || input.described === null) return plain(null, base.versions);
    return plain("description", [input.described], "fixed");
  }

  // ---- what the advisory says about this package and about the others
  const ownKey = packageNameKey(own);
  const about = input.advisories.filter((a) => a.withdrawnAt === null && a.affected.some((p) => packageNameKey(p) === ownKey));
  const ownRanges = about.flatMap((a) => a.affected.filter((p) => packageNameKey(p) === ownKey).flatMap((p) => p.ranges));
  const ownFixed = ownRanges.flatMap((r) => r.fixed ?? []);
  const onlyLastAffected = ownRanges.length > 0 && ownRanges.every((r) => r.last !== undefined);
  const others = new Map<string, { name: string; relation: FixRelation; fixed: string[]; ranges: AffectedRange[] }>();
  for (const a of about) {
    for (const p of a.affected) {
      const key = packageNameKey(p);
      if (key === ownKey) continue;
      const seen = others.get(key) ?? { name: p.name, relation: relationOf(own, p, onlyLastAffected), fixed: [], ranges: [] };
      seen.fixed.push(...p.ranges.flatMap((r) => r.fixed ?? []));
      seen.ranges.push(...p.ranges);
      others.set(key, seen);
    }
  }
  const sisters = [...others.values()].filter((o) => o.relation === "same-owner");

  /** The final answer is a version: with every other version that is named, and what it must be outside of. */
  const fixed = (answer: FixAnswer, versions: readonly string[], details: FixDetails | null = null): FixDecision => {
    const ranges = ownRanges.length > 0 && ownFixed.length === 0 ? { own: ownRanges, owner: sisters.flatMap((o) => o.ranges) } : null;
    const all = upgradeFixes([...versions, ...ownFixed, ...(ranges ? sisters.flatMap((o) => o.fixed) : [])], installed);
    return { answer, state: "fixed", versions: [...versions], boundaries: all.length > versions.length ? all : null, ranges, details };
  };

  if (base.versions.length > 0) return fixed("scanner", base.versions);

  // ---- a version for another package of the same advisory
  const newer = (v: string) => !isPreRelease(v) && compareVersions(v, installed!) > 0;
  const usable = (v: string) => newer(v) && !ownRanges.some((r) => isInside(v, r));
  /*
    "Every version of this package is affected" is how an advisory describes one that has moved. It says
    nothing about the versions of another package. For a package of the same owner, whose versions are
    meant to be the same, it says that this one never gets the fix: then only the details name it.
  */
  const ended = ownRanges.filter((r) => r.fixed !== undefined || r.last !== undefined);
  const usableElsewhere = (v: string) => newer(v) && !ended.some((r) => isInside(v, r));
  const readable = sources.otherPackages && installed !== null && about.every((a) => a.complete);
  const elsewhere = !readable ? [] : [...others]
    .filter(([key]) => !sources.malicious.has(key))
    .map(([, o]): FixedElsewhere => {
      const own = o.relation === "same-owner" ? o.fixed.filter(usable) : [];
      return {
        name: o.name,
        relation: o.relation === "same-owner" && own.length === 0 ? "other" : o.relation,
        versions: upgradeFixes(own.length > 0 ? own : o.fixed.filter(usableElsewhere), installed).slice(0, MAX_VERSIONS),
      };
    })
    .filter((o) => o.versions.length > 0);
  const relation = PREFERENCE.find((r) => elsewhere.some((o) => o.relation === r));
  const closest = elsewhere.filter((o) => o.relation === relation).sort((a, b) => a.name.localeCompare(b.name));
  const packages: FixDetails = {
    packages: closest.slice(0, MAX_PACKAGES),
    ...(closest.length > MAX_PACKAGES ? { more: closest.length - MAX_PACKAGES } : {}),
  };

  // ---- proven for this package: the only version of its release line, published, and named by the vendor
  const { cveRecord, published } = sources;
  if (relation === "same-owner" && cveRecord !== "not-checked" && published !== "not-checked") {
    const named = [...ownFixed, ...[...others.values()].flatMap((o) => o.fixed)];
    const proven = [...new Set(closest.flatMap((o) => o.versions))].filter(
      (v) =>
        !named.some((w) => !same(v, w) && releaseLine(v) === releaseLine(w)) &&
        published(v) &&
        cveRecord.fixed.some((w) => same(v, w)),
    );
    if (proven.length > 0) return fixed("confirmed", upgradeFixes(proven, installed), packages);
  }

  // ---- a version from the description, unless the advisory gives it to other packages only
  const given =
    input.described === null || ownFixed.some((v) => aboutSame(v, input.described!))
      ? []
      : [...others.values()].filter((o) => o.fixed.some((v) => aboutSame(v, input.described!)));
  if (input.described !== null && given.length === 0) return fixed("description", [input.described]);
  const described = input.described === null ? undefined : { version: input.described, packages: given.map((o) => o.name).slice(0, MAX_PACKAGES) };
  const none = (answer: FixAnswer | null, more: FixDetails = {}): FixDecision => {
    const details: FixDetails = { ...more, ...(described ? { described } : {}) };
    return { ...plain(answer, []), details: Object.keys(details).length > 0 ? details : null };
  };
  if (relation === undefined) return none(null);
  if (relation === "module-path" || relation === "renamed") return none("other-package", packages);
  return none(relation === "same-owner" ? "possible" : null, packages);
}
