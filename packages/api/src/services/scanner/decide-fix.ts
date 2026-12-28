import type { AffectedRange, FixAnswer, FixDetails, FixedElsewhere, FixRanges, FixRelation, FixState } from "@sbom/shared";
import { osvPackage, packageNameKey, type AdvisoryRecord, type PackageName } from "./advisories.js";
import { isAbout, rangesFor, type CveRecord } from "./cve-records.js";
import { sameVersion } from "./ecosystem-versions.js";
import { publishedVersions, RELEASE_PATIENCE_DAYS, type PackageLists } from "./published.js";
import { aboutSame, isInside, isPreRelease, releaseLine } from "./ranges.js";
import { compareVersions, upgradeFixes } from "./versions.js";

/**
 * Which fix a finding gets, and where it comes from.
 *
 * Pure: what the scanners said, the advisory, the vendor's CVE record and the lists of published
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
  /** The vendors' CVE records by CVE, while their switch is on. One that is missing says nothing. */
  records: NotChecked | ReadonlyMap<string, CveRecord>;
  /** The published versions of a package, while a list is switched on. */
  lists: NotChecked | ((own: PackageName) => PackageLists);
  /** Only to tell a version named lately from one named long ago. */
  today: Date;
}

export const NO_SOURCES: FixSources = { otherPackages: false, malicious: new Set(), records: "not-checked", lists: "not-checked", today: new Date(0) };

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
const MAX_AVAILABILITY = 12;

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
  /** A version the advisory gives, but only to packages of other owners or under another name. */
  const givenAway = (v: string) => {
    const to = ownFixed.some((f) => aboutSame(f, v)) ? [] : [...others.values()].filter((o) => o.fixed.some((f) => aboutSame(f, v)));
    return to.length > 0 && to.every((o) => o.relation !== "same-owner");
  };

  // ---- the vendor's record, when the advisory is about exactly one CVE and the record about this package
  const cves = [...new Set(about.flatMap((a) => a.cves))];
  const record = sources.records === "not-checked" || cves.length !== 1 ? undefined : sources.records.get(cves[0]!);
  const recordRanges = record ? rangesFor(record, own, [...others.values()].flatMap((o) => o.fixed)) : null;
  const recordFixed = (recordRanges ?? []).flatMap((r) => r.fixed ?? []).filter((v) => !givenAway(v));

  /** What a version has to be outside of. Kept for findings without a fix too: a new version may not hold one. */
  const allRanges = (): FixRanges => ({ own: ownRanges, owner: sisters.flatMap((o) => o.ranges), ...(recordRanges ? { record: recordRanges } : {}) });

  const namedToo = ownFixed.length > 0 ? ownFixed : [...sisters.flatMap((o) => o.fixed), ...recordFixed];

  // ---- which of the named versions are published
  const lists = sources.lists === "not-checked" ? null : publishedVersions(own, sources.lists(own), installed);
  /** What a later version has to be outside of. Nothing is offered when that is not known completely. */
  const laterRanges = ownRanges.length === 0 || !about.every((a) => a.complete) ? [] : ownFixed.length > 0 ? ownRanges : [...ownRanges, ...sisters.flatMap((o) => o.ranges), ...(recordRanges ?? [])];
  type Instead = NonNullable<FixDetails["instead"]>[number];
  /** The named versions as they can be downloaded, and what is said about each. */
  const published = (versions: readonly string[]) => {
    const wanted = lists === null || installed === null ? [] : upgradeFixes(versions, installed);
    const looked = wanted.map((version) => ({ version, ...lists!.look(version) }));
    const instead = looked.filter((l) => l.missing || l.state === "source-state").map((l): Instead => ({
      version: l.version,
      why: l.state === "source-state" ? "source-state" : l.state === "withdrawn" ? "withdrawn" : "missing",
      next: lists!.later(l.version, laterRanges, [...namedToo, ...versions]),
    }));
    const next = instead.flatMap((i) => i.next);
    const usable = upgradeFixes([...looked.filter((l) => !l.missing && !(l.state === "source-state" && next.length > 0)).map((l) => l.spelling), ...next], installed)
      .filter((v, i, all) => all.findIndex((w) => sameVersion(own.ecosystem, v, w)) === i);
    const details: FixDetails = {
      ...(looked.length > 0
        ? { availability: [...looked.map((l) => ({ version: l.version, state: l.state })), ...[...new Set(next)].filter((v) => !wanted.includes(v)).map((v) => ({ version: v, state: lists!.look(v).state }))].slice(0, MAX_AVAILABILITY) }
        : {}),
      ...(instead.some((i) => i.why !== "source-state" || i.next.length > 0) ? { instead: instead.filter((i) => i.why !== "source-state" || i.next.length > 0).slice(0, MAX_VERSIONS) } : {}),
    };
    return { wanted, usable, details, gone: wanted.length > 0 && usable.length === 0 };
  };
  /** Every named version is missing, and no later one is known to have the fix. */
  const unavailable = (named: readonly string[], details: FixDetails, namedAt: (version: string) => ReadonlyArray<string | null> | null): FixDecision => {
    const missing = (details.instead ?? []).filter((i) => i.why === "missing").map((i) => i.version);
    const since = sources.today.getTime() - RELEASE_PATIENCE_DAYS * 86_400_000;
    const coming = missing.filter((v) => {
      const dates = (namedAt(v) ?? []).map((at) => (at === null ? NaN : new Date(at).getTime()));
      return lists!.newest(v) && dates.length > 0 && dates.every((at) => at > since);
    });
    const answer: FixAnswer = coming.length > 0 ? "not-released" : named.every((v) => lists!.newest(v)) ? "no-release" : "not-public";
    const ranges = ownRanges.length > 0 && about.every((a) => a.complete) ? allRanges() : null;
    return {
      ...plain(answer, [], "not-fixed"),
      ranges,
      details: {
        ...details,
        ...(coming.length > 0 ? { instead: details.instead!.filter((i) => coming.includes(i.version)) } : {}),
        ...(answer === "not-public" && laterRanges.length === 0 && named.some((v) => lists!.hasNewer(v)) ? { newerUnknown: true as const } : {}),
      },
    };
  };
  const recordNames = (v: string) => record !== undefined && recordRanges !== null && isAbout(record, own) && recordFixed.some((w) => aboutSame(v, w));
  const recordAt = record?.publishedAt ?? null;
  /** When the advisories were published: the earliest counts, and one without a date counts as long ago. */
  const advisoryAt = about.length > 0 ? about.map((a) => a.publishedAt) : [null];

  /** The final answer is a version: with every other version that is named, and what it must be outside of. */
  const fixed = (answer: FixAnswer, named: readonly string[], more: FixDetails | null = null): FixDecision => {
    const p = published(named);
    const details = more !== null || Object.keys(p.details).length > 0 ? { ...more, ...p.details } : null;
    if (p.gone) return unavailable(p.wanted, details!, (v) => [...advisoryAt, ...(recordNames(v) ? [recordAt] : [])]);
    // Nothing to change: the versions as they came, also those older than the installed one.
    const versions = p.wanted.length === 0 || (p.usable.length === p.wanted.length && p.usable.every((v, i) => v === p.wanted[i])) ? named : p.usable;
    const ranges = ownRanges.length > 0 && ownFixed.length === 0 ? allRanges() : null;
    const all = upgradeFixes([...versions, ...named, ...ownFixed, ...(ranges ? [...sisters.flatMap((o) => o.fixed), ...recordFixed] : [])], installed);
    return { answer, state: "fixed", versions: [...versions], boundaries: all.length > versions.length ? all : null, ranges, details };
  };

  if (base.versions.length > 0) return fixed("scanner", base.versions);

  // ---- a version for another package of the same advisory
  const newer = (v: string) => !isPreRelease(v) && compareVersions(v, installed!) > 0;
  const usable = (v: string) => newer(v) && !ownRanges.some((r) => isInside(v, r));
  /** Alone, the record gives the version its own range of the installed one ends at, for this range only. */
  const inRecord = (v: string) => (recordRanges ?? []).some((r) => isInside(v, r));
  const byRecord = installed === null || !about.every((a) => a.complete) ? [] : upgradeFixes(
    (recordRanges ?? []).filter((r) => isInside(installed, r)).flatMap((r) => r.fixed ?? []).filter((v) => !givenAway(v) && usable(v) && !inRecord(v)), installed,
  ).slice(0, MAX_VERSIONS);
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
    ...(closest.length > 0 ? { packages: closest.slice(0, MAX_PACKAGES) } : {}),
    ...(byRecord.length > 0 ? { record: { cve: record!.id, versions: byRecord, at: record!.updatedAt ?? record!.publishedAt } } : {}),
    ...(closest.length > MAX_PACKAGES ? { more: closest.length - MAX_PACKAGES } : {}),
  };

  // ---- proven for this package: the only version of its release line, published, and named by the vendor
  if (relation === "same-owner" && recordFixed.length > 0 && lists !== null) {
    const named = [...ownFixed, ...[...others.values()].flatMap((o) => o.fixed)];
    const proven = [...new Set(closest.flatMap((o) => o.versions))].filter(
      (v) =>
        !named.some((w) => !sameVersion(own.ecosystem, v, w) && releaseLine(v) === releaseLine(w)) &&
        lists.look(v).present &&
        recordFixed.some((w) => sameVersion(own.ecosystem, v, w)) &&
        !inRecord(v),
    );
    if (proven.length > 0) {
      const d = fixed("confirmed", upgradeFixes(proven, installed), packages);
      // The record's version for the installed line: worth knowing, also when nobody can download it.
      const also = byRecord.filter((v) => !proven.some((w) => sameVersion(own.ecosystem, v, w))).map((version) => ({ version, state: lists.look(version).state }));
      return also.length > 0 ? { ...d, details: { ...d.details, availability: [...(d.details?.availability ?? []), ...also].slice(0, MAX_AVAILABILITY) } } : d;
    }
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
    const ranges = ownRanges.length > 0 && about.every((a) => a.complete) ? allRanges() : null;
    return { ...plain(answer, []), ranges, details: Object.keys(details).length > 0 ? details : null };
  };
  if (relation === "module-path" || relation === "renamed") return none("other-package", packages);
  if (relation !== "same-owner" && byRecord.length === 0) return none(null, packages);
  const candidates = [...new Set([...(relation === "same-owner" ? closest.flatMap((o) => o.versions) : []), ...byRecord])];
  const p = published(candidates);
  const details: FixDetails = { ...packages, ...p.details, ...(described ? { described } : {}) };
  // Named for another package only: never "not released yet".
  if (p.gone) return unavailable(p.wanted, details, (v) => (recordNames(v) ? [recordAt] : null));
  return none("possible", details);
}

/** The versions somebody would be sent to: what the lists of published versions are asked about. */
export function versionsToCheck(input: FixInput, sources: FixSources): string[] {
  const d = decideFix(input, { ...sources, lists: "not-checked" });
  if (d.state === "fixed") return upgradeFixes(d.versions, input.installed);
  if (d.answer !== "possible") return [];
  return upgradeFixes([...(d.details?.packages ?? []).flatMap((p) => p.versions), ...(d.details?.record?.versions ?? [])], input.installed);
}
