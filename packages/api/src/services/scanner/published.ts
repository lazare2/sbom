import type { AffectedRange, Availability } from "@sbom/shared";
import type { PackageName } from "./advisories.js";
import { compareIn, isDateBeside, isGoState, isReleaseIn, versionKey } from "./ecosystem-versions.js";
import { aboutSame, knownOutside, releaseLine } from "./ranges.js";

/**
 * What the lists of published versions say about one package.
 *
 * "Missing" is the dangerous word: it takes a fix away. It is said only when the public list was read,
 * the organization's own list too when one is connected, and neither has the version in any spelling.
 * And only when the public list knows the installed version: otherwise it is about something else, or
 * incomplete. Everything short of that is "not checked", and changes nothing.
 */
export interface PublishedVersion {
  v: string;
  /** When it was published, where the source says so. */
  at?: string;
  /** withdrawn: cannot be used, counts as missing. unlisted: can be downloaded, is never suggested. */
  flag?: "withdrawn" | "unlisted";
}
export interface VersionList {
  versions: readonly PublishedVersion[];
  /** The versions it was read for. One named since then may be younger than the list. Null: any. */
  askedFor: readonly string[] | null;
  /** Read so long ago that a version missing in it says nothing. */
  old?: boolean;
}
export interface PackageLists {
  /** Null: switched off, not read yet, or an error. */
  public: VersionList | null;
  own: VersionList | null;
  /** An own repository is connected for this ecosystem, whether it answered or not. */
  ownConnected: boolean;
}

/** A version named less than this ago may still be on its way. The only place that says so. */
export const RELEASE_PATIENCE_DAYS = 30;

/** A list prepared once: popular npm packages have more than 10,000 versions, and many findings. */
interface Known {
  byKey: Map<string, PublishedVersion>;
  /** Those that can be downloaded, by their first number: to look for another spelling. */
  byFirst: Map<number, string[]>;
  /** Finished versions that may be suggested, lowest first. */
  releases: PublishedVersion[];
  /** The highest that can be downloaded: of all, and without dates used as a version. */
  highest: string | null;
  highestNumber: string | null;
  /** One that has no order here: then nothing is known to be the newest. */
  unordered: boolean;
}
const first = (version: string) => Number(/\d+/.exec(version)?.[0] ?? NaN);
const known = new WeakMap<VersionList, Known>();
function indexOf(ecosystem: string, list: VersionList): Known {
  let k = known.get(list);
  if (!k) {
    const byKey = new Map<string, PublishedVersion>();
    for (const p of list.versions) {
      const key = versionKey(ecosystem, p.v) ?? p.v;
      const before = byKey.get(key);
      // Listed twice in two spellings: one that can be downloaded is enough.
      if (!before || (before.flag === "withdrawn" && p.flag !== "withdrawn")) byKey.set(key, p);
    }
    const order = (a: string, b: string) => compareIn(ecosystem, a, b) ?? 0;
    const there = list.versions.filter((p) => p.flag !== "withdrawn");
    const ordered = there.filter((p) => versionKey(ecosystem, p.v) !== null);
    const highest = (of: readonly PublishedVersion[]) => of.reduce<string | null>((top, p) => (top === null || order(p.v, top) > 0 ? p.v : top), null);
    const byFirst = new Map<number, string[]>();
    for (const p of there) {
      const same = byFirst.get(first(p.v));
      if (same) same.push(p.v);
      else byFirst.set(first(p.v), [p.v]);
    }
    known.set(list, (k = {
      byKey,
      byFirst,
      releases: ordered.filter((p) => p.flag !== "unlisted" && isReleaseIn(ecosystem, p.v, p.v)).sort((a, b) => order(a.v, b.v)),
      highest: highest(ordered),
      highestNumber: highest(ordered.filter((p) => !isDateBeside(ecosystem, p.v, "1"))),
      unordered: ordered.length < there.length,
    }));
  }
  return k;
}

export interface Looked {
  state: Availability;
  /** In a list: may be confirmed and suggested. */
  present: boolean;
  /** Known to be missing. */
  missing: boolean;
  /** As it is really published, when that is another version in the eyes of its package manager's files. */
  spelling: string;
}

export interface Published {
  look(version: string): Looked;
  /**
   * The lowest later release known to be outside every range, and the lowest one of each later release
   * line that has an affected range. Never a pre-release, a withdrawn or an unlisted one.
   */
  later(version: string, ranges: readonly AffectedRange[], named: readonly string[]): string[];
  /** Newer than everything that is published. */
  newest(version: string): boolean;
  /** Whether the lists have anything newer. */
  hasNewer(version: string): boolean;
}

const withoutV = (v: string) => v.replace(/^v(?=\d)/i, "");

export function publishedVersions(own: PackageName, lists: PackageLists, installed: string | null): Published {
  const { ecosystem } = own;
  const find = (list: VersionList, version: string) => indexOf(ecosystem, list).byKey.get(versionKey(ecosystem, version) ?? version);
  /** Another spelling that may be the same one. In doubt it is not missing. */
  const like = (list: VersionList, version: string) => (indexOf(ecosystem, list).byFirst.get(first(version)) ?? []).some((v) => aboutSame(v, version));
  /**
   * GitHub's advisories cut the versions of Jenkins plugins at the first underscore, or before the letters:
   * 183.va and 1967.1970 stand for 183.va_de8f1dd5a_2b_ and 1967.1970.vd86979736546. With several
   * that begin like that it is not known which.
   */
  const uncut = (list: VersionList, version: string): string[] => {
    if (ecosystem !== "Maven" || !/^\d+(?:\.\d+)*(?:\.v[0-9a-f]+)?$/i.test(version)) return [];
    return (indexOf(ecosystem, list).byFirst.get(first(version)) ?? []).filter((v) => v.startsWith(version) && /^(?:_|\.v[0-9a-f]{6}|\.v[0-9a-f]*_)/i.test(v.slice(version.length)));
  };
  const trusted =
    lists.public !== null && installed !== null && ((ecosystem === "Go" && isGoState(installed)) || find(lists.public, installed) !== undefined);
  const spelled = (p: PublishedVersion, version: string) => (withoutV(p.v) === withoutV(version) ? version : p.v);
  const absent = (list: VersionList, version: string): "no" | "withdrawn" | "unsure" => {
    if (find(list, version)?.flag === "withdrawn") return "withdrawn";
    return list.old || like(list, version) || (list.askedFor !== null && !list.askedFor.includes(version)) ? "unsure" : "no";
  };

  const look = (version: string): Looked => {
    const said = (state: Availability, more: Partial<Looked> = {}): Looked => ({ state, present: false, missing: false, spelling: version, ...more });
    const inOwn = lists.own ? find(lists.own, version) : undefined;
    if (inOwn && inOwn.flag !== "withdrawn") return said("own", { present: true, spelling: spelled(inOwn, version) });
    const inPublic = lists.public ? find(lists.public, version) : undefined;
    if (inPublic && inPublic.flag !== "withdrawn") {
      return said(lists.own && absent(lists.own, version) !== "unsure" ? "public-not-own" : "public", { present: true, spelling: spelled(inPublic, version) });
    }
    if (ecosystem === "Go" && isGoState(version)) return said("source-state");
    for (const [list, state] of [[lists.own, "own"], [lists.public, "public"]] as const) {
      const whole = list ? uncut(list, version) : [];
      // Good enough to name, not to prove a fix by it.
      if (whole.length > 0) return whole.length === 1 ? said(state, { spelling: whole[0]! }) : said("not-checked");
    }
    const ownAnswer = lists.own ? absent(lists.own, version) : null;
    // An own repository that is connected and did not answer may have it.
    const ownLacks = ownAnswer === null ? !lists.ownConnected : ownAnswer !== "unsure";
    if (lists.public) {
      const publicAnswer = absent(lists.public, version);
      if (publicAnswer === "withdrawn") return said("withdrawn", { missing: ownLacks });
      if (publicAnswer === "no") return trusted ? said("not-public", { missing: ownLacks }) : said("not-concluded");
    }
    return said(ownAnswer === null || ownAnswer === "unsure" ? "not-checked" : "not-in-own");
  };

  const both = [lists.public, lists.own].filter((l): l is VersionList => l !== null).map((l) => indexOf(ecosystem, l));
  /** The highest of the lists a version is compared with: a date beside numbers says nothing. */
  const highest = (than: string) => both.flatMap((k) => (isDateBeside(ecosystem, than, "1") ? k.highest : k.highestNumber) ?? []);
  const after = (a: string, b: string) => (compareIn(ecosystem, a, b) ?? -1) > 0;
  return {
    look,
    later(version, ranges, named) {
      if (ranges.length === 0) return [];
      const compare = (a: string, b: string) => compareIn(ecosystem, a, b);
      const found = both.flatMap((k) => k.releases)
        .filter((p) => after(p.v, version) && (installed === null || after(p.v, installed)))
        .filter((p) => !isDateBeside(ecosystem, p.v, version) && isReleaseIn(ecosystem, p.v, installed))
        .filter((p) => look(p.v).present && knownOutside(p.v, ranges, named, compare))
        .map((p) => p.v)
        .sort((a, b) => compareIn(ecosystem, a, b)!);
      const lines = new Set(ranges.flatMap((r) => [r.from, r.fixed, r.last]).flatMap((v) => (v ? [releaseLine(v)] : [])));
      const seen = new Set<string>();
      return found
        .filter((v, i) => {
          const line = releaseLine(v);
          if (seen.has(line) || (i > 0 && !lines.has(line))) return false;
          seen.add(line);
          return true;
        })
        .map((v) => (ecosystem === "Go" ? withoutV(v) : v));
    },
    newest: (version) => compareIn(ecosystem, version, version) !== null && !both.some((k) => k.unordered) && highest(version).every((v) => after(version, v)),
    hasNewer: (version) => highest(version).some((v) => after(v, version)),
  };
}
