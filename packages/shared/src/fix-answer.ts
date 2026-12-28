/**
 * Where a finding's fix comes from, and what is known when nobody names one for the package itself.
 *
 * One advisory often names several packages. The scanners read only the installed one, so "no fix"
 * can stand beside a fixed version of a sister package. `decideFix` in the API works the answer out;
 * the words are here, so the table, the popup, emails and exports say the same.
 */
export const fixAnswers = [
  /** A scanner names it for this package. */
  "scanner",
  /** Another package of the advisory names it, and it is proven for this one. */
  "confirmed",
  /** The advisory's description names it. */
  "description",
  /** Only a renamed or moved package has the fix. */
  "other-package",
  /** Named for a sister package or by the vendor's CVE record, not proven for this one. */
  "possible",
  /** The version named for this package is newer than everything published, and was named lately. */
  "not-released",
  /** It is newer than everything in the public list, and that is not new. It may exist in another repository. */
  "no-release",
  /** Newer versions are published, but none is known to have the fix. */
  "not-public",
] as const;
export type FixAnswer = (typeof fixAnswers)[number];

/** The answers that name something without being a fix: a person has to look. "not-released" is not one, it waits. */
export const undecidedFixAnswers = ["other-package", "possible", "no-release", "not-public"] as const satisfies readonly FixAnswer[];
export const isUndecidedFix = (a: FixAnswer | null | undefined): a is (typeof undecidedFixAnswers)[number] =>
  (undecidedFixAnswers as readonly string[]).includes(a ?? "");
/** A fix is named, and what the lists of published versions say about it changes the answer. */
export const isUnavailableFix = (a: FixAnswer | null | undefined): a is "not-released" | "no-release" | "not-public" =>
  a === "not-released" || a === "no-release" || a === "not-public";
/** The answers with words of their own in a row. */
export const hasFixWords = (a: FixAnswer | null | undefined): boolean => isUndecidedFix(a) || a === "not-released";

export const FIX_ANSWER_LABELS: Record<FixAnswer, string> = {
  scanner: "Named by a scanner",
  confirmed: "Confirmed from the advisory",
  description: "From the description",
  "other-package": "Fixed in another package",
  possible: "Possible fix",
  "not-released": "Not released yet",
  "no-release": "No public release found",
  "not-public": "Fix not public",
};

/** Whether a version can be downloaded, as far as the switched-on sources know. */
export const availabilities = [
  "own", "public", "public-not-own", "not-public", "withdrawn", "not-in-own", "not-concluded", "source-state", "not-checked",
] as const;
export type Availability = (typeof availabilities)[number];
export const AVAILABILITY_LABELS: Record<Availability, string> = {
  own: "Available in your repository",
  public: "Public",
  "public-not-own": "Public, not in your repository",
  "not-public": "Not in the public repository",
  withdrawn: "Withdrawn by its publisher",
  "not-in-own": "Not in your repository. Public availability not checked",
  "not-concluded": "The public list does not have the installed version either, so nothing is concluded",
  "source-state": "This is not a release, but a state of the source code. It can be downloaded",
  "not-checked": "Availability not checked",
};

/** How another package of the advisory relates to the installed one. */
export type FixRelation = "module-path" | "renamed" | "same-owner" | "other";

export interface FixedElsewhere {
  /** As the ecosystem writes it: `org.example:lib`, `@scope/lib`. */
  name: string;
  /** Lowest first, at most a few. */
  versions: string[];
  relation: FixRelation;
}

export interface FixDetails {
  /** Packages of the same advisory with a fixed version, the closest first. */
  packages?: FixedElsewhere[];
  /** How many more there are. */
  more?: number;
  /** A version the description names that the advisory gives to other packages only: never offered. */
  described?: { version: string; packages: string[] };
  /** What the vendor's own CVE record names for the installed release line. */
  record?: { cve: string; versions: string[]; at: string | null };
  /** Of each version that is named, while a list of published versions is switched on. */
  availability?: Array<{ version: string; state: Availability }>;
  /** Versions somebody names that cannot be used, and the published ones after them known to have the fix. */
  instead?: Array<{ version: string; why: "missing" | "withdrawn" | "source-state"; next: string[] }>;
  /** Newer versions are published, but the affected ranges are not known. */
  newerUnknown?: true;
}

/** One affected stretch: from (null: the first version) up to `fixed`, not included, or `last`, included. */
export interface AffectedRange {
  from: string | null;
  /** `from` itself is not affected, only what comes after it. */
  above?: true;
  fixed?: string;
  last?: string;
}

export interface AffectedPackage {
  /** As OSV writes it: Maven, npm, NuGet, Go, PyPI. */
  ecosystem: string;
  name: string;
  ranges: AffectedRange[];
}

/** What a recommended version has to be outside of. */
export interface FixRanges {
  own: AffectedRange[];
  /** Of the same owner's packages in the advisory. */
  owner: AffectedRange[];
  /** Of the vendor's CVE record, when it is about this package. */
  record?: AffectedRange[];
}

const listed = (items: readonly string[], word = "and") =>
  items.length < 2 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} ${word} ${items[items.length - 1]}`;

/** "spring-boot-security 4.0.10 and 4.1.3" */
const withVersions = (p: FixedElsewhere) => `${p.name} ${listed(p.versions)}`;

/** "4.0.10 and 4.1.3: Public". Empty while no list of published versions is switched on. */
export function describeAvailability(d: FixDetails | null | undefined): string[] {
  const by = new Map<Availability, string[]>();
  for (const a of d?.availability ?? []) by.set(a.state, [...(by.get(a.state) ?? []), a.version]);
  return [...by].map(([state, versions]) => `${listed(versions)}: ${AVAILABILITY_LABELS[state]}`);
}

const DAY = new Intl.DateTimeFormat("en-US", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** Maven has many public repositories, and the public list knows only the large ones. */
export const OTHER_REPOSITORIES = "Some projects publish later versions in a repository of their own.";
export const hasOtherRepositories = (ecosystem: string | null | undefined): boolean => ecosystem?.toLowerCase() === "maven";

/** The answer in plain sentences. Empty when there is nothing to say beyond the version. `ecosystem`: of the package. */
export function describeFixDetails(answer: FixAnswer | null | undefined, d: FixDetails | null | undefined, ecosystem?: string | null): string[] {
  if (!d) return [];
  const out: string[] = [];
  const of = (relation: FixRelation) => (d.packages ?? []).filter((p) => p.relation === relation);
  const [path] = of("module-path");
  const renamed = of("renamed");
  const owner = of("same-owner");
  const others = of("other");
  if (answer === "other-package" && path) {
    out.push(`Fixed under the new module path ${path.name}, version ${listed(path.versions, "or")}. The import path changes.`);
  } else if (answer === "other-package" && renamed.length > 0) {
    out.push(
      `The advisory names ${listed(renamed.map(withVersions))} as fixed. ${renamed.length === 1 ? "This is a different package" : "These are different packages"}. Check who publishes ${renamed.length === 1 ? "it" : "them"} before you switch.`,
    );
  } else if (answer === "possible" && owner.length > 0) {
    out.push(`The same advisory is fixed in ${listed(owner.map(withVersions))}. Not confirmed for this package.`);
  } else if (others.length > 0) {
    const more = d.more ? ` and ${d.more} more ${d.more === 1 ? "package" : "packages"}` : "";
    out.push(`The advisory gives a fix only to other packages: ${others.map(withVersions).join(", ")}${more}.`);
  }
  if (d.record) {
    const at = d.record.at === null ? null : new Date(d.record.at);
    const alone = answer === "possible" && owner.length === 0 ? " Not confirmed for this package." : "";
    out.push(`The vendor's CVE record names ${listed(d.record.versions)}${at && !Number.isNaN(at.getTime()) ? ` (record of ${DAY.format(at)})` : ""}.${alone}`);
  }
  for (const text of new Set((d.instead ?? []).filter((i) => i.next.length > 0).map((i) => i.next.join("|")))) {
    const those = d.instead!.filter((i) => i.next.join("|") === text);
    const next = those[0]!.next;
    const state = those.every((i) => i.why === "source-state");
    const named = listed(those.map((i) => i.version));
    const is = those.length === 1 ? "is" : "are";
    out.push(
      `${named} ${state ? `${is} not a release, but a state of the source code` : those.every((i) => i.why === "withdrawn") ? `${those.length === 1 ? "was" : "were"} withdrawn` : `${is} not published`}. ` +
        `${listed(next)} ${next.length === 1 ? "is the next version" : "are the next versions"} with the fix.`,
    );
  }
  if (isUnavailableFix(answer)) {
    const gone = (d.instead ?? []).filter((i) => i.next.length === 0);
    const missing = gone.filter((i) => i.why === "missing").map((i) => i.version);
    const withdrawn = gone.filter((i) => i.why === "withdrawn").map((i) => i.version);
    if (answer === "not-released") out.push(`Fixed in ${listed(missing, "or")}, which ${missing.length === 1 ? "does" : "do"} not seem to be released yet.`);
    else {
      if (answer === "no-release") {
        const names = [...owner, ...renamed].map(withVersions);
        out.push(`No public release with the fix was found.${withdrawn.length > 0 ? "" : names.length > 0 ? ` The advisory names ${listed(names)}.` : " It may have stopped or moved to another name."}`);
        if (hasOtherRepositories(ecosystem)) out.push(OTHER_REPOSITORIES);
      } else if (missing.length > 0) {
        out.push(`${listed(missing)} ${missing.length === 1 ? "is" : "are"} not in the public repository. ${missing.length === 1 ? "It" : "They"} may not be released yet, or only for paying customers.`);
      }
      if (withdrawn.length > 0) out.push(`${listed(withdrawn)} ${withdrawn.length === 1 ? "was" : "were"} withdrawn by the publisher.`);
      if (d.newerUnknown) out.push("Newer versions exist, but it is not known whether they have the fix.");
    }
  }
  if (answer === "confirmed") {
    for (const a of (d.availability ?? []).filter((x) => d.record?.versions.includes(x.version) && (x.state === "not-public" || x.state === "own"))) {
      out.push(a.state === "own" ? `${a.version}: possible fix, available in your repository.` : `${a.version} also fixes it, but is not in the public repository.`);
    }
  }
  if (d.described) out.push(`The description names ${d.described.version}. The advisory gives it to ${listed(d.described.packages)}.`);
  return out;
}
