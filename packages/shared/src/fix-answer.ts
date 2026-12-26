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
] as const;
export type FixAnswer = (typeof fixAnswers)[number];

/** The answers that name something without being a fix: a person has to look. */
export const undecidedFixAnswers = ["other-package", "possible"] as const satisfies readonly FixAnswer[];
export const isUndecidedFix = (a: FixAnswer | null | undefined): a is (typeof undecidedFixAnswers)[number] =>
  (undecidedFixAnswers as readonly string[]).includes(a ?? "");

export const FIX_ANSWER_LABELS: Record<FixAnswer, string> = {
  scanner: "Named by a scanner",
  confirmed: "Confirmed from the advisory",
  description: "From the description",
  "other-package": "Fixed in another package",
  possible: "Possible fix",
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

const DAY = new Intl.DateTimeFormat("en-US", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** The answer in plain sentences. Empty when there is nothing to say beyond the version. */
export function describeFixDetails(answer: FixAnswer | null | undefined, d: FixDetails | null | undefined): string[] {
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
  if (d.described) out.push(`The description names ${d.described.version}. The advisory gives it to ${listed(d.described.packages)}.`);
  return out;
}
