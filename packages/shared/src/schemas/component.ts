import { z } from "zod";
import { paginationQuerySchema, type Paginated } from "./common.js";
import { defineSortTable } from "./sort.js";
import type { PackageSeenIn } from "./source.js";

/**
 * How a package name is compared.
 *
 * `exact` is a case-insensitive equality against `component_name_lower_idx`; `contains`
 * is a substring match served by the pg_trgm GIN index. They are genuinely different
 * queries, not one with a stricter filter, which is why this is a mode rather than a
 * post-filter - and why the UI states which one is in effect.
 */
export const nameMatchModes = ["exact", "contains"] as const;
export const nameMatchSchema = z.enum(nameMatchModes);
export type NameMatchMode = (typeof nameMatchModes)[number];

/** Sortable columns of the package search results table. */
export const componentSearchSort = defineSortTable(
  {
    projectName: "text",
    projectStatus: "text",
    componentName: "text",
    componentVersion: "text",
    ecosystem: "text",
    usage: "text",
    lastSeenAt: "date",
  } as const,
  "projectName",
);

/**
 * Global cross-project package search.
 *
 * `scope=current` searches only each project's latest scan (the common
 * case: "who ships this today"). `scope=historical` searches all retained scan
 * history. `scope=all` returns both, tagging each row.
 */
export const componentSearchQuerySchema = paginationQuerySchema
  .extend({
    /** Package name; partial matches are supported via a trigram index. */
    name: z.string().trim().min(1, "name is required").max(255),
    version: z.string().trim().max(255).optional(),
    ecosystem: z.string().trim().max(64).optional(),
    scope: z.enum(["current", "historical", "all"]).default("current"),
    /** @see nameMatchSchema */
    match: nameMatchSchema.default("contains"),
    /** Include projects whose status is inactive. */
    includeInactive: z.coerce.boolean().default(false),
    /**
     * Which estates to search, by name or id. Omitted means every one the caller can reach,
     * which is what the page opens on.
     *
     * Naming an environment the caller cannot reach is refused rather than quietly dropped:
     * returning fewer estates than were asked for produces an answer that looks complete
     * and is not.
     */
    environments: z
      .union([z.string(), z.array(z.string())])
      .optional()
      .transform((v) => (v === undefined ? undefined : Array.isArray(v) ? v : [v])),
  })
  .merge(componentSearchSort.querySchema);
export type ComponentSearchQuery = z.infer<typeof componentSearchQuerySchema>;

export interface ComponentSearchHit {
  /*
    Package search is the one view that deliberately spans estates.

    "Where does log4j appear" is a question about the whole deployment, and answering it one
    environment at a time invites someone to check production, find nothing, and stop. It
    stays inside the never-mix rule because it is a lookup rather than an aggregate: every
    row names the estate it came from, and no figure is summed across them.
  */
  environmentId: string;
  environmentName: string;
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  projectName: string;
  projectStatus: "active" | "inactive" | "pending_confirmation";
  componentId: string;
  componentName: string;
  componentVersion: string | null;
  ecosystem: string;
  purl: string | null;
  /**
   * `current` = present in the project's latest scan.
   * `historical` = present in some earlier scan but not the latest.
   */
  usage: "current" | "historical";
  /** In the build it was last seen in. */
  seenIn: PackageSeenIn;
  /** Not in the latest build, whose source was not checked: it may still be in the lock file. */
  sourceNotChecked: boolean;
  lastSeenScanId: string;
  lastSeenAt: string;
  lastSeenBuildNumber: string | null;
}

// ---------------------------------------------------------------------------
// Package-first search
// ---------------------------------------------------------------------------

/**
 * Sortable columns of the package table.
 *
 * Most-used first by default: a package search is a question about where something is
 * deployed, and the package in the most projects is the one the reader came for.
 */
export const packageSearchSort = defineSortTable(
  {
    name: "text",
    ecosystem: "text",
    environment: "text",
    currentProjects: "number",
    historicalProjects: "number",
    versionsInUse: "number",
    advisories: "number",
    critical: "number",
    vulnerableProjects: "number",
  } as const,
  "currentProjects",
);

/**
 * One row per package, rather than one per package and project.
 *
 * The same filters as the per-project search, so a link can move between the two
 * without changing what it asks. `scope` decides which packages are listed - currently used
 * by some project, dropped by some project, or either - and every row reports both
 * counts regardless, so a reader never has to switch scope to see the other half.
 */
export const packageSearchQuerySchema = paginationQuerySchema
  .extend({
    name: z.string().trim().min(1, "name is required").max(255),
    version: z.string().trim().max(255).optional(),
    ecosystem: z.string().trim().max(64).optional(),
    scope: z.enum(["current", "historical", "all"]).default("current"),
    match: nameMatchSchema.default("contains"),
    includeInactive: z.coerce.boolean().default(false),
    /** @see componentSearchQuerySchema.environments */
    environments: z
      .union([z.string(), z.array(z.string())])
      .optional()
      .transform((v) => (v === undefined ? undefined : Array.isArray(v) ? v : [v])),
  })
  .merge(packageSearchSort.querySchema);
export type PackageSearchQuery = z.infer<typeof packageSearchQuerySchema>;

/**
 * What the vulnerability database says about the versions of a package in current use.
 *
 * Counted over current builds only: a version a project dropped is not exposure. Every
 * count excludes accepted risks, exactly as everywhere else on the platform.
 */
export interface PackageVulnSummary {
  /**
   * False when none of the versions in current use has been matched yet. The counts are then
   * zero because nobody looked, and the page says "not assessed" rather than printing them.
   */
  assessed: boolean;
  /** Versions in current use still waiting for the scanner, when some are and some are not. */
  unassessedVersions: number;
  /** Distinct advisories affecting the versions in current use. */
  advisories: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  knownExploited: number;
  /** Projects currently shipping a version with at least one advisory. */
  vulnerableProjects: number;
  /** The projects behind that count, all of them (Package Search shows them in the row's popup). */
  vulnerableProjectList: string[];
  /** Every advisory, most severe first. */
  advisoryList: PackageAdvisoryRef[];
}

/**
 * One advisory in a list. `display` is the CVE it is about, else its own id; `id` is what the
 * advisory page is found under.
 */
export interface PackageAdvisoryRef {
  id: string;
  display: string;
  severity: string;
  knownExploited: boolean;
}

export interface PackageSearchRow {
  /**
   * One row per estate. Package search spans environments, but a package-level total summed
   * across them would mix estates in one figure, so the same package in two environments is
   * two rows, each naming its estate.
   */
  environmentId: string;
  environmentName: string;
  name: string;
  ecosystem: string;
  /** `library`, or `os` / `runtime` for the base distribution and interpreters. */
  kind: "library" | "os" | "runtime";
  /** Projects whose current build ships some version of this package. */
  currentProjects: number;
  /** Projects that shipped it in an earlier build and ship no version of it now. */
  historicalProjects: number;
  /** Distinct versions in current builds. */
  versionsInUse: number;
  /** Distinct versions ever shipped by projects the reader can see. */
  versionsEver: number;
  /** Every version in current use, lowest first. (The name is older than the list being whole.) */
  versionSample: string[];
  /** Null when vulnerability scanning is switched off. */
  vulnerabilities: PackageVulnSummary | null;
}

export interface PackageSearchResult extends Paginated<PackageSearchRow> {
  /** True when the query matched more distinct package versions than can be considered. */
  truncated: boolean;
  /** Whether vulnerability scanning is on, so the page can explain an absent column. */
  vulnScanningEnabled: boolean;
}

/** One package in one estate, broken down by version and by project. */
export const packageDetailQuerySchema = z.object({
  name: z.string().trim().min(1).max(255),
  ecosystem: z.string().trim().min(1).max(64),
  /** The estate, by id or name. Required: a package-level breakdown describes one estate. */
  environment: z.string().trim().min(1).max(200),
  includeInactive: z.coerce.boolean().default(false),
});
export type PackageDetailQuery = z.infer<typeof packageDetailQuerySchema>;

export interface PackageAdvisoryCounts {
  advisories: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  knownExploited: number;
}

export interface PackageVersionEntry {
  version: string | null;
  currentProjects: number;
  historicalProjects: number;
  /**
   * Over the projects currently shipping this version, accepted risks excluded. Null
   * when no project currently ships it, or it has not been matched yet - see `assessed`.
   */
  vulnerabilities: PackageAdvisoryCounts | null;
  assessed: boolean;
}

export interface PackageProjectEntry {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  projectName: string;
  projectStatus: "active" | "inactive" | "pending_confirmation";
  /** The squads and tribes the project is given to, in name order. */
  squads: string[];
  tribes: string[];
  /** `current` when the latest build ships it, otherwise the last version it shipped. */
  usage: "current" | "historical";
  /** Of the versions shown. */
  seenIn: PackageSeenIn;
  /** Not in the latest build, whose source was not checked: it may still be in the lock file. */
  sourceNotChecked: boolean;
  /** The versions shipped: every one in the current build, or the last one for a dropped package. */
  versions: Array<string | null>;
  lastSeenScanId: string;
  lastSeenAt: string;
  lastSeenBuildNumber: string | null;
  /** Null for a dropped package, for an unassessed version, or with scanning switched off. */
  vulnerabilities: PackageAdvisoryCounts | null;
  /** The advisories behind those counts, most severe first; empty when there are no counts. */
  advisoryList: PackageAdvisoryRef[];
}

export interface PackageDetail {
  name: string;
  ecosystem: string;
  environmentId: string;
  environmentName: string;
  vulnScanningEnabled: boolean;
  versions: PackageVersionEntry[];
  projects: PackageProjectEntry[];
}

/** Typeahead for the search box. Distinct package names only, no app join. */
export const componentSuggestQuerySchema = z.object({
  q: z.string().trim().min(2).max(255),
  limit: z.coerce.number().int().min(1).max(50).default(10),
});
export type ComponentSuggestQuery = z.infer<typeof componentSuggestQuerySchema>;

export interface ComponentSuggestion {
  name: string;
  ecosystem: string;
  versionCount: number;
}

// --- Package page (step 7) ---------------------------------------------------------------

export const packageRefQuerySchema = z.object({
  ecosystem: z.string().trim().min(1).max(64),
  name: z.string().trim().min(1).max(255),
});

/** "Is this version safe to add?" - one version, put to the scanner. */
export const versionCheckQuerySchema = packageRefQuerySchema.extend({
  version: z.string().trim().min(1).max(128),
});

export interface PackageRecommendation {
  name: string;
  ecosystem: string;
  /**
   * The version every action plan recommends too: the lowest that clears every advisory with a
   * fix reported against the package in this environment, never below the newest in use. Null
   * when no advisory has a fix, or nothing is known against it.
   */
  recommendedVersion: string | null;
  /** Put to the scanner, and nothing with a fix remains against it. False: not checked. */
  checked: boolean;
  /** True while that check is running: ask again for the final version. */
  checking: boolean;
  clears: number;
  withoutFix: number;
  /** Known advisories the version does not clear, because no fix is known. */
  staysOpen: number;
  /** Fixes are named, but no single version is known to clear every advisory that has one. */
  noCommonVersion: boolean;
}

export interface VersionCheck {
  name: string;
  ecosystem: string;
  version: string;
  /**
   * `no_known`: the scanner knows nothing against it in the database it has - not a promise.
   * `not_assessed`: the scanner cannot judge this kind of package. `unavailable`: no database.
   */
  status: "no_known" | "vulnerable" | "not_assessed" | "unavailable";
  advisories: Array<{ vulnerabilityId: string; aliases: string[]; severity: VulnSeverityLike; fixedIn: string | null }>;
  message: string | null;
  databaseBuiltAt: string | null;
  /** The package page's recommended version, when the package is in use here. */
  recommendedVersion: string | null;
  /** Advisories the recommended version does not clear, because no fix is known. */
  recommendedLeavesOpen: number;
  /** The switched-on scanners that answered for this version, and those that did not. */
  answeredBy: string[];
  notAnsweredBy: string[];
  /** OpenSSF reports saying this version is malicious. Null: not checked. */
  malicious: Array<{ id: string; summary: string | null }> | null;
}

/** The kinds of package a version can be checked for by name alone, as their purl type. */
export const CHECKABLE_ECOSYSTEMS = [
  { id: "maven", label: "Maven (Java)", example: "org.apache.tomcat.embed:tomcat-embed-core" },
  { id: "npm", label: "npm (JavaScript)", example: "axios" },
  { id: "pypi", label: "PyPI (Python)", example: "django" },
  { id: "nuget", label: "NuGet (.NET)", example: "Newtonsoft.Json" },
  { id: "golang", label: "Go", example: "golang.org/x/text" },
  { id: "composer", label: "Composer (PHP)", example: "guzzlehttp/guzzle" },
  { id: "gem", label: "RubyGems (Ruby)", example: "rack" },
  { id: "cargo", label: "Cargo (Rust)", example: "time" },
] as const;

type VulnSeverityLike = "critical" | "high" | "medium" | "low" | "negligible" | "unknown";
