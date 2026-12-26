import type { SmallerStep } from "../next-step.js";
import type { SourceCoverage } from "./source.js";
import { z } from "zod";
import { teamFilterSchema, type TeamFilter } from "./inventory.js";
import type { SeverityCounts, VulnFilterState } from "./vulnerability.js";
import type { ProjectRepositoryRef } from "./repositories.js";

/**
 * Estate analytics: the numbers behind the `/analytics` page and the PDF report.
 *
 * One shape serves both deliberately. A printed report and a screen that disagree
 * about the same figure is the failure mode that destroys trust in a reporting
 * tool, and the only reliable way to prevent it is for them to be renderings of
 * one payload rather than two query paths that happen to be written similarly.
 *
 * Most figures here are counts and comparisons over SBOM contents, and make no claim
 * about risk - where a section could be mistaken for a risk judgement, its doc comment
 * says what it actually measures.
 *
 * The exception is `vulnerabilities`, which is populated by matching those contents
 * against the Grype database when an administrator has enabled scanning. It is `null`
 * when scanning is off, and that distinction is deliberate: a zero-filled structure
 * cannot be told apart from a clean estate, and reporting an unscanned estate as clean
 * would be the most damaging thing this report could do.
 */

/**
 * Reporting window, in days.
 *
 * Bounds the "what changed" sections. Two years is the ceiling because beyond
 * that the baseline comparison stops being a report and becomes an archaeology
 * exercise over the full scan history.
 */
export const analyticsQuerySchema = z.object({
  periodDays: z.coerce.number().int().min(1).max(730).default(30),
});
export type AnalyticsQuery = z.infer<typeof analyticsQuerySchema>;

/**
 * Query for the coverage section on its own.
 *
 * Exists so the overview can ask "which projects is nobody scanning" without paying for
 * churn, fragmentation and the package rankings it does not display. The answer comes from
 * the same query the full report uses, so the two can never disagree about what is stale.
 */
export const coverageQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(8),
});
export type CoverageQuery = z.infer<typeof coverageQuerySchema>;

/** Provenance. Printed on the report's first page and shown in the page header. */
export interface ReportMeta {
  generatedAt: string;
  /**
   * Login identifier of whoever asked for it, or null for an unattributed
   * render. A report that circulates without a date and an author gets quoted
   * six months later as if it were current.
   */
  generatedBy: string | null;
  periodDays: number;
  /** Start of the reporting window, as an absolute timestamp. */
  periodStart: string;
  staleThresholdDays: number;
}

export interface EstateTotals {
  projects: number;
  activeProjects: number;
  inactiveProjects: number;
  pendingProjects: number;
  scans: number;
  scansInPeriod: number;
  /** Distinct packages known across all retained history. */
  distinctPackages: number;
  /** Distinct packages present in some project's current build. */
  packagesInUse: number;
  latestScanAt: string | null;
}

/**
 * How much of the estate the inventory can actually see.
 *
 * The section nobody requests and every reader needs: totals computed over an
 * inventory with blind spots read as authoritative unless the blind spots are
 * stated next to them. `coveragePct` is the honest qualifier on every other
 * number in the report.
 */
export interface CoverageReport {
  /** Active projects - the denominator. */
  eligible: number;
  /** Active projects with a build inside the stale threshold. */
  covered: number;
  coveragePct: number;
  stale: number;
  neverScanned: number;
  pendingConfirmation: number;
  /**
   * The longest-silent projects, oldest first. Never-scanned projects
   * sort first with a null `lastScanAt` - they are the worst case, not a missing
   * value.
   */
  worstOffenders: Array<{
    instanceId: string;
    /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
    projectId?: string;
    environmentId?: string;
    name: string;
    lastScanAt: string | null;
    daysSinceScan: number | null;
  }>;
}

/**
 * Projects carrying the most packages in their current build.
 *
 * A size ranking, not a risk ranking. Large images are worth knowing about
 * because they cost more to review, rebuild and patch, but a 2000-package image
 * is not automatically worse than a 40-package one.
 */
export interface TopProjectEntry {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  packages: number;
  /** When the counted build arrived, so the reader can judge the figure's age. */
  scanAt: string | null;
  /** One-line platform summary of that build, e.g. `Alpine 3.20.3 · Node.js 22.11.0`. */
  platform: string | null;
}

/**
 * Packages the estate runs several versions of at the same time.
 *
 * Standardisation targets. Every extra concurrent version multiplies the cost of
 * the next upgrade campaign for that package, and unlike most metrics here this
 * one names work that can actually be finished.
 */
export interface FragmentationEntry {
  name: string;
  ecosystem: string;
  /** Distinct versions in current builds. */
  versions: number;
  /** Projects shipping any version of it. */
  projects: number;
  /** The projects behind that count, capped at EXPANDABLE_LIST_CAP. */
  projectList: string[];
  /** The versions in use, capped at EXPANDABLE_LIST_CAP. */
  examples: string[];
}

/**
 * Packages that entered the estate during the window.
 *
 * The supply-chain review queue: what is in our images now that was not here
 * before. `firstSeenAt` is the earliest scan any build carried it, derived from
 * scan timestamps rather than row-insert time so a re-seeded or backfilled
 * database still reports the truth.
 */
export interface NewPackageEntry {
  componentId: string;
  name: string;
  version: string | null;
  ecosystem: string;
  firstSeenAt: string;
  /** Projects currently shipping it. */
  projects: number;
}

/**
 * Dependency churn across the estate over the window.
 *
 * Counted by package *name* within an ecosystem, not by exact version, so a
 * version bump registers as one upgrade rather than one addition plus one
 * removal. This matches what the per-project diff view already shows, and
 * without it a routine patch round would read as thousands of packages added and
 * thousands removed.
 */
export interface VelocitySummary {
  scans: number;
  projectsScanned: number;
  /** Projects that had a build both before and inside the window. */
  projectsCompared: number;
  /**
   * Projects with no build before the window - onboarded during it, or
   * scanned for the first time. Excluded from the counts below: every package in
   * a newly onboarded project would otherwise register as an addition and
   * swamp the real churn.
   */
  projectsWithoutBaseline: number;
  /**
   * Projects whose newest build predates the window entirely, so they are
   * unchanged by definition.
   *
   * Reported rather than left implicit because these three counts have to account
   * for every scanned project: without this one a reader subtracts the other
   * two from the project total and gets a number that does not mean what they
   * think, since the churn buckets span all non-inactive projects while
   * `CoverageReport.eligible` counts only active ones.
   */
  projectsUnchanged: number;
  packagesAdded: number;
  packagesRemoved: number;
  packagesUpgraded: number;
}

/** One bucket of scan activity, for the trend line. */
export interface ActivityBucket {
  /** Start of the bucket (a week, or a day for short windows). */
  bucketStart: string;
  scans: number;
  /** Distinct projects that reported in this bucket. */
  projects: number;
}

/**
 * One entry in "Top 10 vulnerable projects".
 *
 * Ranked on one half of the split, never on the sum. Application dependencies by
 * default, and base-image findings only when the filter asks for base image alone -
 * measured on a realistic container SBOM, base-image packages account for 99% of
 * findings, so a combined ranking is a base-image-age ranking regardless of what its
 * title claims. The other half is carried alongside for context.
 */
export interface TopVulnerableProject {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  status: string;
  /** Squads granted the project's project, by name. */
  squads: string[];
  /** Tribes granted the project's project, by name. */
  tribes: string[];
  /** The project's repositories (GitLab), the same in every environment. */
  repositories: ProjectRepositoryRef[];
  /**
   * Application-dependency findings matching the active filter, or null when the scope
   * filter excludes application dependencies. Null rather than 0, so a scope that was
   * never counted cannot be rendered as a scope with nothing in it.
   */
  findings: number | null;
  /** Base-image findings for the same build, or null when the scope filter excludes them. */
  baseImageFindings: number | null;
  /**
   * Which half the row was ranked on - `app` unless the filter asks for base image only.
   *
   * The counts below describe that same half, so every number on a row belongs to one
   * set. Ranking never combines the two: on a typical image base-image packages are
   * around 99% of findings, so a combined ranking orders projects by base-image age
   * whatever its column header claims.
   */
  rankedBy: "app" | "os";
  critical: number;
  high: number;
  /** Findings with a fix available - the actionable subset. */
  fixable: number;
  knownExploited: number;
  affectedPackages: number;
  /** Which database build these counts came from, so a stale row is explainable. */
  dbBuiltAt: string | null;
  /** The application's own dependencies; null when the filter excludes them. */
  app: VulnerableProjectSide | null;
  /** Its runtime (base) image; null when the filter excludes it. */
  runtimeImage: VulnerableProjectSide | null;
}

/** One half of a vulnerable project's row on the overview. */
export interface VulnerableProjectSide {
  /** Every package on this side of the current build. */
  packages: number;
  /** Packages with at least one finding. */
  vulnerablePackages: number;
  findings: number;
  criticalHigh: number;
  /** Findings by severity, for one column per severity. */
  bySeverity: { critical: number; high: number; medium: number; low: number };
  /** Findings known to be exploited in real attacks. */
  exploited: number;
}

/**
 * One entry in "Top 10 vulnerable packages".
 *
 * Ranked by advisory count on the package version itself, over packages in some
 * project's current build. `projects` is the blast radius: a package with four
 * advisories in thirty projects matters more than one with eight in a single service.
 *
 * Application dependencies unless the filter asks for base image alone. A list mixing the
 * two would be a list of distribution packages: they outnumber chosen dependencies by
 * roughly a hundred to one, so they would take every row and the ranking would stop
 * naming anything a team can act on.
 */
export interface TopVulnerablePackage {
  componentId: number;
  name: string;
  version: string | null;
  ecosystem: string;
  /** True when this package came from the base image rather than a dependency manifest. */
  baseImage: boolean;
  findings: number;
  critical: number;
  high: number;
  knownExploited: number;
  /** Projects whose current build contains this package version. */
  projects: number;
  /**
   * The projects behind that count, capped at EXPANDABLE_LIST_CAP.
   *
   * Produced by the same aggregate and the same WHERE clause as the count, so the two
   * cannot disagree on screen. See EXPANDABLE_LIST_CAP for why that is a constraint rather
   * than a convenience.
   */
  projectList: string[];
  /** True when at least one advisory on it has a fix available. */
  fixAvailable: boolean;
  /** Highest fixed version offered across its advisories, when there is one. */
  fixVersions: string[];
  /** The nearest version that clears every advisory with a fix. */
  nearestFix?: string | null;
  /** It is in another major version. */
  majorUpgrade?: boolean;
  /** Advisories on it that `nearestFix` does not clear, because no fix is known. Left out when none. */
  staysOpen?: number;
  /** Without any fix: why ("Ubuntu will not fix"). */
  noFix?: string | null;
}

/**
 * Totals for one half of the app/base-image split.
 *
 * Symmetric on purpose. Base-image exposure is a first-class half of this report, not a
 * footnote to the application figures, and "is a rebuild going to fix this" is answered
 * by `fixable` on the base-image side exactly as it is on the application side.
 */
export interface VulnScopeTotals {
  counts: SeverityCounts;
  /** Findings with a fix available - the actionable subset. */
  fixable: number;
  knownExploited: number;
  /** Distinct affected package versions across the estate, counted once each. */
  affectedPackages: number;
}

/**
 * Estate-wide vulnerability posture.
 *
 * Null on the report when scanning is disabled, rather than a zero-filled object. A
 * zeroed structure is indistinguishable from a clean estate, and a report that shows a
 * clean bill of health for something never scanned is the worst thing this feature could
 * produce. Consumers must branch on the null.
 *
 * The same rule applies one level down: `app` and `baseImage` are null when the active
 * filter excludes that half, so "not counted" and "counted, found nothing" stay
 * distinguishable everywhere a filter can be applied.
 */
export interface VulnerabilityReport {
  /** Grype's build timestamp for the database these figures came from. */
  dbBuiltAt: string | null;
  dbAgeHours: number | null;
  /** Projects whose current build has been matched. */
  projectsScanned: number;
  /** Projects with a current build that has not been matched yet. */
  projectsPending: number;
  /** For how many of these projects source packages are counted too; null while that is so for none. */
  sourceCoverage?: SourceCoverage | null;

  /**
   * What every figure below was narrowed by.
   *
   * Carried on the payload so the page header, the PDF cover and any export state the
   * same filter in the same words instead of composing it independently.
   */
  filter: VulnFilterState;

  /** Application-dependency totals, or null when the scope filter excludes them. */
  app: VulnScopeTotals | null;
  /** Base-image and runtime totals, or null when the scope filter excludes them. */
  baseImage: VulnScopeTotals | null;

  /** Projects with at least one finding matching the filter. */
  projectsAffected: number;

  topVulnerableProjects: TopVulnerableProject[];
  topVulnerablePackages: TopVulnerablePackage[];
  /**
   * Base-image exposure grouped by distribution, so "who is on an old image" is visible.
   * Null when the scope filter excludes base-image packages.
   */
  baseImageExposure: Array<{
    osName: string | null;
    osVersion: string | null;
    projects: number;
    findings: number;
    critical: number;
    high: number;
  }> | null;

  /**
   * Unfiltered severity totals, present only when a filter is active.
   *
   * The reference point. A filtered report that circulates without one is read as the
   * whole picture, and the reader has no way to tell what was left out - so when a filter
   * narrows the figures, the report also carries what it narrowed them from.
   */
  unfiltered: { app: SeverityCounts; baseImage: SeverityCounts } | null;
}

// ---------------------------------------------------------------------------
// "Needs attention" settings
// ---------------------------------------------------------------------------

/**
 * When a project is flagged as needing attention. Administrator-owned, because the right
 * thresholds are a property of how an organization builds and patches, not of the software.
 *
 * Build overdue has two modes. `fixed` flags every project the same number of days after its
 * last build. `average` judges each project against its own rhythm: a service built every two
 * days that has gone quiet for a week is overdue long before a quarterly batch job is.
 */
export const buildOverdueModes = ["average", "fixed"] as const;
export type BuildOverdueMode = (typeof buildOverdueModes)[number];

export const attentionSettingsSchema = z.object({
  buildOverdueMode: z.enum(buildOverdueModes),
  /** Fixed mode's limit, and average mode's fallback for projects with too little history. */
  fixedDays: z.coerce.number().int().min(1).max(3650),
  /** Average mode: allow slack beyond the average rather than flagging at exactly 1x. */
  useMultiplier: z.coerce.boolean(),
  /** Average mode: flag after this many times the project's average days between builds. */
  multiplier: z.coerce.number().min(1).max(20),
  /** Average mode: never flag sooner than this, however often the project usually builds. */
  minimumDays: z.coerce.number().int().min(0).max(3650),
  /** Average mode: how much recent history the average is taken over. */
  cadenceWindowDays: z.coerce.number().int().min(7).max(3650),
  /** Average mode: builds needed in that history before an average is trusted. */
  minimumBuilds: z.coerce.number().int().min(2).max(500),
  /** Flag a critical finding with a fix available that has been open longer than this. */
  criticalFixDays: z.coerce.number().int().min(1).max(3650),
});
export type AttentionSettings = z.infer<typeof attentionSettingsSchema>;

export const DEFAULT_ATTENTION_SETTINGS: AttentionSettings = {
  buildOverdueMode: "average",
  fixedDays: 30,
  useMultiplier: true,
  multiplier: 1.5,
  minimumDays: 7,
  cadenceWindowDays: 90,
  minimumBuilds: 3,
  criticalFixDays: 30,
};

// ---------------------------------------------------------------------------
// Progress
// ---------------------------------------------------------------------------

/**
 * Query for the analytics report: the window, plus the squad / tribe / group narrowing shared
 * with Inventory.
 */
export const analyticsReportQuerySchema = analyticsQuerySchema.merge(teamFilterSchema);
export type AnalyticsReportQuery = z.infer<typeof analyticsReportQuerySchema>;

/** How often a project builds and when it last did. Counts every build, identical rebuilds included. */
export interface ProjectBuilds {
  /** Builds received inside the reporting window. */
  inWindow: number;
  lastBuildAt: string | null;
  daysSinceLastBuild: number | null;
  /** Builds inside the cadence window the average is taken over (an admin setting). */
  cadenceBuilds: number;
  /** Mean days between those builds; null with fewer than two. */
  averageDaysBetweenBuilds: number | null;
}

/**
 * How a project's vulnerabilities moved over the window, judged by today's database.
 *
 * Every figure compares builds against what is known now, so "introduced" means a change the
 * team made to its dependencies or base image brought it in - an advisory published between two
 * builds is not counted against them. Accepted risks are excluded throughout.
 */
export interface ProjectVulnProgress {
  /** Consecutive build pairs compared inside the window (identical rebuilds skipped). */
  comparedBuilds: number;
  fixed: number;
  introduced: number;
  /** introduced - fixed: positive is getting worse. */
  net: number;
  fixedCriticalHigh: number;
  introducedCriticalHigh: number;
  /** Open in the current build. Null when the current build has not been matched yet. */
  openCritical: number | null;
  openHigh: number | null;
  /** Critical + high in the last build before the window, by today's database; null without one. */
  criticalHighAtStart: number | null;
  /** Open critical + high now minus at the start; negative is improvement. */
  criticalHighChange: number | null;
  /** The change is of the image alone: only one of the two builds had its source checked. */
  criticalHighImageOnly?: boolean;
  /**
   * Mean days from a critical or high finding first appearing in this project to the build that
   * removed it, over the ones removed inside the window. Null when none was removed.
   */
  meanDaysToFix: number | null;
  fixesTimed: number;
}

export interface ProjectProgress {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  status: string;
  squads: string[];
  tribes: string[];
  builds: ProjectBuilds;
  /** Null with vulnerability scanning switched off. */
  vulnerabilities: ProjectVulnProgress | null;
}

/** The progress table rolled up to a squad or tribe. A project on two squads counts in both. */
export interface ProgressRollup {
  /** Null for the projects assigned to none. */
  name: string | null;
  projects: number;
  buildsInWindow: number;
  /** Mean of the member projects' own averages, over those that have one. */
  averageDaysBetweenBuilds: number | null;
  flaggedProjects: number;
  /** Null with scanning off. */
  vulnerabilities: {
    comparedBuilds: number;
    fixed: number;
    introduced: number;
    net: number;
    openCritical: number;
    openHigh: number;
    criticalHighChange: number | null;
    meanDaysToFix: number | null;
  } | null;
}

// ---------------------------------------------------------------------------
// Needs attention
// ---------------------------------------------------------------------------

export const attentionFlagKinds = [
  "known_exploited",
  "critical_fix_overdue",
  "build_overdue",
  "vulnerabilities_rising",
] as const;
export type AttentionFlagKind = (typeof attentionFlagKinds)[number];

/** One reason a project is flagged, stated in a sentence a reader can act on. */
export interface AttentionFlag {
  kind: AttentionFlagKind;
  reason: string;
}

export interface AttentionProject {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  squads: string[];
  tribes: string[];
  flags: AttentionFlag[];
}

/**
 * An application dependency worth upgrading first: critical or known-exploited advisories with
 * a fixed version available, ranked by how many projects one upgrade would clear.
 */
export interface AttentionPackage {
  name: string;
  ecosystem: string;
  /** Projects whose current build carries such an advisory on this package. */
  projects: number;
  projectList: string[];
  critical: number;
  knownExploited: number;
  versionsInUse: number;
  /** The nearest version that clears everything with a fix, for each installed version. At most 5. */
  fixVersions: string[];
  /** Without one: why. */
  noFix?: string;
  /** One of them is in another major version than the installed one. */
  majorUpgrade?: boolean;
  /** Advisories on the versions in use that these versions do not clear, because no fix is known. Left out when none. */
  staysOpen?: number;
  /** Where the version is a bigger step: a smaller one that clears the critical, high and KEV ones. */
  smallerSteps?: SmallerStep[];
  reason: string;
}

/** A package now run in more versions than at the start of the window. */
export interface FragmentationTrend {
  name: string;
  ecosystem: string;
  versionsAtStart: number;
  versionsNow: number;
  projects: number;
}

// ---------------------------------------------------------------------------
// Build to build
// ---------------------------------------------------------------------------

export interface BuildDeltaCounts {
  total: number;
  critical: number;
  high: number;
}

/** What one build did to the findings of the build before it. */
export interface BuildDeltaSide {
  fixed: BuildDeltaCounts;
  introduced: BuildDeltaCounts;
  unchanged: BuildDeltaCounts;
  /** In source packages checked for the first time (or in another way than before): not introduced. */
  newlyVisible: BuildDeltaCounts;
  /** In source packages the later build was not checked for: not fixed. */
  notChecked: BuildDeltaCounts;
}

/** Both halves of the app/base-image split, kept apart as everywhere else. */
export interface BuildDeltaPair {
  app: BuildDeltaSide;
  os: BuildDeltaSide;
}

export interface ProjectBuildDeltas {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  /** Build pairs averaged over, inside the window. */
  comparedBuilds: number;
  /** Per build pair, one decimal. Null when no pair falls inside the window. */
  average: BuildDeltaPair | null;
  /** The latest build against the one before it, whenever it happened. */
  last: (BuildDeltaPair & { scanId: string; buildNumber: string | null; at: string }) | null;
}

export interface BuildDeltaSection {
  projects: ProjectBuildDeltas[];
  /** The mean of the projects' own averages - every project weighs the same. */
  estateAverage: BuildDeltaPair | null;
  comparedBuilds: number;
  /** Builds left out because their SBOM was byte-identical to the build before. */
  identicalRebuildsSkipped: number;
}

// ---------------------------------------------------------------------------
// The report
// ---------------------------------------------------------------------------

export interface AnalyticsReport {
  meta: ReportMeta & {
    environmentName: string;
    filter: TeamFilter;
    filterLabel: string | null;
    vulnScanningEnabled: boolean;
    /** The thresholds the flags below were decided with, so a reader can see why. */
    attentionSettings: AttentionSettings;
  };
  totals: EstateTotals;
  coverage: CoverageReport;
  progress: {
    projects: ProjectProgress[];
    squads: ProgressRollup[];
    tribes: ProgressRollup[];
  };
  attention: {
    projects: AttentionProject[];
    packages: AttentionPackage[];
    fragmentationRising: FragmentationTrend[];
  };
  /** Null with vulnerability scanning switched off. */
  buildDeltas: BuildDeltaSection | null;
  newPackages: NewPackageEntry[];
  velocity: VelocitySummary;
  activity: ActivityBucket[];
  /** For how many of these projects the source was checked too; null while for none (`coverageText`). */
  sourceCoverage?: SourceCoverage | null;
}
