import type { ProjectRepositoryRef } from "./repositories.js";
import { z } from "zod";
import type { ComponentRef, ScanDiff } from "./scan.js";
import type { VulnSeverity } from "./vulnerability.js";

/**
 * Environments: isolated estates within one deployment.
 *
 * The same service commonly exists in more than one - a `test` copy carrying changes that
 * have not shipped, and a `production` copy that is what customers actually run. They are
 * **two projects**, not one project in two states, because their component lists
 * genuinely differ and neither is a version of the other at any given moment.
 *
 * ## The one rule everything else follows from
 *
 * No number is ever computed across environments. Not a component count, not package usage,
 * not a vulnerability total. A figure that blends a test estate into a production one
 * describes neither, and nobody reading it can tell.
 *
 * ## The one deliberate exception
 *
 * Package search spans every environment the viewer can reach, because "where does log4j
 * appear" is a question about the whole deployment and answering it one estate at a time
 * invites someone to check production and stop. It stays within the rule because it is a
 * lookup rather than an aggregate: every row names its environment, and nothing is summed.
 * See `bulk-search.js` and the environment filter on the search request.
 *
 * ## What is not scoped
 *
 * Users, the vulnerability database, the malicious-package feed, and the attribute
 * definitions. Those describe either the people using the platform or the world outside it,
 * and neither is a property of one estate. Everything the platform *observed* is scoped.
 *
 * ## Names are an ingest identifier
 *
 * A pipeline names its environment in the upload, so this string lives in CI configuration.
 * Renaming one is therefore a change to a published interface, not a cosmetic edit - which
 * is why the admin screen warns rather than treating it as a relabel.
 */

export const environmentNameSchema = z
  .string()
  .trim()
  .min(1, "name is required")
  .max(60)
  /*
   * Stricter than a project or group name, because this one travels through CI
   * configuration and shell arguments. Letters, digits, hyphen, underscore, dot and space:
   * enough for "Production", "pre-prod" or "QA 2", and nothing that needs quoting or that
   * renders as nothing.
   */
  .regex(
    /^[A-Za-z0-9][A-Za-z0-9 ._-]*$/u,
    "may contain letters, digits, spaces, dots, hyphens and underscores, and must start with a letter or digit",
  );

export const environmentDescriptionSchema = z.string().trim().max(1000);

export interface Environment {
  id: string;
  name: string;
  description: string | null;
  /** Position on the way to production. Lists and the overview's columns sort by it. */
  stageOrder: number;
  /** The estate real users are on. */
  isProduction: boolean;
  /** How much is in this estate. Both are what makes deleting one a considered act. */
  projectCount: number;
  scanCount: number;
  createdAt: string;
  updatedAt: string;
}

export const stageOrderSchema = z.number().int().min(0).max(10_000);

export const createEnvironmentRequestSchema = z.object({
  name: environmentNameSchema,
  description: environmentDescriptionSchema.optional(),
  /** Omitted places the new estate after every existing one. */
  stageOrder: stageOrderSchema.optional(),
  isProduction: z.boolean().optional(),
});
export type CreateEnvironmentRequest = z.infer<typeof createEnvironmentRequestSchema>;

export const updateEnvironmentRequestSchema = z
  .object({
    name: environmentNameSchema.optional(),
    /** Empty string clears it; omitted leaves it unchanged. The two are different. */
    description: environmentDescriptionSchema.nullable().optional(),
    stageOrder: stageOrderSchema.optional(),
    isProduction: z.boolean().optional(),
  })
  .refine(
    (v) =>
      v.name !== undefined ||
      v.description !== undefined ||
      v.stageOrder !== undefined ||
      v.isProduction !== undefined,
    { message: "provide at least one of `name`, `description`, `stageOrder`, `isProduction`" },
  );
export type UpdateEnvironmentRequest = z.infer<typeof updateEnvironmentRequestSchema>;

/**
 * Deleting an environment destroys every project, build, raw SBOM, group, suppression
 * and report inside it. There is no undo and no soft-delete tombstone to recover from.
 *
 * So the caller has to type the name back. Not a checkbox: a checkbox is one click away from
 * an accident, and this action can erase years of build history. Typing the name also proves
 * the caller knows *which* environment they are on, which a confirmation dialog opened from
 * the wrong row does not.
 */
export const deleteEnvironmentRequestSchema = z.object({
  confirmName: z.string(),
});
export type DeleteEnvironmentRequest = z.infer<typeof deleteEnvironmentRequestSchema>;

/**
 * Which environments a user may read.
 *
 * Since access moved to projects, every account reaches every estate: what it may see inside
 * one is decided by the projects it was granted, and a project's grant covers all of its
 * environments. The type stays so the estate and the project restriction keep travelling
 * together in `ReadAccess`; `all` is always true.
 */
export interface EnvironmentAccess {
  all: boolean;
  environmentIds: string[];
}

/**
 * How a request says which estate it means.
 *
 * Accepts an id or a name so a link can be readable (`?environment=Production`) while the UI
 * sends ids. Names are unique case-insensitively, so neither form is ambiguous.
 */
export const environmentRefSchema = z.string().trim().min(1).max(60);

/** Query parameter carried by every estate-scoped list page, and by the ingest upload. */
export const environmentQuerySchema = z.object({
  environment: environmentRefSchema.optional(),
});

/**
 * One estate's figures, for the side-by-side admin view.
 *
 * Deliberately a list of rows rather than a payload with totals. There is no total: adding
 * a test estate's package count to production's produces a number that describes neither,
 * and the moment such a field exists somebody will render it. The comparison exists so the
 * two can be read against each other, not combined.
 *
 * `vulnerabilities` is null when scanning is off or nothing has been assessed - never a
 * block of zeros, which would read as "this estate is clean".
 */
export interface EnvironmentComparisonRow {
  id: string;
  name: string;
  projects: { total: number; active: number; stale: number; neverScanned: number };
  scans: { total: number; last7d: number; latestAt: string | null };
  /** Distinct packages across the current build of every project in this estate. */
  packagesInUse: number;
  vulnerabilities: {
    /** Projects whose current build has been assessed. The denominator for the rest. */
    assessedProjects: number;
    critical: number;
    high: number;
    /** Findings in packages the application brought itself, not its base image. */
    appFindings: number;
    baseImageFindings: number;
  } | null;
}

export interface EnvironmentComparison {
  environments: EnvironmentComparisonRow[];
  /**
   * False when vulnerability scanning is off platform-wide. The rows still carry every
   * other figure, and every `vulnerabilities` block is null - so the page can say "not
   * assessed" once, rather than repeating it per estate.
   */
  vulnerabilityScanningEnabled: boolean;
}

// ---------------------------------------------------------------------------
// Cross-environment overview
// ---------------------------------------------------------------------------

/**
 * The "All environments" view: every project the viewer can see, one column per estate.
 *
 * Shown only when at least two environments exist. It is read-only and holds no data of its
 * own - every cell is one estate's current state for one project, exactly as that estate's own
 * pages show it. Cells are never added together: a CVE in test and the same CVE in prod is one
 * problem in two places, not two problems.
 */
export interface OverviewEnvironment {
  id: string;
  name: string;
  stageOrder: number;
  isProduction: boolean;
}

/** What a build is, as far as the pipeline told us. Every field is optional on upload. */
export interface BuildIdentity {
  commitSha: string | null;
  buildNumber: string | null;
  imageRef: string | null;
  branch: string | null;
}

/**
 * How one environment's build relates to the previous stage's.
 *
 *   same        the same commit (or the same image) runs in the previous stage: promoted.
 *   different   both stages report a build, and they are not the same one.
 *   unknown     one side did not report a commit or image, so nothing can be said.
 *   first       this is the first stage the project is deployed to.
 */
export type PromotionState = "same" | "different" | "unknown" | "first";

export interface MatrixSeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ProjectMatrixCell {
  environmentId: string;
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  status: string;
  lastScanAt: string | null;
  /** Older than the platform's staleness threshold, or never scanned. */
  stale: boolean;
  build: BuildIdentity | null;
  /** Null when scanning is off or this build has not been assessed yet - never zeros. */
  vulnerabilities:
    | (MatrixSeverityCounts & {
        /** In dependencies the project chose: fixed in its own lockfile. */
        app: MatrixSeverityCounts;
        /** In base-image and runtime packages: fixed by rebuilding on a newer image. */
        image: MatrixSeverityCounts;
      })
    | null;
  /** Packages in this build matching a known-malicious report that nobody has acknowledged. */
  maliciousOpen: number;
  promotion: PromotionState;
  /** The stage compared against, for "same build as test". Null when `first`. */
  previousEnvironmentId: string | null;
}

export interface ProjectMatrixRow {
  projectId: string;
  name: string;
  /** Squads that reach this project, for the filter and the row label. */
  squads: string[];
  /** Tribes that reach it: directly, or through one of those squads. */
  tribes: string[];
  /**
   * Its attributes (owner, importance, ...), each with every value its instances carry: usually
   * one, more when environments disagree. Squad and tribe are left out: they are `squads` and
   * `tribes`.
   */
  attributes: Record<string, string[]>;
  /** One entry per environment the project is deployed to, in stage order. */
  cells: ProjectMatrixCell[];
}

export interface ProjectMatrix {
  environments: OverviewEnvironment[];
  projects: ProjectMatrixRow[];
  vulnerabilityScanningEnabled: boolean;
}

export const projectMatrixQuerySchema = z.object({
  q: z.string().trim().max(200).optional(),
  squad: z.string().trim().max(200).optional(),
});
export type ProjectMatrixQuery = z.infer<typeof projectMatrixQuerySchema>;


// --- One project across its environments ------------------------------------------------

/**
 * Where a finding stands along the promotion path, judged on each environment's current build.
 *
 *   everywhere           every environment the project runs in has it.
 *   fixed-not-deployed   the most downstream environment (production, usually) still has it, but
 *                        an earlier stage's build no longer does: the fix exists and waits for a
 *                        promotion.
 *   not-yet-downstream   an earlier stage has it and the most downstream environment does not: it
 *                        arrives with the next promotion unless fixed first.
 */
export type ProjectFindingState = "everywhere" | "fixed-not-deployed" | "not-yet-downstream";

/** One vulnerability, listed once for the project however many environments have it. */
export interface ProjectFinding {
  vulnerabilityId: string;
  /** Its other ids. `preferCve` picks the one to show. */
  aliases: string[];
  severity: VulnSeverity;
  summary: string | null;
  knownExploited: boolean;
  /** `app`: a dependency the project chose. `os`: base-image and runtime packages. */
  side: "app" | "os";
  /** The environments whose current build has it, in stage order. */
  presentIn: string[];
  /** The affected package in each of those environments; versions can differ between them. */
  packages: Array<{ environmentId: string; name: string; version: string | null }>;
  state: ProjectFindingState;
}

export interface ProjectDetail {
  /** The project's row, exactly as the Across environments page shows it. */
  project: ProjectMatrixRow;
  environments: OverviewEnvironment[];
  /** Null when vulnerability scanning is off. */
  findings: ProjectFinding[] | null;
  /** The project's repositories (GitLab), the same in every environment. */
  repositories: ProjectRepositoryRef[];
}

export const promotionDiffQuerySchema = z.object({
  /** The environment whose build would be promoted (usually the earlier stage). */
  from: z.string().uuid(),
  /** The environment it would be promoted into. */
  to: z.string().uuid(),
});
export type PromotionDiffQuery = z.infer<typeof promotionDiffQuerySchema>;

export interface PromotionSide {
  environmentId: string;
  environmentName: string;
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  scan: { id: string; createdAt: string; commitSha: string | null; buildNumber: string | null; imageRef: string | null };
}

export interface PromotionFindingRef {
  vulnerabilityId: string;
  /** Its other ids. `preferCve` picks the one to show. */
  aliases: string[];
  severity: VulnSeverity;
  summary: string | null;
  knownExploited: boolean;
  side: "app" | "os";
  /** `name@version` of the affected package on the side that has it. */
  package: string;
}

/**
 * What promoting one environment's build into another would change: the target's current build
 * against the incoming one. "Added" means added by the promotion.
 */
export interface PromotionDiff {
  project: { id: string; name: string };
  /** What runs in the target environment now. */
  current: PromotionSide;
  /** What would arrive. */
  incoming: PromotionSide;
  /** True when both run the same build: nothing to promote. */
  sameBuild: boolean;
  packages: {
    added: ComponentRef[];
    removed: ComponentRef[];
    changed: ScanDiff["changed"];
    unchangedCount: number;
    truncated: boolean;
    /** As in a build-to-build comparison: only one of the two builds had its source checked. */
    newlyVisible: ComponentRef[];
    notChecked: number;
  };
  /** Null when vulnerability scanning is off. */
  findings: {
    /** In the target now, gone after the promotion. */
    fixed: PromotionFindingRef[];
    /** Not in the target now, arriving with the promotion. */
    introduced: PromotionFindingRef[];
    /** In both builds. */
    unchanged: number;
    /** From source packages only the incoming build was checked for: not introduced by it. */
    newlyVisible: PromotionFindingRef[];
    /** From source packages the incoming build was not checked for: not fixed by it. */
    notChecked: number;
  } | null;
}
