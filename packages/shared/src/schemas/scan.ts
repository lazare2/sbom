import { z } from "zod";
import type { ScanSource } from "../enums.js";
import { paginationQuerySchema, uuidSchema } from "./common.js";
import { defineSortTable } from "./sort.js";
import type { ComponentLocation } from "./location.js";
import type { SourceStatus } from "./source.js";
import type { SeverityCounts } from "./vulnerability.js";

/**
 * Sortable columns of a project's scan history.
 *
 * Defaults to newest first - a build list is read from the top, and "what shipped most
 * recently" is the question the page exists to answer.
 */
export const scanHistorySort = defineSortTable(
  {
    scannedAt: "date",
    buildNumber: "text",
    commitSha: "text",
    branch: "text",
    componentCount: "number",
    imageRef: "text",
    source: "text",
  } as const,
  "scannedAt",
);

export const listScansQuerySchema = paginationQuerySchema
  .extend({
    branch: z.string().trim().max(255).optional(),
  })
  .merge(scanHistorySort.querySchema);
export type ListScansQuery = z.infer<typeof listScansQuerySchema>;

/** A language runtime or project server observed in the image. */
export interface DetectedRuntime {
  /** Canonical name: `node`, `python`, `java`, `nginx`, ... */
  name: string;
  version: string | null;
}

/**
 * What the scanned image is built on, derived from the SBOM's own contents.
 *
 * Every field is nullable, and that is meaningful rather than missing: a scratch
 * or distroless image has no OS release file and no runtime binary.
 *
 * This describes observed *contents*, not image ancestry. An SBOM sees a
 * flattened filesystem, so nothing here can report that the Dockerfile said
 * `FROM node:22-alpine` - only that Node 22 and Alpine files are present.
 */
export interface ScanPlatform {
  osName: string | null;
  osVersion: string | null;
  osPretty: string | null;
  runtimes: DetectedRuntime[];
  /** Pre-rendered one-liner, e.g. `Alpine 3.20.3 · Node.js 22.11.0`. Null when nothing was detected. */
  summary: string | null;
}

export interface ScanSummary {
  id: string;
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  createdAt: string;
  commitSha: string | null;
  buildNumber: string | null;
  pipelineId: string | null;
  imageRef: string | null;
  branch: string | null;
  componentCount: number;
  /** CycloneDX `metadata.tools` - which Syft version produced this SBOM. */
  toolName: string | null;
  toolVersion: string | null;
  sbomSizeBytes: number;
  /** True when this scan is its project's current state. */
  isLatest: boolean;
  platform: ScanPlatform;
  /** What the pipeline said about the image and the job; null where it said nothing. */
  imageDigest: string | null;
  versionTag: string | null;
  buildUrl: string | null;
  /** What is known about the packages in the project's lock file at this build's commit. */
  sourceCheck: SourceStatus;
  /**
   * How the SBOM arrived: a CI pipeline, or a person uploading it by hand.
   *
   * Carried on the summary rather than only the detail view so the history table
   * can label it. A hand-uploaded build that looks identical to a pipeline's in
   * the list would quietly misrepresent where the data came from.
   */
  source: ScanSource;
  /** Set for `manual` scans. Survives deletion of the uploader's account. */
  uploadedByEmail: string | null;
  /**
   * When component locations were extracted from this build's SBOM, or null if never.
   *
   * Null is what separates "this SBOM has no locations in it" from "nobody has looked at this
   * SBOM for locations yet". Without it both render as an empty path column and an
   * administrator has no way to tell whether running the backfill would change anything.
   */
  locationsExtractedAt: string | null;
  /**
   * When this scan's dependency edges were read. Null means nobody has looked.
   *
   * Separate from the location marker rather than merged into one "provenance extracted"
   * flag, because the two genuinely diverge on exactly the rows that matter: a scan
   * backfilled by the earlier, locations-only job has the first set and the second null.
   * One flag would either claim its dependants were checked when they were not, or
   * re-report its locations as missing when they are there.
   */
  dependenciesExtractedAt: string | null;
  /**
   * This build's vulnerability counts, application and base image apart. Null when the build has
   * never been matched (scanning off, or not reached yet).
   */
  vulnerabilities: ScanVulnerabilityCounts | null;
  /**
   * This build's packages split the same way as `vulnerabilities`: its own dependencies
   * (`app`) and its runtime image (`os`). Only the scan history list selects it.
   */
  packages?: { app: number; os: number };
}

/** One build's findings by severity, split into its own dependencies and its base image. */
export interface ScanSeverityCounts {
  app: SeverityCounts;
  os: SeverityCounts;
}

export interface ScanVulnerabilityCounts {
  /** Against the current vulnerability database. Moves with every database update. */
  today: ScanSeverityCounts;
  /**
   * As they stood when a newer build replaced this one as the project's current state,
   * frozen at that moment. Null for the current build, and for builds replaced before these
   * figures were recorded.
   */
  whenReplaced: ScanSeverityCounts | null;
  replacedAt: string | null;
  /** Findings on the KEV list at the same two moments. Null when not saved (builds replaced before 0.15.0). */
  kev: { today: { app: number; os: number } | null; whenReplaced: { app: number; os: number } | null };
}

/** Sortable columns of a component list - a scan's inventory, or a project's. */
export const componentListSort = defineSortTable(
  { name: "text", version: "text", ecosystem: "text", purl: "text" } as const,
  "name",
);

export const listScanComponentsQuerySchema = paginationQuerySchema
  .extend({
    search: z.string().trim().max(255).optional(),
    ecosystem: z.string().trim().max(64).optional(),
    /** Application libraries (`app`) or the runtime image's packages (`os`); both when absent. */
    scope: z.enum(["app", "os"]).optional(),
  })
  .merge(componentListSort.querySchema);
export type ListScanComponentsQuery = z.infer<typeof listScanComponentsQuerySchema>;

export interface ComponentRef {
  id: string;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
}

/**
 * A component as listed within one scan, carrying where it was found.
 *
 * Separate from `ComponentRef` because the location belongs to the scan, not to the package.
 * The diff and removed-package views compare packages across scans and deliberately keep the
 * plainer shape - a path that came from one of the two scans being compared would be read as
 * applying to both.
 */
export interface ScanComponentEntry extends ComponentRef {
  location: ComponentLocation;
}

// --- diff -------------------------------------------------------------------

/**
 * Compare two scans of the same project. When `fromScanId` is omitted the
 * API picks the immediately-previous scan; when `toScanId` is omitted it uses
 * the project's latest scan.
 */
export const scanDiffQuerySchema = z.object({
  fromScanId: uuidSchema.optional(),
  toScanId: uuidSchema.optional(),
});
export type ScanDiffQuery = z.infer<typeof scanDiffQuerySchema>;

export interface RemovedComponent extends ComponentRef {
  /** The most recent scan of this project that still contained the component. */
  lastSeenScanId: string;
  lastSeenAt: string;
  lastSeenBuildNumber: string | null;
}

export interface ScanDiff {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  fromScan: Pick<ScanSummary, "id" | "createdAt" | "commitSha" | "buildNumber">;
  toScan: Pick<ScanSummary, "id" | "createdAt" | "commitSha" | "buildNumber">;
  added: ComponentRef[];
  removed: RemovedComponent[];
  /** Same package name + ecosystem, different version. */
  changed: Array<{
    name: string;
    ecosystem: string;
    fromVersion: string | null;
    toVersion: string | null;
    fromComponentId: string;
    toComponentId: string;
  }>;
  unchangedCount: number;
  /** True when either side was capped; the counts are then lower bounds. */
  truncated: boolean;
  /** Only in the later build's source, which the earlier build did not check: seen for the first time, not added. */
  newlyVisible: ComponentRef[];
  /** In the earlier build's source, which the later build did not check: nothing says they are gone. */
  notChecked: number;
}

/**
 * Everything this project has *ever* shipped that its current build does
 * not contain.
 *
 * Distinct from the scan-to-scan diff: this looks across the whole retained
 * history, so a package dropped twenty builds ago still appears with the build
 * it was last seen in. This is the "package X was used before but is not in the
 * current build" view, and it is the reason scan history is kept indefinitely.
 */
/** Sortable columns of the removed-components table. Defaults to most recently dropped. */
export const removedComponentSort = defineSortTable(
  { name: "text", version: "text", ecosystem: "text", lastSeenAt: "date", purl: "text" } as const,
  "lastSeenAt",
);

export const listRemovedComponentsQuerySchema = paginationQuerySchema
  .extend({
    search: z.string().trim().max(255).optional(),
    ecosystem: z.string().trim().max(64).optional(),
    /**
     * When true, a package counts as removed only if no version of it remains.
     * When false (the default), an upgraded package reports its old version as
     * removed - which is usually what someone auditing a specific vulnerable
     * version wants to see.
     */
    ignoreVersion: z
      .enum(["true", "false"])
      .transform((v) => v === "true")
      .prefault("false"),
  })
  .merge(removedComponentSort.querySchema);
export type ListRemovedComponentsQuery = z.infer<typeof listRemovedComponentsQuerySchema>;

// --- deletion ---------------------------------------------------------------

/**
 * The outcome of removing one scan from a project's history.
 *
 * Every field exists because the caller cannot infer it. A deletion here is not a
 * row disappearing from a table: removing the current build promotes the one
 * before it, which changes the project's component list, its findings, and
 * its contribution to every dashboard figure. The UI has to be able to say which
 * of those happened, and the audit trail has to record it.
 */
export interface DeleteScanResponse {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  /** True when the deleted scan had been the project's current state. */
  wasLatest: boolean;
  /**
   * The build promoted back to current, or null when the project now has no
   * scans at all and has returned to "never scanned".
   *
   * Only meaningful when `wasLatest`; otherwise it is the unchanged current build.
   */
  currentScanId: string | null;
  /** Scans left in this project's history. */
  remainingScanCount: number;
  /**
   * Whether the raw CycloneDX document was removed along with the scan.
   *
   * False when another scan still holds a byte-identical SBOM - blobs are
   * content-addressed and therefore shared, so a rebuild of unchanged code has
   * the same key. Reported rather than assumed, because "the original upload is
   * gone" is a different claim from "the scan record is gone".
   */
  rawSbomDeleted: boolean;
}
