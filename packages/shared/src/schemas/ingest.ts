import { z } from "zod";
import { projectNameSchema } from "./project-instance.js";

/**
 * Metadata fields accepted alongside the `sbom` file part on
 * `POST /api/v1/scans`. Sent as `multipart/form-data`, so every value arrives
 * as a string and empty strings must be treated as absent - CI templates
 * routinely interpolate unset variables into empty form fields.
 */
const optionalFormString = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .transform((v) => (v === "" ? undefined : v))
    .optional();

export const ingestScanFieldsSchema = z.object({
  app_name: projectNameSchema,
  /**
   * Which estate this build belongs to, by name.
   *
   * Optional, and what happens when it is absent depends on the token: one bound to an
   * environment uses its own, which is what keeps every pipeline written before
   * environments existed working unchanged. An unbound token has no such default and the
   * upload is refused -- guessing whether an unlabelled build is production or test is not
   * a mistake that can be found later.
   *
   * Supplying it with a bound token is allowed and checked. A mismatch is rejected rather
   * than resolved in the token's favour, because a pipeline that names `production` and is
   * quietly written to `test` reports success while putting the build in the wrong estate.
   */
  environment: optionalFormString(60),
  commit_sha: optionalFormString(255),
  build_number: optionalFormString(255),
  pipeline_id: optionalFormString(255),
  image_ref: optionalFormString(1024),
  branch: optionalFormString(255),
  /**
   * The repository the build came from. Optional, added in 0.10: GitLab's CI_PROJECT_ID and
   * CI_PROJECT_URL, or Jenkins' GIT_URL. Used to suggest linking the project to it, and to read the
   * packages of its lock file.
   */
  repository_id: optionalFormString(64),
  repository_url: optionalFormString(1024),
  /**
   * About the image and the pipeline. A value that is not what it should be is left out and logged,
   * never a reason to refuse the upload: see `buildDetails` in ingestion.service.ts.
   */
  image_digest: z.string().optional(),
  version_tag: z.string().optional(),
  build_url: z.string().optional(),
});
export type IngestScanFields = z.infer<typeof ingestScanFieldsSchema>;

/**
 * Metadata accepted alongside the `sbom` file part on
 * `POST /api/v1/projects/:id/scans` - a signed-in user uploading an SBOM by
 * hand from a project's scan history.
 *
 * Deliberately the same field names as the CI form, minus `app_name` (the
 * project comes from the URL) and `pipeline_id` (a manual upload has no
 * pipeline). Matching names mean someone who has read the CI template can fill
 * this in without a second reference, and the stored row is indistinguishable in
 * shape from a pipeline's.
 */
export const manualUploadFieldsSchema = z.object({
  commit_sha: optionalFormString(255),
  build_number: optionalFormString(255),
  image_ref: optionalFormString(1024),
  branch: optionalFormString(255),
  /** Why this was uploaded by hand. Free text, surfaced on the scan detail page. */
  note: optionalFormString(500),
  /**
   * Set to `true` to store an SBOM this project has already received.
   *
   * Without it, a byte-identical re-upload is refused with a 409 rather than
   * silently creating a second identical build - a double-click on the upload
   * button is far more likely than a genuine need for the duplicate.
   */
  allow_duplicate: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),
});
export type ManualUploadFields = z.infer<typeof manualUploadFieldsSchema>;

/**
 * What `POST /scans` answers a pipeline. Pipelines read these fields and nobody updates them in
 * step with this platform, so they keep the names they had before "application" became "project".
 */
export interface IngestScanResponse {
  scanId: string;
  applicationId: string;
  projectId?: string;
  environmentId?: string;
  applicationName: string;
  applicationStatus: "active" | "inactive" | "pending_confirmation";
  applicationCreated: boolean;
  redirectedFrom: string | null;
  componentCount: number;
  /** Every entry that was not stored. `skippedByReason` adds up to it. */
  skippedComponents: number;
  skippedByReason: SkippedByReason;
}

/** Why entries of an SBOM were not stored. Only the first is normal; the others are faults in the file. */
export interface SkippedByReason {
  /** Entries of type "file": the files a scanner looked at, which are not packages. */
  files: number;
  /** Packages without a name. */
  missingName: number;
  /** Entries that are not a package description at all. */
  invalid: number;
}

/** What storing a scan produced. */
export interface StoredScanResult {
  scanId: string;
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  projectName: string;
  projectStatus: "active" | "inactive" | "pending_confirmation";
  /** True when this scan caused the project to be auto-created as pending. */
  projectCreated: boolean;
  /** Set when an alias from a merge-always redirected this scan to another app. */
  redirectedFrom: string | null;
  componentCount: number;
  /** Components in the SBOM that were skipped, with a reason, so CI logs are actionable. */
  skippedComponents: number;
  skippedByReason: SkippedByReason;
}

export interface ManualUploadResponse extends StoredScanResult {
  /** Always `manual` here. Present so the client renders provenance from the response, not an assumption. */
  source: "manual";
  /**
   * True when this scan is now the project's current build.
   *
   * Effectively always true - a manual upload is stamped `now()`, and the latest
   * pointer only moves forward - but reported rather than assumed, because the
   * pointer is advanced by SQL that a concurrent CI push also competes in.
   */
  becameLatest: boolean;
  /**
   * The earlier scan this upload duplicates, when it was stored anyway via
   * `allow_duplicate`. Null on a first upload.
   */
  duplicateOfScanId: string | null;
}

/**
 * `error.details` on the 409 a duplicate upload receives.
 *
 * Names the existing scan so the UI can link to it instead of asking the user to
 * go hunting for the build they may have already uploaded.
 */
export interface DuplicateSbomDetails {
  existingScanId: string;
  existingScanCreatedAt: string;
  existingBuildNumber: string | null;
  /** True when the matching scan is the project's current build. */
  existingIsLatest: boolean;
}
