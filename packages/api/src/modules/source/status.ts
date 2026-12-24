import { sql, type SQL } from "drizzle-orm";
import { SOURCE_NOT_CHECKED, sourceReasonText, type SourceLeftOut, type SourceLockFile, type SourceReason, type SourceState, type SourceStatus } from "@sbom/shared";

/** What a page needs about a build's source, over `LEFT JOIN scan_source src ON src.scan_id = ...`. */
export const SOURCE_COLUMNS: SQL = sql`
  src.state AS src_state, src.reason AS src_reason, src.detail AS src_detail, src.repo_path AS src_repo_path,
  src.candidates AS src_candidates, src.lock_files AS src_lock_files, src.package_count AS src_package_count,
  src.source_only_count AS src_source_only_count, src.may_include_dev AS src_may_include_dev, src.left_out AS src_left_out,
  src.incomplete AS src_incomplete, src.next_attempt_at AS src_next_attempt_at`;

export interface SourceRow {
  src_state: SourceState | null;
  src_reason: SourceReason | null;
  src_detail: string | null;
  src_repo_path: string | null;
  src_candidates: SourceLockFile[] | null;
  src_lock_files: string[] | null;
  src_package_count: number | string | null;
  src_source_only_count: number | string | null;
  src_may_include_dev: boolean | null;
  src_left_out: SourceLeftOut | null;
  src_incomplete: boolean | null;
  src_next_attempt_at: Date | string | null;
}

/** A build without a row was never looked at: not checked. */
export function sourceStatusOf(r: SourceRow): SourceStatus {
  if (!r.src_state) return SOURCE_NOT_CHECKED;
  const number = (v: number | string | null) => (v === null ? null : Number(v));
  return {
    state: r.src_state,
    reason: r.src_reason,
    why: sourceReasonText(r.src_reason, r.src_detail),
    repository: r.src_repo_path,
    candidates: r.src_candidates ?? [],
    lockFiles: r.src_lock_files ?? [],
    packageCount: number(r.src_package_count),
    sourceOnlyCount: number(r.src_source_only_count),
    mayIncludeDev: r.src_may_include_dev === true,
    leftOut: r.src_left_out,
    incomplete: r.src_incomplete === true,
    nextAttemptAt: r.src_state === "checking" && r.src_reason && r.src_next_attempt_at ? new Date(r.src_next_attempt_at).toISOString() : null,
  };
}
