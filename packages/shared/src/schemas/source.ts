import { z } from "zod";
import type { BuildPackagesStatus } from "./build-packages.js";

// ---------------------------------------------------------------------------------------------
// Source packages: what a project's lock file lists, read from GitLab at the build's commit
// ---------------------------------------------------------------------------------------------

/** What is known about a build's source. A build nobody looked at is `not_checked`. */
export const sourceStates = [
  "checking",
  "read",
  "no_front_end",
  "choose",
  "no_lock_file",
  "different_repository",
  "failed",
  "not_checked",
] as const;
export type SourceState = (typeof sourceStates)[number];

/** The states somebody has to act on. */
export const SOURCE_NEEDS_ATTENTION: readonly SourceState[] = ["choose", "different_repository", "failed"];

/** Why, in one sentence each. `{detail}` is filled with what the platform found. */
const REASONS = {
  off: "Reading source packages is switched off for this project.",
  no_server: "No GitLab server is connected.",
  server_removed: "The GitLab server it was read from was removed. Connect it, link the repository to the project again, and it is read.",
  no_commit: "The build did not say which commit it was made from.",
  short_commit: "The build sent a shortened commit id. The full id is needed.",
  not_linked: "No repository is linked to this project.",
  other_server: "The build names a repository on a server that is not connected: {detail}.",
  several_linked: "Several repositories are linked, and the build does not say which one it was made from.",
  image_only: "Somebody chose to check the image only.",
  several_folders: "Lock files were found in several folders.",
  two_managers:
    "One folder holds lock files of two package managers, and package.json does not say which one is used. Only the one the build uses should stay.",
  file_missing: "The chosen lock file is not in this commit: {detail}.",
  no_lock_file: "There is a package.json but no lock file, so the exact versions cannot be known.",
  different_repository: "The build was made from {detail}.",
  commit_missing: "GitLab does not have this commit. It may have been replaced by a force push, or never pushed.",
  repository_missing: "GitLab no longer finds the linked repository, or the token cannot see it.",
  not_allowed: "The token is not allowed to read files in this repository.",
  token_rejected: "GitLab did not accept the token.",
  no_answer: "GitLab did not answer: {detail}",
  connection: "The connection to GitLab does not work: {detail}",
  too_many_files: "The repository has more files than the platform lists, and no lock file was among the first ones.",
  too_large: "The lock file is larger than {detail}.",
  damaged: "The lock file could not be understood. {detail}",
  unknown_version: "The lock file has a format the platform does not know. {detail}",
  no_packages: "The lock file lists no packages.",
  only_development: "The lock file lists only packages used for development.",
  too_many_packages: "The lock file is too long. {detail}",
  too_slow: "Reading the lock file took too long.",
  too_much_memory: "The lock file is too large to read.",
  error: "Something went wrong on the platform. The log says more.",
} as const;
export type SourceReason = keyof typeof REASONS;

export function sourceReasonText(reason: SourceReason | null, detail: string | null): string | null {
  if (!reason) return null;
  return (REASONS[reason] ?? REASONS.error).replace("{detail}", (detail ?? "").trim() || "no more is known").trim();
}

export interface SourceLockFile {
  path: string;
  /** npm, yarn or pnpm. */
  manager: string;
}

/** Entries of the lock files that were not added, by reason. */
export interface SourceLeftOut {
  development: number;
  own: number;
  local: number;
  noVersion: number;
}

export interface SourceStatus {
  state: SourceState;
  reason: SourceReason | null;
  /** The reason in words. */
  why: string | null;
  repository: string | null;
  candidates: SourceLockFile[];
  lockFiles: string[];
  packageCount: number | null;
  /** Of those, how many the image does not have. */
  sourceOnlyCount: number | null;
  mayIncludeDev: boolean;
  leftOut: SourceLeftOut | null;
  /** The search for lock files stopped at a limit. */
  incomplete: boolean;
  /** Reading is tried again then, after GitLab did not answer. */
  nextAttemptAt: string | null;
}

export const SOURCE_NOT_CHECKED: SourceStatus = {
  state: "not_checked",
  reason: null,
  why: null,
  repository: null,
  candidates: [],
  lockFiles: [],
  packageCount: null,
  sourceOnlyCount: null,
  mayIncludeDev: false,
  leftOut: null,
  incomplete: false,
  nextAttemptAt: null,
};

/** One short line about a build's source, the same on every screen, in the PDF and in exports. */
export function sourceLine(s: Pick<SourceStatus, "state" | "packageCount" | "lockFiles">): string {
  switch (s.state) {
    case "checking":
      return "Source: checking";
    case "read": {
      const n = s.packageCount ?? 0;
      const from = s.lockFiles.length === 1 ? s.lockFiles[0] : `${s.lockFiles.length} lock files`;
      return `Source: ${n.toLocaleString("en-US")} ${n === 1 ? "package" : "packages"} from ${from}`;
    }
    case "no_front_end":
      return "Source: nothing to read";
    case "choose":
      return "Source: choose a lock file";
    case "no_lock_file":
      return "Source: no lock file";
    case "different_repository":
      return "Source: different repository";
    case "failed":
      return "Source: could not be read";
    default:
      return "Source: not checked";
  }
}

/** Read, or nothing to read: the build's source part is known. */
export const sourceKnown = (state: SourceState): boolean => state === "read" || state === "no_front_end";

export const FROM_SOURCE_HELP =
  "Listed in the project\u2019s lock file. It was not seen in the image, so it may be bundled into the application\u2019s code or not shipped at all.";

/** Where a package of a build was seen. */
export type PackageSeenIn = "image" | "source" | "both";
export const seenInLabel: Record<PackageSeenIn, string> = { image: "Image", source: "Source", both: "Image and source" };

// ---- the project page ---------------------------------------------------------------------------

/** Over a set of projects: how many current builds had their source checked. */
export interface SourceCoverage {
  checked: number;
  notChecked: number;
  /** Of those not checked, how many had an earlier build whose source was. */
  checkedBefore: number;
}

/** The sentence beside a total that mixes projects with and without checked source; null when it does not. */
export function coverageText(c: SourceCoverage | null | undefined): string | null {
  if (!c || c.notChecked === 0) return null;
  const all = c.checked + c.notChecked;
  return `Source packages were checked for ${c.checked} of ${all} project${all === 1 ? "" : "s"}. For the others, only the image is counted.`;
}

/** The build before, when its source was read and this build's was not. */
export interface SourceGap {
  buildNumber: string | null;
  scanId: string;
  /** Packages only its lock file had. */
  packages: number;
}

export interface ProjectSource {
  status: SourceStatus;
  scanId: string | null;
  gap: SourceGap | null;
  choice: { paths: string[]; imageOnly: boolean; chosenBy: string | null; chosenAt: string } | null;
  /** This person may choose the lock file and try again. */
  canChoose: boolean;
  /** Reading is switched on for this project. */
  enabled: boolean;
  /** Its packages for building only. Null: checking them was never switched on. */
  buildPackages: BuildPackagesStatus | null;
}

export const sourceChoiceSchema = z
  .object({
    paths: z.array(z.string().trim().min(1).max(1024)).max(50).default([]),
    imageOnly: z.boolean().default(false),
  })
  .refine((v) => (v.imageOnly ? v.paths.length === 0 : v.paths.length > 0), "Choose at least one lock file, or the image only.");
export type SourceChoiceInput = z.input<typeof sourceChoiceSchema>;

// ---- Administration -----------------------------------------------------------------------------

export const sourceModes = ["off", "chosen", "all"] as const;
export type SourceMode = (typeof sourceModes)[number];

export const sourceSettingsSchema = z.object({
  mode: z.enum(sourceModes),
  /** For "chosen": the whole list. Left out: unchanged. */
  projectIds: z.array(z.string().uuid()).max(10_000).optional(),
});
export type SourceSettingsInput = z.input<typeof sourceSettingsSchema>;

/** Whether a server's token can list and download files, tried on one linked repository. */
export interface SourceAccessTest {
  serverId: string;
  serverName: string;
  repository: string | null;
  canList: boolean | null;
  canDownload: boolean | null;
  message: string;
}

export interface SourceOverview {
  mode: SourceMode;
  projects: Array<{ id: string; name: string }>;
  /** Projects' current builds in each state, per environment: never added up across them. */
  environments: Array<{ id: string; name: string; states: Record<SourceState, number> }>;
}

export interface SourceAttentionRow {
  scanId: string;
  projectId: string;
  projectName: string;
  environmentId: string;
  environmentName: string;
  buildNumber: string | null;
  status: SourceStatus;
}

export interface SourceNotLinkedRow {
  projectId: string;
  projectName: string;
  /** The strongest proposal, when there is one. */
  suggestion: { id: string; path: string; reason: string; sameName: boolean } | null;
}

export const acceptSuggestionsSchema = z.object({ ids: z.array(z.string().uuid()).min(1).max(200) });

export interface AcceptSuggestionsResult {
  linked: number;
  failed: Array<{ id: string; project: string; message: string }>;
}
