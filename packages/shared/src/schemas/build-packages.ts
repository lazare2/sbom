import { z } from "zod";

/**
 * Build packages: what a lock file lists for developing and building only. Checked for one thing,
 * whether they are malicious. Never a vulnerability, never in a package count.
 */

export const BUILD_ONLY_LABEL = "Build only";
export const BUILD_ONLY_HELP =
  "Used while building, not found in the product. A malicious build package may have run in the pipeline: change the passwords and tokens it could reach.";

/**
 * cannot_tell: the lock file does not say which packages are for building only, so they are checked as
 * normal packages. none: nothing to read. waiting: not checked yet. not_checked: the source was not read.
 */
export const buildPackagesStates = ["checked", "cannot_tell", "none", "waiting", "failed", "not_checked"] as const;
export type BuildPackagesState = (typeof buildPackagesStates)[number];

/** The states in which nothing may be said about malicious build packages. */
export const BUILD_PACKAGES_UNKNOWN: readonly BuildPackagesState[] = ["waiting", "failed", "not_checked"];

/** The build packages of a project's current build, or of a repository. */
export interface BuildPackagesStatus {
  state: BuildPackagesState;
  /** Different build packages; null when they were not read. */
  packages: number | null;
  /** Of those, malicious and not acknowledged for the project. */
  malicious: number;
  /** Several lock files, and one of them does not say which packages are for building only. */
  partly: boolean;
  /** The reason in words. */
  why: string | null;
  /** Reading is tried again then. */
  nextAttemptAt: string | null;
  /** The feed they were checked against. */
  feedBuiltAt: string | null;
  /** Checking build packages is switched on. */
  on: boolean;
  /** Reading can be asked for. */
  canCheck: boolean;
}

export const buildPackagesSettingsSchema = z.object({ on: z.boolean() });
export type BuildPackagesSettingsInput = z.infer<typeof buildPackagesSettingsSchema>;

export interface BuildPackagesOverview {
  on: boolean;
  /** Why nothing is read although it is switched on: source packages or the malicious check is off. */
  blocked: "source" | "malicious" | null;
  /** Projects' current builds per state and environment: never added up across them. */
  environments: Array<{ id: string; name: string; states: Record<BuildPackagesState, number> }>;
  /** Current builds with a lock file that was read, and how many of them were tried. */
  builds: { all: number; done: number };
  /** Requests are only sent in the time window of Repositories, and it is closed now. */
  windowClosed: boolean;
  /** Repositories without an image: null while their packages are not read. */
  repositories: { all: number; done: number } | null;
  /** Different build packages stored. */
  packages: number;
}

