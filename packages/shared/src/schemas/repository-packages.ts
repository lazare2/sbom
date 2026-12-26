import { z } from "zod";
import type { BuildPackagesStatus } from "./build-packages.js";
import { paginationQuerySchema } from "./common.js";
import type { SourceLeftOut } from "./source.js";
import type { SeverityCounts } from "./vulnerability.js";

/**
 * Packages of repositories no project checks: read from their lock files on the default branch, for
 * administrators only. Never part of a project's figures.
 */

export const repositoryPackagesModes = ["off", "chosen", "all"] as const;
export const repositoryPackagesSettingsSchema = z.object({
  /** off: nothing new is read. chosen: the ones a person chose. all: also every one with no sign of a check. */
  mode: z.enum(repositoryPackagesModes).default("off"),
});
export type RepositoryPackagesSettings = z.infer<typeof repositoryPackagesSettingsSchema>;

/** Requests one repository's lock files may take, on top of the look at it. */
export const PACKAGES_MAX_REQUESTS = 40;
/** Days a result stays once its repository is no longer read. */
export const PACKAGES_KEPT_DAYS = 30;

/** no_lock_file: a manifest without one, so exact versions are not known. none: no npm or Composer files. */
export const repositoryPackagesStates = ["read", "incomplete", "no_lock_file", "none", "not_read"] as const;
export type RepositoryPackagesState = (typeof repositoryPackagesStates)[number];

/** Why a result is no longer renewed. */
export type RepositoryPackagesEnd = "linked" | "stopped" | "gone" | "not_chosen";

/** What the list of repositories says about one repository's packages. */
export interface RepositoryPackagesSummary {
  /** reading: chosen, or taken by the setting. ended: an older result, until it goes. */
  reading: boolean;
  /** Null: chosen, and not read yet. */
  state: RepositoryPackagesState | null;
  /** Somebody asked to read it again, and it was not read yet. */
  again: boolean;
  packages: number;
  /** Packages by their highest severity. */
  critical: number;
  high: number;
  otherVulnerable: number;
  malicious: number;
  /** Packages no scanner has checked yet: without them "none found" would be a guess. */
  notChecked: number;
  /** The same for the malicious check. */
  maliciousNotChecked: number;
  end: { why: RepositoryPackagesEnd; removedOn: string } | null;
}

export interface RepositoryLockFile {
  path: string;
  /** npm, yarn, pnpm or composer. */
  manager: string;
  /** Null: read. Otherwise why there are no packages, in words. */
  problem: string | null;
  /** It could not be read. False with a problem: read, and there is nothing in it. */
  failed: boolean;
  packages: number;
  /** The file does not say which packages are for development only, so they are counted. */
  mayIncludeDev: boolean;
  leftOut: SourceLeftOut | null;
}

export interface RepositoryMaliciousPackage {
  /** With `buildOnly` the id of the build package. */
  componentId: number;
  /** Only listed for developing and building. */
  buildOnly: boolean;
  name: string;
  version: string | null;
  ecosystem: string;
  lockFiles: string[];
  foundAt: string;
  reports: Array<{ id: string; summary: string | null; url: string | null }>;
  seen: { at: string; by: string; note: string | null } | null;
}

/** The packages of one repository, for its page. */
export interface RepositoryPackagesReport extends RepositoryPackagesSummary {
  serverId: string;
  repoId: number;
  path: string;
  webUrl: string;
  /** Reading packages is switched on. */
  on: boolean;
  /** Its packages may be read: no project is linked to it, and none probably uses it. */
  canRead: boolean;
  branch: string | null;
  commitSha: string | null;
  readAt: string | null;
  /** Why it is incomplete, in words. */
  why: string[];
  /** Packages by their highest severity. */
  counts: SeverityCounts;
  lockFiles: RepositoryLockFile[];
  maliciousPackages: RepositoryMaliciousPackage[];
  /** Its packages for building only. Null: checking them was never switched on. */
  buildPackages: BuildPackagesStatus | null;
}

export interface RepositoryPackagesStatus {
  settings: RepositoryPackagesSettings;
  /** Switched on, and the look at repositories too. */
  on: boolean;
  /** Repositories that are read. */
  repositories: number;
  /** Repositories with no sign of a check that are not read. */
  canChoose: number;
  /** Different packages in them, and how many of those no build has. */
  packages: number;
  onlyInRepositories: number;
  /** Of those only in repositories: checked by the local scanners, and asked at Xray (null: switched off). */
  checked: number;
  askedXray: number | null;
  /** Packages builds have or had: what the scanners check without this. */
  packagesOfProjects: number;
}

/** For "Needs You". */
export interface RepositoryPackagesNotices {
  malicious: Array<{ serverId: string; repoId: number; path: string; name: string; version: string | null; foundAt: string; buildOnly: boolean }>;
  /** Repositories with a lock file that could not be read. */
  unreadable: number;
}

/** The list's filter. not_chosen: could be read, and is not. */
export const repositoryPackagesFilters = ["malicious", "vulnerable", "no_lock_file", "not_read", "waiting", "not_chosen"] as const;
export type RepositoryPackagesFilter = (typeof repositoryPackagesFilters)[number];

const at = z.object({ serverId: z.string().uuid(), repoId: z.number().int().positive() });
/** read: choose them. stop: do not read them, whatever the setting says. */
export const chooseRepositoriesSchema = z.object({ action: z.enum(["read", "stop"]), items: z.array(at).min(1).max(500) });
export interface ChooseRepositoriesResult {
  changed: number;
  /** Not taken: linked to a project, probably checked, or not in the list. */
  refused: string[];
}
export const repositoryMaliciousSeenSchema = z.object({ componentId: z.number().int().positive(), buildOnly: z.boolean().default(false), note: z.string().trim().max(500).optional() });

export const repositoryPackageListQuerySchema = paginationQuerySchema.extend({ q: z.string().trim().max(255).optional() });
export type RepositoryPackageListQuery = z.infer<typeof repositoryPackageListQuerySchema>;
export interface RepositoryPackageRow {
  componentId: number;
  name: string;
  version: string | null;
  ecosystem: string;
  lockFiles: string[];
  checked: boolean;
}
