import { z } from "zod";
import { paginationQuerySchema } from "./common.js";
import { sortDirections } from "./sort.js";
import { repositoryPackagesFilters, type RepositoryPackagesSummary } from "./repository-packages.js";

/**
 * Repositories (Administration > Integrations > Repositories): which repositories no project checks,
 * and what their Dockerfiles start from. Read from GitLab in the background; nothing there changes.
 */

/** A chosen GitLab group: its subgroups count too. The id counts; the path is for reading and matching. */
export const repositoryGroupSchema = z.object({
  serverId: z.string().uuid(),
  id: z.number().int().positive(),
  path: z.string().trim().min(1).max(500),
});
export type RepositoryGroup = z.infer<typeof repositoryGroupSchema>;

export const repositoryLookModes = ["off", "groups", "all"] as const;
export type RepositoryLookMode = (typeof repositoryLookModes)[number];

const hour = z.number().int().min(0).max(23).nullable();
export const repositoryLookSettingsSchema = z
  .object({
    /** off: nothing is read. groups: linked repositories and these groups. all: every one the token can read. */
    mode: z.enum(repositoryLookModes).default("off"),
    groups: z.array(repositoryGroupSchema).max(50).default([]),
    /** Repositories of a person's own, not of a group. */
    personal: z.boolean().default(false),
    /** Scheduled rounds work only between these hours (server time, UTC); both null: any time. */
    windowStartHour: hour.default(null),
    windowEndHour: hour.default(null),
  })
  .refine((v) => (v.windowStartHour === null) === (v.windowEndHour === null), "Give both hours of the time window, or none.");
export type RepositoryLookSettings = z.infer<typeof repositoryLookSettingsSchema>;

/** One repository is asked about with at most this many requests; past it the result is "incomplete". */
export const LOOK_MAX_REQUESTS = 60;

/** What a look at a repository gave. A repository without a result was not looked at yet. */
export const repositoryLookStates = ["read", "incomplete", "empty", "no_branch", "code_off", "no_access", "failed"] as const;
export type RepositoryLookState = (typeof repositoryLookStates)[number];

/** Why a repository is no longer looked at. */
export const repositoryGoneReasons = ["archived", "deleting", "missing", "outside"] as const;
export type RepositoryGone = (typeof repositoryGoneReasons)[number];

export const repositoryCheckedStates = ["checked", "linked", "probably", "none", "unknown"] as const;
export type RepositoryCheckedState = (typeof repositoryCheckedStates)[number];

export const checkedStateLabel: Record<RepositoryCheckedState, string> = {
  checked: "Checked",
  linked: "Linked, no build",
  probably: "Probably checked",
  none: "No sign of a check",
  unknown: "Not known yet",
};
export const goneLabel: Record<RepositoryGone, string> = {
  archived: "Archived",
  deleting: "Marked for deletion",
  missing: "Deleted or not visible",
  outside: "Outside the chosen groups",
};
export const goneHelp: Record<RepositoryGone, string> = {
  archived: "It is archived in GitLab.",
  deleting: "It is marked for deletion in GitLab.",
  missing: "GitLab answers \"not found\". It says the same for a deleted repository and for one the token may not see, so which it is is not known.",
  outside: "The settings no longer include it.",
};
export const lookStateLabel: Record<Exclude<RepositoryLookState, "read">, string> = {
  incomplete: "Incomplete",
  empty: "Empty repository",
  no_branch: "No default branch",
  code_off: "Code switched off",
  no_access: "Could not be read",
  failed: "Could not be read",
};

/** What the files of a repository say it is made with. */
export const repositoryLanguages = ["JavaScript", "PHP", "Java or Kotlin", ".NET", "Python", "Go", "Ruby", "Rust", "Mobile app"] as const;
export type RepositoryLanguage = (typeof repositoryLanguages)[number];

/** One FROM of a Dockerfile that names an image. */
export interface BaseImage {
  /** The Dockerfile. */
  path: string;
  /** As written, with the defaults of ARG filled in. Null when it could not be told. */
  image: string | null;
  /** set_by_build: an ARG without a default. unreadable: not a valid image name, or the file is too large. */
  state: "ok" | "scratch" | "set_by_build" | "unreadable";
  /** The image that ships starts here; the others only build. */
  ships: boolean;
  /** "PHP 8.1", when it is a well-known image with a version. */
  product: string | null;
  /** From the support list. Null: not on it, so nothing is claimed. */
  support: { label: string; endsOn: string; ended: boolean; endsSoon: boolean } | null;
  /** The tag says no version (latest, or none). */
  versionUnknown: boolean;
}

export interface PhpVersion {
  /** "8.1" from a Dockerfile, or what composer.json asks for, as written. */
  text: string;
  from: "dockerfile" | "composer";
}

/** A project that checks a repository, or probably does. */
export interface CheckingProject {
  id: string;
  name: string;
  /** Environments with a current build, in stage order. */
  environments: string[];
  lastBuildAt: string | null;
  /** The current builds' packages came from the image only, or from the lock file too. */
  withSource: boolean;
}

export interface ProbableProject {
  id: string;
  name: string;
  /** ci: a build named this repository. The others: the names match, and how. */
  reason: "ci" | "name_and_commit" | "name";
  match: "exact" | "contains" | "similar" | null;
}

export interface RepositoryListRow {
  serverId: string;
  serverName: string;
  repoId: number;
  path: string;
  webUrl: string;
  lastActivityAt: string | null;
  checked: RepositoryCheckedState;
  projects: CheckingProject[];
  probably: ProbableProject[];
  /** The newest build of every project is older than the limit for stale projects. */
  noRecentBuild: boolean;
  gone: RepositoryGone | null;
  /** GitLab's last list did not have it, and it is not known why. */
  notListed: boolean;
  /** Null: not looked at yet. */
  state: RepositoryLookState | null;
  languages: RepositoryLanguage[];
  dockerfiles: number;
  baseImages: BaseImage[];
  php: PhpVersion[];
  lookedAt: string | null;
  /** Null: its packages are not read and never were. */
  packages: RepositoryPackagesSummary | null;
}

export interface RepositoryDetails extends RepositoryListRow {
  branch: string | null;
  commitSha: string | null;
  /** GitLab's own statement about the default branch: language and percent. */
  gitlabLanguages: Array<{ name: string; percent: number }> | null;
  /** Why it is incomplete, or could not be read, in words. */
  why: string[];
  /** Folders not looked into because they hold other people's code. */
  skippedFolders: string[];
  /** The last try failed and an older result is shown. */
  lastError: string | null;
}

export const repositoryListSorts = ["path", "activity"] as const;
export const repositoryListQuerySchema = paginationQuerySchema.extend({
  q: z.string().trim().max(255).optional(),
  /** A state, or waiting (not looked at yet), or gone (no longer looked at). Without it: all but gone. */
  show: z.enum([...repositoryCheckedStates, "waiting", "gone"]).optional(),
  group: z.string().trim().max(500).optional(),
  language: z.enum(repositoryLanguages).optional(),
  /** Only repositories with a base image whose security support has ended. */
  ended: z.enum(["true", "false"]).transform((v) => v === "true").optional(),
  packages: z.enum(repositoryPackagesFilters).optional(),
  sortBy: z.enum(repositoryListSorts).default("path"),
  sortDir: z.enum(sortDirections).default("asc"),
});
export type RepositoryListQuery = z.infer<typeof repositoryListQuerySchema>;

export interface RepositoryTiles {
  total: number;
  checked: number;
  linked: number;
  probably: number;
  none: number;
  unknown: number;
  waiting: number;
  gone: number;
}

export type RepositoryRoundProblem = "rate_limited" | "token" | "unreachable" | "held";

/** One server's round. */
export interface RepositoryRound {
  serverId: string;
  serverName: string;
  running: boolean;
  /** Started, and waiting for its time window or for the end of a pause. */
  waiting: boolean;
  /** Its first round ever is not finished. */
  first: boolean;
  startedAt: string | null;
  finishedAt: string | null;
  looked: number;
  left: number;
  requests: number;
  problem: RepositoryRoundProblem | null;
  problemText: string | null;
  problemSince: string | null;
  /** When it goes on by itself; null when somebody has to do something. */
  goesOnAt: string | null;
  /** Archived repositories, as GitLab counts them. Null when it does not say. */
  archived: number | null;
}

export interface RepositoryLookStatus {
  settings: RepositoryLookSettings;
  rounds: RepositoryRound[];
  nextRoundAt: string | null;
  /** Whether "no sign of a check" can be told, or why not. */
  links: { known: boolean; why: "off" | "failed" | "never" | null; detail: string | null };
  tiles: RepositoryTiles;
  /** Top-level groups in the list, for the filter. */
  groups: string[];
  personal: number;
  /** Per chosen group: how many repositories it holds, from the last list. */
  groupCounts: Array<{ serverId: string; id: number; repositories: number }>;
  /** Linked repositories outside the chosen groups: looked at all the same. */
  linkedOutside: { count: number; paths: string[] };
  staleDays: number;
}

/** A GitLab token that needs somebody: refused, or expiring within 30 days. For "Needs You". */
export interface RepositoryTokenNotice {
  serverId: string;
  serverName: string;
  kind: "refused" | "expired" | "expires";
  /** The day it expires, or since when it is refused. */
  at: string | null;
}
export const TOKEN_NOTICE_DAYS = 30;

const pair = z.object({ projectId: z.string().uuid(), serverId: z.string().uuid(), repoId: z.number().int().positive() });
export const linkProbableSchema = z.object({ items: z.array(pair).min(1).max(200) });
export const notThisProjectSchema = pair;
export interface LinkProbableResult {
  linked: number;
  failed: Array<{ project: string; repository: string; message: string }>;
}

/** The Dockerfiles of a project's linked repositories, for the project page. */
export interface ProjectDockerfiles {
  repositories: Array<{
    repoId: number;
    serverId: string;
    path: string;
    branch: string | null;
    commitSha: string | null;
    lookedAt: string | null;
    state: "read" | "incomplete" | "not_read" | "waiting" | "archived";
    baseImages: BaseImage[];
    php: PhpVersion[];
  }>;
}
