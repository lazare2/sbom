import { z } from "zod";
import type { Paginated } from "./common.js";

/** The gitleaks build the server image carries. The admin page compares the found one with it. */
export const GITLEAKS_PINNED_VERSION = "8.30.1";

/** Whether the server found the gitleaks program, and which version it is. */
export interface GitleaksStatus {
  found: boolean;
  /** Where it was found, or null. */
  path: string | null;
  /** As `gitleaks version` printed it, without a leading "v". Null when it could not be run. */
  version: string | null;
  /** The version this release was built with. */
  pinnedVersion: string;
  /** Why it was not found or could not be run, in plain words. */
  problem: string | null;
}

/** Whether the server found git, which gitleaks needs to read a repository's history. */
export interface GitStatus {
  found: boolean;
  version: string | null;
  problem: string | null;
}

// ---- settings ---------------------------------------------------------------------------------

/** Roles that can be allowed to see secrets, besides administrators (who always can). */
export const SECRET_VIEWER_ROLES = ["tribe_manager", "squad_lead", "member"] as const;
export type SecretViewerRole = (typeof SECRET_VIEWER_ROLES)[number];

export const SECRET_SCAN_EVERY_HOURS = [6, 12, 24, 48, 168] as const;

/**
 * A branch name as Administration may list it: letters, digits and . _ / - only, not starting
 * with "-" or ".", no "..", "//", trailing "/" or ".lock". Stricter than git, so a name can never
 * be read as an option or a range.
 */
export const secretBranchNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9_][A-Za-z0-9._/-]*$/, "Letters, digits and . _ / - only")
  .refine((b) => !b.includes("..") && !b.includes("//") && !b.endsWith("/") && !b.endsWith(".lock"), "Not a branch name git allows");

/** The branches scanned per environment (by environment id), besides each repository's default branch. */
export const secretEnvironmentBranchesSchema = z.record(z.string().uuid(), z.array(secretBranchNameSchema).max(30));
export type SecretEnvironmentBranches = z.infer<typeof secretEnvironmentBranchesSchema>;

/** Every branch listed for any environment, once, in the order first listed. */
export function listedBranches(byEnvironment: SecretEnvironmentBranches): string[] {
  return [...new Set(Object.values(byEnvironment).flat())];
}

/** A GitLab group whose repositories (its subgroups' too) are scanned. The id counts; the path is for reading. */
export const secretScanGroupSchema = z.object({
  serverId: z.string().uuid(),
  id: z.number().int().positive(),
  path: z.string().trim().min(1).max(500),
});
export type SecretScanGroup = z.infer<typeof secretScanGroupSchema>;
export const secretScanGroupsSchema = z.array(secretScanGroupSchema).max(50);

export interface SecretGroupHit {
  id: number;
  path: string;
  name: string;
}

/** What chosen groups hold now. Null counts: GitLab could not list the group, and why. */
export interface SecretGroupsPreview {
  groups: { serverId: string; id: number; repositories: number | null; linked: number | null; problem: string | null }[];
  /** Repositories linked to a project, on every server: always scanned. */
  linked: number;
  /** Further repositories the groups add, each counted once. */
  more: number;
}

export const secretScanningConfigSchema = z.object({
  /** admins: only administrators see findings. roles: also the chosen roles, on projects they can open. */
  visibility: z.enum(["admins", "roles"]),
  roles: z.array(z.enum(SECRET_VIEWER_ROLES)),
  /**
   * linked: repositories linked to a project. groups: those, and every repository of the chosen
   * GitLab groups. all: every repository the GitLab token can read.
   */
  scope: z.enum(["linked", "groups", "all"]),
  groups: secretScanGroupsSchema.default([]),
  /** Scheduled scans on or off. "Scan now" works either way. */
  scheduled: z.boolean(),
  everyHours: z.union([z.literal(6), z.literal(12), z.literal(24), z.literal(48), z.literal(168)]),
  /** Scheduled scans start only between these hours (server time, UTC); both null: any time. */
  windowStartHour: z.number().int().min(0).max(23).nullable(),
  windowEndHour: z.number().int().min(0).max(23).nullable(),
  /** How many repositories are scanned at the same time. */
  parallel: z.number().int().min(1).max(4),
  /** Larger repositories are skipped and listed as too large. */
  maxRepositoryMb: z.number().int().min(10).max(50_000),
  /** One repository's download and scan give up after this long. */
  timeoutMinutes: z.number().int().min(1).max(240),
  /**
   * Branches scanned besides the default branch, by environment: exact names (Production: main,
   * master). A repository is scanned on its default branch and on each listed branch it has.
   */
  environmentBranches: secretEnvironmentBranchesSchema.default({}),
});
export type SecretScanningConfig = z.infer<typeof secretScanningConfigSchema>;

export const DEFAULT_SECRET_SCANNING_CONFIG: SecretScanningConfig = {
  visibility: "roles",
  roles: ["tribe_manager", "squad_lead", "member"],
  scope: "linked",
  groups: [],
  scheduled: true,
  everyHours: 24,
  windowStartHour: null,
  windowEndHour: null,
  parallel: 2,
  maxRepositoryMb: 2_000,
  timeoutMinutes: 30,
  environmentBranches: {},
};

export type SecretScanState = "ok" | "waiting" | "running" | "failed" | "too_large";

// ---- detection rules ---------------------------------------------------------------------------

/**
 * What counts as a test folder or test file when "skip test folders" is on: folders named test,
 * tests, __tests__, spec, specs, fixture(s), testdata, __mocks__, mock(s), and files named like
 * x.test.js, x.spec.ts, x_test.go, test_x.py. Matched against the path inside the repository
 * (PostgreSQL regular expression, case-insensitive).
 */
export const SECRET_TEST_PATH_PATTERN =
  "(^|/)(tests?|__tests__|specs?|fixtures?|testdata|__mocks__|mocks?)/|(^|/)[^/]+[._-](test|spec)s?\\.[a-z0-9]+$|(^|/)test_[^/]+\\.py$";

/**
 * The platform's own detection rules, on top of gitleaks' built-in ones. A repository's own
 * .gitleaks.toml and .gitleaksignore are never used.
 *
 * - Turned-off rules, skipped paths and test folders hide findings on the platform: nothing is
 *   lost, and loosening the rules brings them back without a new scan.
 * - Placeholder words go to gitleaks (only it sees the secret): a secret containing one is not
 *   reported by the next scans.
 */
export const secretRulesSchema = z.object({
  disabledRules: z
    .array(z.string().trim().regex(/^[a-z0-9][a-z0-9._-]{0,99}$/i, "A rule name: letters, digits, dots, dashes"))
    .max(200)
    .default([]),
  skipPaths: z.array(z.string().trim().min(1).max(300)).max(200).default([]),
  placeholderWords: z
    .array(z.string().trim().toLowerCase().regex(/^[a-z0-9._-]{3,40}$/, "A word of 3 to 40 letters, digits, dots, dashes or underscores"))
    .max(200)
    .default([]),
  skipTestFolders: z.boolean().default(false),
});
export type SecretRules = z.infer<typeof secretRulesSchema>;

/** A cautious start: places that never hold a real secret of the team's own, and placeholder words. */
export const DEFAULT_SECRET_RULES: SecretRules = {
  disabledRules: [],
  skipPaths: [
    "(^|/)node_modules/",
    "(^|/)(vendor|third_party|bower_components)/",
    "\\.min\\.(js|css)$",
    "\\.(js|css)\\.map$",
    "(^|/)(package-lock\\.json|yarn\\.lock|pnpm-lock\\.yaml|composer\\.lock|Gemfile\\.lock|poetry\\.lock|Cargo\\.lock|go\\.sum)$",
  ],
  placeholderWords: ["dummy", "placeholder", "changeme", "sample", "fake"],
  skipTestFolders: false,
};

/** Why the platform's rules hide a finding. */
export type SecretHiddenBy = "rule" | "path" | "test_folder";

export const SECRET_HIDDEN_LABELS: Record<SecretHiddenBy, string> = {
  rule: "Rule turned off",
  path: "Skipped path",
  test_folder: "Test folder",
};

export interface SecretRulesState {
  rules: SecretRules;
  /** Open findings the saved rules hide now. */
  hiddenOpen: number;
  /** Every rule among the findings stored, for choosing which to turn off. */
  rulesSeen: { ruleId: string; open: number }[];
}

/** What a set of rules would hide, before saving it. */
export interface SecretRulesPreview {
  open: { rule: number; path: number; testFolder: number; total: number };
  all: number;
  /** Open findings the saved rules hide now. */
  hiddenNow: number;
  /** Some open findings it would hide, to check the patterns do what was meant. */
  examples: { repositoryPath: string; file: string; ruleId: string; hiddenBy: SecretHiddenBy }[];
}

export interface SecretScanCoverage {
  inScope: number;
  scanned: number;
  waiting: number;
  failed: number;
  tooLarge: number;
}

/** Administration -> Security -> Secret Scanning. */
export interface SecretScanningSettings {
  enabled: boolean;
  gitleaks: GitleaksStatus;
  git: GitStatus;
  config: SecretScanningConfig;
  /** Repositories in scope, and how their last scans went. */
  coverage: SecretScanCoverage;
  queue: { waiting: number; running: number };
  lastScheduledAt: string | null;
  nextScheduledAt: string | null;
  /** GitLab servers connected, so the page can say none is. */
  servers: number;
}

export const setSecretScanningSchema = z.object({
  enabled: z.boolean(),
});
export type SetSecretScanning = z.infer<typeof setSecretScanningSchema>;

// ---- what a viewer may do ---------------------------------------------------------------------

export interface SecretsAccess {
  /** The module is switched on. */
  enabled: boolean;
  /** This person may open the Secrets area. */
  canSee: boolean;
  isAdmin: boolean;
}

// ---- findings ---------------------------------------------------------------------------------

export const SECRET_FINDING_STATUSES = ["open", "revoked", "false_positive", "test_data"] as const;
export type SecretFindingStatus = (typeof SECRET_FINDING_STATUSES)[number];

export const SECRET_STATUS_LABELS: Record<SecretFindingStatus, string> = {
  open: "Open",
  revoked: "Revoked",
  false_positive: "False positive",
  test_data: "Test data",
};

/** Rules gitleaks names after a token format; the generic ones match any key-like value. */
export function secretKind(ruleId: string): "known" | "generic" {
  return ruleId.startsWith("generic") ? "generic" : "known";
}

export interface SecretProjectRef {
  id: string;
  name: string;
}

export interface SecretRepositoryRef {
  id: string;
  serverName: string;
  path: string;
  webUrl: string;
  defaultBranch: string | null;
}

export interface SecretFindingRow {
  id: string;
  ruleId: string;
  kind: "known" | "generic";
  status: SecretFindingStatus;
  repository: SecretRepositoryRef;
  projects: SecretProjectRef[];
  /** Full path inside the repository. */
  file: string;
  startLine: number;
  endLine: number;
  startColumn: number;
  endColumn: number;
  /** The commit that added it; null when only found in the current code. */
  commit: string | null;
  committedAt: string | null;
  authorName: string | null;
  authorEmail: string | null;
  /** A masked hint: never the secret. */
  hint: string;
  /** Still in the current code of a scanned branch; null before a scan has checked. */
  inCurrent: boolean | null;
  /**
   * The branches it was found on, and through them its environments (those listing the branch).
   * inCurrent: in that branch's current files at its last scan; false when only in its history.
   */
  branches: SecretFindingBranch[];
  allowedInCode: boolean;
  /** How it was allowed: a gitleaks:allow comment, or listed in the repository's .gitleaksignore. */
  allowedHow: "comment" | "ignore_file" | null;
  /** Hidden by the platform's detection rules, and why; null when shown. */
  hiddenBy: SecretHiddenBy | null;
  firstSeenAt: string;
  /** Link to the line at the commit that added it (or in the default branch). */
  lineUrl: string;
}

export interface SecretFindingBranch {
  name: string;
  inCurrent: boolean | null;
  /** Names of the environments that list this branch; empty when none does. */
  environments: string[];
  /** No longer scanned: removed from the lists, or gone from the repository. */
  stale: boolean;
}

export interface SecretFindingDetail extends SecretFindingRow {
  description: string;
  commitMessage: string | null;
  commitUrl: string | null;
  currentUrl: string | null;
  committerName: string | null;
  committerEmail: string | null;
  /** The author email belongs to a platform account. */
  authorHasAccount: boolean;
  allowed: { commit: string | null; authorName: string | null; at: string | null; message: string | null; commitUrl: string | null } | null;
  /** The same secret, recognized by its hash, in other places. */
  elsewhere: { findingId: string | null; repositoryPath: string; file: string; webUrl: string }[];
  decision: {
    status: SecretFindingStatus;
    reason: string | null;
    by: string | null;
    at: string | null;
    /** Decided for every repository with this same value, now and in later scans. */
    everywhere: boolean;
  } | null;
  /** The repository has its own .gitleaks.toml or .gitleaksignore (not used by the platform). */
  repositoryIgnoreFiles: string[];
  /** This person may mark it Revoked, False positive or Test data. */
  canDecide: boolean;
  /** This person may decide for every repository with this value (administrators). */
  canDecideEverywhere: boolean;
  /** This person may ask for a scan of its repository. */
  canScan: boolean;
}

export const secretFindingsQuerySchema = z.object({
  /**
   * open (default), closed (any decision), all, or one status; hidden: what the detection rules
   * hide (every other choice leaves those out).
   */
  status: z.enum(["open", "closed", "all", "hidden", ...SECRET_FINDING_STATUSES]).default("open"),
  q: z.string().trim().max(200).optional(),
  rule: z.string().trim().max(200).optional(),
  kind: z.enum(["known", "generic"]).optional(),
  where: z.enum(["current", "history"]).optional(),
  allowed: z.enum(["yes", "no"]).optional(),
  project: z.string().uuid().optional(),
  repository: z.string().uuid().optional(),
  /** Found on this branch (exact name). */
  branch: z.string().trim().max(200).optional(),
  /**
   * Found on a branch this environment lists (by id). Not named "environment": that name in an
   * address belongs to the SBOM area's environment picker.
   */
  environmentId: z.string().uuid().optional(),
  /** Only projects of the viewer's own squads and tribes. */
  mine: z.enum(["1", "0"]).optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(200).default(50),
});
export type SecretFindingsQuery = z.infer<typeof secretFindingsQuerySchema>;

export interface SecretFindingsPage extends Paginated<SecretFindingRow> {
  /** Every rule among the findings this person can see, for the filter. */
  rules: string[];
  /** Every branch among the findings this person can see, for the filter. */
  branches: string[];
}

export const secretDecisionSchema = z
  .object({
    status: z.enum(SECRET_FINDING_STATUSES),
    reason: z.string().trim().max(1000).default(""),
    /** Also every other repository with this same value, and those found later (administrators). */
    everywhere: z.boolean().default(false),
  })
  .refine((d) => d.status === "open" || d.reason.length > 0, { message: "A reason is needed", path: ["reason"] });
export type SecretDecision = z.infer<typeof secretDecisionSchema>;

// ---- overview, projects, repositories ---------------------------------------------------------

export const secretListQuerySchema = z.object({
  q: z.string().trim().max(200).optional(),
  mine: z.enum(["1", "0"]).optional(),
  /** Repositories only: those linked to no project (listed while more than linked ones are in scope). */
  unlinked: z.enum(["1", "0"]).optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(200).default(10),
});
export type SecretListQuery = z.infer<typeof secretListQuerySchema>;

export interface SecretProjectRow {
  id: string;
  name: string;
  /** Squad and tribe names the project is given to, in name order. */
  squads: string[];
  tribes: string[];
  repositories: { path: string; webUrl: string }[];
  open: number;
  inCurrent: number;
  known: number;
  generic: number;
  allowed: number;
  closed: number;
  lastScanAt: string | null;
  /** The worst state among its repositories. */
  scanState: SecretScanState;
  scanProblem: string | null;
}

export type SecretProjectsPage = Paginated<SecretProjectRow>;

export interface SecretsOverview {
  totals: {
    open: number;
    inCurrent: number;
    known: number;
    generic: number;
    allowed: number;
    projects: number;
    repositories: number;
    /** Open findings the detection rules hide: not counted above. */
    hidden: number;
  };
  /** New and closed findings per month, last six months, oldest first ("2026-12"). */
  months: { month: string; found: number; closed: number }[];
  last30: { found: number; closed: number };
  coverage: SecretScanCoverage;
  lastScanAt: string | null;
}

/** The Trends page: how many months, and one squad and / or tribe by name. */
export const secretTrendsQuerySchema = z.object({
  months: z.enum(["3", "6", "12"]).default("6"),
  squad: z.string().trim().min(1).max(200).optional(),
  tribe: z.string().trim().min(1).max(200).optional(),
});
export type SecretTrendsQuery = z.infer<typeof secretTrendsQuerySchema>;

export interface SecretTrendsRow {
  /** The squad or tribe; null for repositories without one. */
  name: string | null;
  openAtStart: number;
  open: number;
  /** First seen after the repository's first scan. */
  found: number;
  /** Already there when the repository was first scanned. */
  firstScan: number;
  closed: number;
  /** Open at the end of each month of the period, oldest first. */
  openByMonth: number[];
}

export interface SecretTrends {
  /** Oldest first ("2026-12"); the last one is the current month so far. */
  months: { month: string; found: number; firstScan: number; closed: number; open: number }[];
  totals: Omit<SecretTrendsRow, "name" | "openByMonth">;
  /** Half of the findings closed in the period were closed within this many days; null when none were. */
  medianDaysToClose: number | null;
  squads: SecretTrendsRow[];
  tribes: SecretTrendsRow[];
  /** What the filters offer: every squad and tribe of the repositories this person may see. */
  options: { squads: string[]; tribes: string[] };
}

export interface SecretRepositoryRow extends SecretRepositoryRef {
  projects: SecretProjectRef[];
  open: number;
  closed: number;
  lastScanAt: string | null;
  scanState: SecretScanState;
  scanProblem: string | null;
  lastCommit: string | null;
  /** The branches its scans read (the default branch and the listed ones it has), with their last scan. */
  branches: { name: string; lastScanAt: string | null }[];
  /** Its own .gitleaks.toml or .gitleaksignore, seen at the last scan; the platform does not use them. */
  ignoreFiles: string[];
}

export type SecretRepositoriesPage = Paginated<SecretRepositoryRow> & {
  /** More than linked repositories are in scope: chosen GitLab groups, or every repository. */
  scopeAll: boolean;
};

export interface SecretProjectDetail {
  project: SecretProjectRef;
  repositories: SecretRepositoryRow[];
  canScan: boolean;
}

// ---- one-off scans -----------------------------------------------------------------------------

/** Results of a one-off scan are deleted this long after it. */
export const ONE_OFF_KEPT_DAYS = 30;

export const oneOffScanInputSchema = z.object({
  serverId: z.string().uuid(),
  /** GitLab's own id of the repository. */
  repoId: z.number().int().positive(),
  /** Left out: the default branch. */
  branch: secretBranchNameSchema.optional(),
});
export type OneOffScanInput = z.infer<typeof oneOffScanInputSchema>;

export interface OneOffScan {
  id: string;
  serverName: string;
  path: string;
  webUrl: string;
  /** The branch asked for, then the one scanned; null: the default branch, not known yet. */
  branch: string | null;
  status: "waiting" | "running" | "done" | "failed" | "too_large";
  requestedBy: string | null;
  requestedAt: string;
  finishedAt: string | null;
  problem: string | null;
  /** Null until it is done: not scanned is never shown as 0. */
  findings: number | null;
  /** Further findings the detection rules hide. */
  hidden: number | null;
  deletedOn: string | null;
  scannedRegularly: boolean;
}

export interface OneOffFinding {
  id: string;
  ruleId: string;
  kind: "known" | "generic";
  file: string;
  startLine: number;
  commit: string | null;
  committedAt: string | null;
  authorName: string | null;
  authorEmail: string | null;
  hint: string;
  inCurrent: boolean;
  allowedHow: "comment" | "ignore_file" | null;
  lineUrl: string;
}

export type OneOffFindingsPage = Paginated<OneOffFinding> & { scan: OneOffScan };
