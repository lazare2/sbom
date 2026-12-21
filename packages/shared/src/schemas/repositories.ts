import { z } from "zod";

// ---------------------------------------------------------------------------------------------
// Repository servers: code hosts the platform reads repositories from (GitLab first)
// ---------------------------------------------------------------------------------------------

export const repositoryServerKinds = ["gitlab"] as const;
export type RepositoryServerKind = (typeof repositoryServerKinds)[number];

/** Rows on one page of repository search results. */
export const REPOSITORY_SEARCH_PAGE_SIZE = 20;
/** The fewest characters a search needs: shorter ones match too much and cost the server more. */
export const REPOSITORY_SEARCH_MIN_CHARS = 3;

/** A server's address: http(s), no query, kept without a trailing slash. */
const serverUrl = z
  .string()
  .trim()
  .min(1, "required")
  .max(500)
  .url("a full address, such as https://gitlab.example.com")
  .refine((v) => /^https?:\/\//i.test(v), "starts with https:// (or http://)")
  .refine((v) => !/[?#]/.test(v), "the server's address only, without ? or #")
  .transform((v) => v.replace(/\/+$/, ""));

/** Adding a server. The token is required here; it is never sent back. */
export const repositoryServerInputSchema = z.object({
  kind: z.enum(repositoryServerKinds).default("gitlab"),
  name: z.string().trim().min(1, "required").max(100),
  url: serverUrl,
  token: z.string().trim().min(1, "required").max(500),
  caCertificate: z.string().trim().max(20_000).optional().default(""),
});
export type RepositoryServerInput = z.input<typeof repositoryServerInputSchema>;

/** Changing a server. An omitted token keeps the stored one. */
export const repositoryServerUpdateSchema = z.object({
  name: z.string().trim().min(1, "required").max(100).optional(),
  url: serverUrl.optional(),
  token: z.string().trim().min(1).max(500).optional(),
  caCertificate: z.string().trim().max(20_000).optional(),
});
export type RepositoryServerUpdate = z.input<typeof repositoryServerUpdateSchema>;

/**
 * Testing a connection: a saved server by `id`, or the form as typed (`connection`, not saved).
 * With both, the form is tested and a missing token means the saved server's token.
 */
export const repositoryServerTestSchema = z.object({
  id: z.string().uuid().optional(),
  connection: z
    .object({
      kind: z.enum(repositoryServerKinds).default("gitlab"),
      url: serverUrl,
      token: z.string().trim().max(500).optional(),
      caCertificate: z.string().trim().max(20_000).optional().default(""),
    })
    .optional(),
});
export type RepositoryServerTestRequest = z.input<typeof repositoryServerTestSchema>;

/** The step a connection test stopped at: each needs a different fix. */
export const repositoryDiagnosisCodes = [
  "ok",
  "secrets_key_missing",
  "unreachable",
  "timeout",
  "tls_untrusted",
  "tls_failed",
  "not_gitlab",
  "token_rejected",
  "token_expired",
  "token_no_read",
  "rate_limited",
  "server_error",
] as const;
export type RepositoryDiagnosisCode = (typeof repositoryDiagnosisCodes)[number];

export interface RepositoryDiagnosis {
  ok: boolean;
  code: RepositoryDiagnosisCode;
  /** One sentence: what happened. */
  summary: string;
  /** What to do about it, when something can be done. */
  hint: string | null;
  /** The raw error, for whoever runs the server. */
  detail: string | null;
  /** When the test ran (ISO). */
  at: string;
  /** Details the server gave about itself and the token, when it got that far. */
  gitlabVersion?: string | null;
  tokenUser?: string | null;
  tokenScopes?: string[] | null;
  tokenExpiresAt?: string | null;
  /** The token may also write (GitLab's api or write_repository scope): a read-only one is enough. */
  tokenCanWrite?: boolean;
  /** The address is http://: the token crosses the network readable. */
  unencrypted?: boolean;
}

/** A server as the screen sees it: never its token. */
export interface RepositoryServer {
  id: string;
  kind: RepositoryServerKind;
  name: string;
  url: string;
  tokenConfigured: boolean;
  caCertificate: string | null;
  lastTest: RepositoryDiagnosis | null;
  createdAt: string;
  updatedAt: string;
}

// ---------------------------------------------------------------------------------------------
// Searching repositories
// ---------------------------------------------------------------------------------------------

export const repositorySearchSchema = z.object({
  server: z.string().uuid(),
  q: z
    .string()
    .trim()
    .min(REPOSITORY_SEARCH_MIN_CHARS, `at least ${REPOSITORY_SEARCH_MIN_CHARS} characters`)
    .max(200),
  page: z.coerce.number().int().min(1).max(500).default(1),
});

/** One repository as a search finds it. */
export interface RepositoryHit {
  /** The server's own id for it: permanent, kept when the repository is moved or renamed. */
  id: number;
  name: string;
  /** Its full path, e.g. payments/billing-service. */
  path: string;
  webUrl: string;
  description: string | null;
  defaultBranch: string | null;
  lastActivityAt: string | null;
}

export interface RepositorySearchResult {
  items: RepositoryHitWithLinks[];
  page: number;
  pageSize: number;
  /** All matches; null when the server does not count them (GitLab stops counting past 10,000). */
  total: number | null;
  /** There is a next page. */
  hasNext: boolean;
  /** The search was an address or a path, looked up directly instead of searched. */
  exact: boolean;
}

// ---------------------------------------------------------------------------------------------
// Projects linked to repositories
// ---------------------------------------------------------------------------------------------

/** What the server last said about a linked repository. */
export const repositoryStates = ["ok", "archived", "pending_deletion", "not_found"] as const;
export type RepositoryState = (typeof repositoryStates)[number];

/** A project's repository, as lists and the project page show it. */
export interface ProjectRepositoryRef {
  id: string;
  serverName: string;
  path: string;
  webUrl: string;
  state: RepositoryState;
}

/** A link in full, for the screens that change links. */
export interface ProjectRepositoryLink extends ProjectRepositoryRef {
  projectId: string;
  projectName: string;
  serverId: string;
  repoId: number;
  name: string;
  origin: "manual" | "suggestion" | "ci";
  linkedAt: string;
  linkedBy: string | null;
}

export const linkRepositorySchema = z.object({
  projectId: z.string().uuid(),
  serverId: z.string().uuid(),
  repoId: z.coerce.number().int().positive(),
});

/** A search hit with the projects it is already linked to. */
export interface RepositoryHitWithLinks extends RepositoryHit {
  linkedTo: Array<{ linkId: string; projectId: string; projectName: string }>;
}

export const repositorySuggestionReasons = ["ci", "name_and_commit", "name"] as const;
export type RepositorySuggestionReason = (typeof repositorySuggestionReasons)[number];

/** How a suggested repository's name matched the project's name or one of its aliases. */
export const repositoryNameMatches = ["exact", "contains", "similar"] as const;
export type RepositoryNameMatch = (typeof repositoryNameMatches)[number];

export interface RepositoryLinkSuggestion {
  id: string;
  projectId: string;
  projectName: string;
  serverId: string;
  serverName: string;
  repoId: number;
  path: string;
  name: string;
  webUrl: string;
  /** ci: the pipeline named it. name_and_commit: same name, and it holds the last built commit. name: same name only. */
  reason: RepositorySuggestionReason;
  /** For name and name_and_commit: exact (same name), contains (one holds the other) or similar (a letter or two apart). */
  match: RepositoryNameMatch | null;
  commitSha: string | null;
  createdAt: string;
}

/** A project whose builds named more than one repository (repository_id or repository_url) in the last 90 days. */
export interface ProjectWithTwoRepositories {
  projectId: string;
  projectName: string;
  repositories: Array<{
    /** The address or id the pipeline sent, as last sent. */
    repository: string;
    /** Environments whose builds named it. */
    environments: string[];
    lastBuildAt: string;
  }>;
}

/** The background look for suggestions: one at a time, paced so GitLab hardly notices. */
export interface RepositorySuggestionScan {
  running: boolean;
  startedAt: string | null;
  finishedAt: string | null;
  /** Projects looked at, of how many. */
  done: number;
  total: number;
  /** New suggestions this run. */
  found: number;
  /** Why it stopped early, when it did. */
  error: string | null;
}

/** Filter for the Projects list. */
export const projectRepositoryFilters = ["linked", "unlinked", "problem"] as const;
export type ProjectRepositoryFilter = (typeof projectRepositoryFilters)[number];

// ---------------------------------------------------------------------------------------------
// The scheduled check of linked repositories
// ---------------------------------------------------------------------------------------------

export const repositoryCheckIntervals = [6, 12, 24, 48, 168] as const;

export const repositoryCheckSettingsSchema = z.object({
  /** Off: nothing is asked of GitLab on a schedule. "Check now" still works. */
  enabled: z.boolean().default(true),
  /** Hours between checks: 6, 12, 24 (nightly), 48 or 168 (weekly). */
  everyHours: z
    .number()
    .int()
    .refine((v) => (repositoryCheckIntervals as readonly number[]).includes(v), "Choose 6, 12, 24, 48 or 168 hours.")
    .default(24),
  /** Also look for link suggestions for projects without a repository, after the check. */
  lookForSuggestions: z.boolean().default(true),
});
export type RepositoryCheckSettings = z.infer<typeof repositoryCheckSettingsSchema>;

/** What one check did. */
export interface RepositoryCheckRun {
  trigger: "scheduled" | "manual";
  startedAt: string;
  finishedAt: string | null;
  /** Distinct repositories asked about. */
  checked: number;
  /** Moved or renamed in GitLab: the stored path was updated. */
  moved: number;
  /** Repositories whose state changed (became archived, being deleted, gone, or fine again). */
  changed: number;
  /** Links with a problem after the check. */
  problems: number;
  /** New suggestions, when the look ran too. */
  suggested: number | null;
  /** A server that could not be checked, or a check held back; nothing was changed for it. */
  errors: Array<{ server: string; message: string }>;
}

export interface RepositoryCheckStatus {
  settings: RepositoryCheckSettings;
  running: boolean;
  lastRun: RepositoryCheckRun | null;
  /** Null while the check is off. */
  nextRunAt: string | null;
}

/** A link whose repository is archived, being deleted or gone. */
export interface RepositoryProblem extends ProjectRepositoryLink {
  checkedAt: string | null;
}
