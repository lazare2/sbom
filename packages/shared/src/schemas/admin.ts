import { z } from "zod";
import { paginationQuerySchema, uuidSchema } from "./common.js";
import { defineSortTable } from "./sort.js";

// --- audit trail ------------------------------------------------------------

/**
 * Sortable columns of the audit trail. Newest first by default - an audit log is read
 * from the top, and "what just happened" is the question it is usually opened for.
 *
 * `metadata` is deliberately not sortable: it is a jsonb blob whose shape differs per
 * action, so there is no ordering of it that would mean anything to a reader.
 */
export const auditSort = defineSortTable(
  { createdAt: "date", actorEmail: "text", action: "text", targetType: "text" } as const,
  "createdAt",
);

export const listAuditLogQuerySchema = paginationQuerySchema
  .extend({
    targetType: z.enum(["project_instance", "user", "attribute_definition", "ingest_token", "scan"]).optional(),
    targetId: z.string().trim().max(64).optional(),
    action: z.string().trim().max(64).optional(),
  })
  .merge(auditSort.querySchema);
export type ListAuditLogQuery = z.infer<typeof listAuditLogQuerySchema>;

export interface AuditLogEntry {
  id: string;
  actorUserId: string | null;
  /** Denormalised, so the trail stays readable after the actor's account is deleted. */
  actorEmail: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

// --- API error log ----------------------------------------------------------

/**
 * Sortable columns of the error log. Newest first, for the same reason as the audit trail:
 * it is opened to answer "what just failed".
 */
export const apiErrorSort = defineSortTable(
  { occurredAt: "date", statusCode: "number", code: "text", path: "text" } as const,
  "occurredAt",
);

/**
 * Which failures to show.
 *
 * `serverOnly` exists because the two audiences want opposite halves. Somebody configuring a
 * screen wants their own 400s, which are the majority and are mostly self-inflicted;
 * somebody investigating a broken deployment wants the 5xx, which are rare and are the
 * platform's own fault. One list containing both, with no way to separate them, serves
 * neither.
 */
export const listApiErrorsQuerySchema = paginationQuerySchema
  .extend({
    code: z.string().trim().max(64).optional(),
    /** Exact status, e.g. 400. */
    statusCode: z.coerce.number().int().min(400).max(599).optional(),
    /** Only 5xx - the platform's own failures, as opposed to a rejected request. */
    serverOnly: z.coerce.boolean().optional(),
    /** Substring match on the path, for narrowing to one screen's endpoint. */
    path: z.string().trim().max(200).optional(),
  })
  .merge(apiErrorSort.querySchema);
export type ListApiErrorsQuery = z.infer<typeof listApiErrorsQuerySchema>;

export interface ApiErrorEntry {
  id: string;
  occurredAt: string;
  method: string;
  path: string;
  statusCode: number;
  code: string;
  message: string;
  /**
   * Field path to the reasons it was rejected. Null when the failure had no fields - a 500,
   * or a refusal that is about the request as a whole rather than one value in it.
   */
  details: Record<string, string[]> | null;
  actorUserId: string | null;
  /** Denormalised, so the row stays readable after the account is deleted. */
  actorEmail: string | null;
}

/** What the admin screen shows above the list, so an empty list is readable. */
export interface ApiErrorLogSummary {
  /** Rows kept at all. Zero with `retentionDays` set means nothing has failed lately. */
  total: number;
  serverErrors: number;
  retentionDays: number;
  /** Null when the log is empty, which is different from "the log is not recording". */
  oldestOccurredAt: string | null;
}

// --- CI ingest tokens -------------------------------------------------------

/** What a token is for, in the administrator's words. Blank means none. */
export const INGEST_TOKEN_DESCRIPTION_MAX = 500;
const ingestTokenDescriptionSchema = z
  .string()
  .trim()
  .max(INGEST_TOKEN_DESCRIPTION_MAX)
  .transform((v) => (v === "" ? null : v))
  .nullable();

/** Identifies the CI system, e.g. `jenkins` or `gitlab-prod`. Recorded on every scan it submits. */
const ingestTokenNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .regex(/^[a-z0-9][a-z0-9._-]*$/i, "letters, digits, dot, dash and underscore only");

export const createIngestTokenRequestSchema = z.object({
  name: ingestTokenNameSchema,
  /**
   * The one environment this token uploads to. Either this or `unrestricted: true` must be sent:
   * creating a token is platform-wide and never takes the environment from the request.
   */
  environmentId: uuidSchema.optional(),
  /**
   * Opt in to a token with no estate at all: it may upload anywhere, and every upload must
   * then name its environment.
   *
   * A separate flag rather than `environmentId: null`, because the two states must not be
   * one field where forgetting to send it produces the broader of them. Asking for
   * unrestricted reach should look like asking for it.
   */
  unrestricted: z.boolean().optional(),
  description: ingestTokenDescriptionSchema.optional(),
}).refine((b) => (b.environmentId !== undefined) !== (b.unrestricted === true), {
  // Neither: a forgotten field must not make the broader token. Both: contradictory.
  message: "Choose the token's environment (environmentId), or any environment (unrestricted: true).",
  path: ["environmentId"],
});
export type CreateIngestTokenRequest = z.infer<typeof createIngestTokenRequestSchema>;

/**
 * Rename a token, or change which environment it uploads to: one environment, or any
 * (`environmentId: null`, after which every upload must name its environment). The secret does
 * not change, and the new setting applies from the next upload.
 */
export const updateIngestTokenRequestSchema = z
  .object({
    /** A new name. The secret stays the same; builds already uploaded keep the name they were sent under. */
    name: ingestTokenNameSchema.optional(),
    environmentId: uuidSchema.nullable().optional(),
    description: ingestTokenDescriptionSchema.optional(),
  })
  .refine((b) => b.name !== undefined || b.environmentId !== undefined || b.description !== undefined, {
    message: "Send name, environmentId, description, or any of them together.",
  });
export type UpdateIngestTokenRequest = z.infer<typeof updateIngestTokenRequestSchema>;

/** Which projects' scans to report, for Admin -> Projects. */
export const projectScansQuerySchema = z.object({
  project: z
    .union([uuidSchema, z.array(uuidSchema)])
    .transform((v) => (Array.isArray(v) ? v : [v]))
    .pipe(z.array(uuidSchema).max(200)),
});

/** A project's scans in one environment: never added up across environments. */
export interface ProjectEnvironmentScans {
  environmentId: string;
  environmentName: string;
  /** The project's own id in that environment. */
  instanceId: string;
  lastScanAt: string | null;
  scanCount: number;
}

export interface ProjectScansResponse {
  /** By project id; every environment the project is in, in stage order. */
  projects: Record<string, ProjectEnvironmentScans[]>;
}

export interface IngestTokenSummary {
  /** Null for tokens configured via the INGEST_TOKENS environment variable. */
  id: string | null;
  name: string;
  /** What the token is for. Null when none was given, and always for INGEST_TOKENS tokens. */
  description: string | null;
  /** Last 4 characters of the plaintext, so two tokens can be told apart. */
  tokenSuffix: string;
  isActive: boolean;
  /**
   * `env` tokens come from configuration and cannot be revoked through the UI -
   * they exist as a break-glass path for when every database token is revoked.
   */
  source: "db" | "env";
  /**
   * The environment this token uploads to. Null means it may upload to any environment, and
   * every upload must name one. INGEST_TOKENS tokens are always null: there is no default.
   */
  environmentId: string | null;
  environmentName: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string | null;
}

/** The plaintext is returned exactly once, at creation. Only its hash is stored. */
export interface CreateIngestTokenResponse {
  token: IngestTokenSummary;
  plaintext: string;
}

// --- dashboard --------------------------------------------------------------

/**
 * Whole-estate counters for the landing page.
 *
 * Every figure here is a plain aggregate over data the platform already stores.
 * Nothing is precomputed or cached: at ~1000 projects the queries run in
 * milliseconds off existing indexes, and a materialised view would be one more
 * thing that can silently go stale.
 */
export interface DashboardStats {
  projects: {
    total: number;
    active: number;
    inactive: number;
    pendingConfirmation: number;
    /** Active apps whose latest scan is older than STALE_APP_THRESHOLD_DAYS. */
    stale: number;
    /** Registered but never scanned. */
    neverScanned: number;
  };
  scans: {
    total: number;
    last24h: number;
    last7d: number;
    latestAt: string | null;
  };
  components: {
    /** Distinct packages known across the whole estate. */
    distinct: number;
    /** Distinct packages present in some project's current state. */
    inCurrentUse: number;
  };
  staleThresholdDays: number;
}

export interface EcosystemBreakdownEntry {
  ecosystem: string;
  /** Distinct packages of this ecosystem in current use. */
  components: number;
  /** Projects currently shipping at least one package of this ecosystem. */
  projects: number;
  /**
   * The projects behind that count, capped at EXPANDABLE_LIST_CAP.
   *
   * Produced by the same aggregate and the same WHERE clause as the count, so the two
   * cannot disagree on screen. See EXPANDABLE_LIST_CAP for why that is a constraint rather
   * than a convenience.
   */
  projectList: string[];
}

/**
 * Runtime settings an administrator owns, as opposed to whoever deploys the service.
 *
 * The environment still supplies the default: an operator who has never opened the settings
 * page gets the deployment's value, and clearing the override returns to it rather than to a
 * number hard-coded somewhere else.
 */
export interface PlatformSettings {
  /**
   * Days without a scan before a project is called stale.
   *
   * Editable because the right answer is a property of how often an organization builds, not
   * of the software. A team on weekly releases and one on quarterly releases disagree about
   * this by an order of magnitude, and both are right.
   */
  staleThresholdDays: number;
}

/**
 * Bounds on the stale threshold.
 *
 * The floor is 1 rather than 0: a threshold of zero would mark every project stale the
 * instant it was scanned, which reads as a broken platform rather than as a setting. The
 * ceiling keeps the value inside a sane interval and out of Postgres interval overflow.
 */
export const STALE_THRESHOLD_MIN_DAYS = 1;
export const STALE_THRESHOLD_MAX_DAYS = 3650;

export const updatePlatformSettingsSchema = z.object({
  staleThresholdDays: z.coerce
    .number()
    .int()
    .min(STALE_THRESHOLD_MIN_DAYS)
    .max(STALE_THRESHOLD_MAX_DAYS),
});
export type UpdatePlatformSettings = z.infer<typeof updatePlatformSettingsSchema>;

/** Packages present in the most projects right now - the blast-radius list. */
export interface TopComponentEntry {
  componentId: string;
  name: string;
  version: string | null;
  ecosystem: string;
  projects: number;
  /**
   * The projects behind that count, capped at EXPANDABLE_LIST_CAP.
   *
   * Produced by the same aggregate and the same WHERE clause as the count, so the two
   * cannot disagree on screen. See EXPANDABLE_LIST_CAP for why that is a constraint rather
   * than a convenience.
   */
  projectList: string[];
}

/**
 * How many projects currently run each OS and each runtime.
 *
 * The upgrade-planning view: "nine projects on Node 22, three still on Node
 * 18" is the number that decides whether an upgrade is a ticket or a programme.
 * Counted over each project's current build only - a runtime that was
 * dropped six months ago is not something anyone needs to plan around.
 */
export interface PlatformBreakdown {
  operatingSystems: Array<{
    /** Distro id as reported, e.g. `alpine`. Null groups projects where none was detected. */
    name: string | null;
    version: string | null;
    projects: number;
    /** The projects behind that count, capped at EXPANDABLE_LIST_CAP. */
    projectList: string[];
  }>;
  runtimes: Array<{
    name: string;
    version: string | null;
    projects: number;
    /** The projects behind that count, capped at EXPANDABLE_LIST_CAP. */
    projectList: string[];
  }>;
  /** Projects whose current build revealed no OS and no runtime at all. */
  unknown: number;
}

export const topComponentsQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(50).default(10),
  /** Group by package name instead of name+version, to see total reach across versions. */
  groupByName: z
    .enum(["true", "false"])
    .transform((v) => v === "true")
    .prefault("false"),
});
export type TopComponentsQuery = z.infer<typeof topComponentsQuerySchema>;
