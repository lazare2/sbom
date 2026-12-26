import { z } from "zod";
import { paginationQuerySchema, uuidSchema } from "./common.js";
import type { ComponentLocation } from "./location.js";
import { defineSortTable } from "./sort.js";
import {
  maliciousAckStateSchema,
  type MaliciousAckState,
  type MaliciousFeedOutcome,
  type MaliciousMatchMode,
} from "../enums.js";

/**
 * Malicious package detection.
 *
 * ## Why this is not part of the vulnerability contract
 *
 * A vulnerability is a flaw in a package you chose on purpose; you fix it by upgrading. A
 * malicious package IS the attack, and the harm is already done by the time anybody reads
 * about it -- npm runs `postinstall` and pip runs `setup.py`, so the payload executed on a
 * developer's laptop and on a CI runner before a report existed. The remediation is therefore
 * not "upgrade" but "remove it, then rotate every credential that machine could read".
 *
 * Three consequences run through every type below:
 *
 *   1. **There is no severity.** Nothing here carries a CVSS score or a severity bucket,
 *      because malware is binary and inventing a severity would pollute figures that already
 *      mean something precise.
 *   2. **History is not optional.** A package that left the dependency tree three months ago
 *      still ran its payload on the runner that built it, so `MaliciousFinding` reports the
 *      current estate and the historical one side by side and never collapses them.
 *   3. **Provenance travels with the claim.** Telling somebody they shipped malware starts an
 *      incident. Every finding carries its upstream id, its reporters and a reference URL so
 *      the claim can be checked before anyone starts revoking keys.
 */

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/**
 * Whether detection is on, and what it knows.
 *
 * Stays readable at 200 whatever state the feature is in -- the same rule the vulnerability
 * status endpoint follows. The SPA has to be able to tell "switched off" from "on but the
 * feed has never downloaded" from "broken", and an endpoint that refused would collapse all
 * three into a failure the user cannot act on.
 */
export interface MaliciousStatus {
  enabled: boolean;
  /**
   * When the installed feed snapshot was built, or null if none has ever been fetched.
   *
   * Null is the load-bearing case: it is the difference between "we checked and found
   * nothing" and "we have never looked", and no count anywhere may be shown as zero while
   * this is null.
   */
  feedBuiltAt: string | null;
  /** Live reports in the installed snapshot. Null when no snapshot is installed. */
  reportCount: number | null;
  /** Hours between scheduled feed refreshes. */
  intervalHours: number;
  /** True while a refresh or a match sweep is running. */
  refreshing: boolean;
  sweeping: boolean;
  /**
   * How much of the component set has been matched against the current snapshot.
   *
   * Null when nothing has been fetched. Reported so an estate that is half-swept cannot be
   * read as an estate that is half-clean.
   */
  coverage: { matched: number; pending: number } | null;
  /** The most recent refresh attempt, successful or not. Null before the first attempt. */
  lastUpdate: MaliciousFeedAttempt | null;
  /**
   * Evidence breakdown of the installed snapshot. Null when no snapshot is installed.
   *
   * Null rather than a structure of zeros, for the reason every other block here is: zeros
   * would describe a feed that was downloaded and found to contain nothing.
   */
  corroboration: MaliciousCorroborationBreakdown | null;
  /**
   * The JFrog Xray check can run (detection on, Xray switched on with a connection). Its
   * findings are shown even before the OpenSSF feed was ever downloaded.
   */
  xrayActive: boolean;
  /**
   * Detection on and Grype, Trivy or OSV switched on: malware those scanners report is listed
   * here, with or without the feed (a closed network may never reach GitHub).
   */
  scannersActive: boolean;
}

export interface MaliciousFeedAttempt {
  id: string;
  startedAt: string;
  finishedAt: string | null;
  trigger: string;
  outcome: MaliciousFeedOutcome | null;
  message: string | null;
  sourceUrl: string | null;
  feedBuiltAt: string | null;
  reportsTotal: number | null;
  reportsChanged: number | null;
  reportsWithdrawn: number | null;
  actorEmail: string | null;
}

// ---------------------------------------------------------------------------
// Corroboration
// ---------------------------------------------------------------------------

/**
 * How many independent parties reported a package as malicious.
 *
 * ## Why this is not a confidence score
 *
 * It is a count of reporters, named as one, and it is always rendered next to the reporters'
 * actual names. That restraint is deliberate: this platform does not invent risk scores, for
 * the same reason it refuses to combine severity, CVSS and EPSS into one number -- an
 * invented figure gets carried into a meeting and acted on as though it meant something.
 *
 * What this *is* is triage order. Measured against the installed feed of 236,005 reports:
 *
 *   1 reporter    181,067   77.1%
 *   0 reporters    39,944   16.9%
 *   2 reporters    12,746    5.4%
 *   3-4 reporters   2,248    1.0%
 *
 * So better than three quarters of every finding rests on a single party's word, and only
 * 6.4% have been confirmed by anyone else. 351 reports in that same feed have since been
 * withdrawn, which is the proof that single-source claims are sometimes wrong -- and a wrong
 * one here is expensive, because acting on it means tearing down a service and rotating a
 * fleet of credentials over a package that was fine.
 *
 * Nothing here hides a finding. A single-source report is still a report, still listed, still
 * alerted on. This only says which ones a human should open first.
 */
export const maliciousCorroborations = [
  /** Two or more reporters named it. The strongest evidence the feed offers. */
  "corroborated",
  /** Exactly one reporter. The common case, and the one most worth reading before acting. */
  "single_source",
  /**
   * The report carries no reporter attribution at all.
   *
   * Upstream's own gap rather than a parsing failure: the feed sometimes sets
   * `malicious-packages-origins` to null outright, as a recent batch of cargo reports drawn
   * from one write-up does. Kept as its own state rather than folded into `single_source`,
   * because "one party said so" and "we cannot tell who said so" are different things to a
   * reader deciding whether to act.
   */
  "unattributed",
] as const;
export type MaliciousCorroboration = (typeof maliciousCorroborations)[number];
export const maliciousCorroborationSchema = z.enum(maliciousCorroborations);

/**
 * Derive the tier from a report's reporter list.
 *
 * One function, shared by the API and the UI, so no screen can disagree with another about
 * what "corroborated" means. Derived at read time from the `sources` column rather than
 * stored: it needs no migration, and it stays correct automatically if a later feed refresh
 * adds a reporter to a report that previously had one.
 */
export function corroborationOf(sources: readonly string[] | null | undefined): MaliciousCorroboration {
  const count = sources?.length ?? 0;
  if (count >= 2) return "corroborated";
  if (count === 1) return "single_source";
  return "unattributed";
}

export const MALICIOUS_CORROBORATION_LABELS: Record<MaliciousCorroboration, string> = {
  corroborated: "Corroborated",
  single_source: "Single source",
  unattributed: "Unattributed",
};

export const MALICIOUS_CORROBORATION_HINTS: Record<MaliciousCorroboration, string> = {
  corroborated:
    "Two or more independent reporters named this package. The strongest evidence this feed carries.",
  single_source:
    "One reporter named this package and nobody else has confirmed it. Worth reading the report before acting on it.",
  unattributed:
    "The upstream report records no reporter. Not a parsing gap on our side -- the feed itself omits the attribution for some reports.",
};

/**
 * How the installed feed breaks down by corroboration.
 *
 * Reported so the effect of adding a second feed is measurable rather than asserted: the
 * whole argument for enriching the sources is that the corroborated share should rise, and a
 * claim like that needs a number before and after.
 */
export interface MaliciousCorroborationBreakdown {
  corroborated: number;
  singleSource: number;
  unattributed: number;
  /** Distinct reporters contributing to the installed snapshot. */
  reporters: number;
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

/**
 * Sortable columns of the findings list.
 *
 * Defaults to `currentProjects` descending, so the packages still in something you ship
 * today sort above the ones already gone. Both are shown; only one is urgent.
 */
export const maliciousFindingSort = defineSortTable(
  {
    currentProjects: "number",
    affectedProjects: "number",
    // Sorts on the reporter count behind the tier, so a first click brings the
    // best-evidenced findings to the top rather than ordering three labels alphabetically.
    corroboration: "number",
    packageName: "text",
    publishedAt: "date",
    firstShippedAt: "date",
  } as const,
  "currentProjects",
);

/** Which slice of the estate a findings list covers. */
export const maliciousPresenceSchema = z.enum([
  /** Everything ever matched, current or not. The honest default. */
  "all",
  /** Only packages present in some project's current build. */
  "current",
  /** Only packages that were shipped historically and are now gone. */
  "historical",
]);
export type MaliciousPresence = z.infer<typeof maliciousPresenceSchema>;

export const listMaliciousQuerySchema = paginationQuerySchema
  .extend({
    search: z.string().trim().max(255).optional(),
    ecosystem: z.string().trim().max(64).optional(),
    presence: maliciousPresenceSchema.default("all"),
    project: uuidSchema.optional(),
    group: uuidSchema.optional(),
    /** product: also in the product. build: used while building only. */
    usedIn: z.enum(["product", "build"]).optional(),
    /** Narrow to one evidence tier. Absent means every tier, which is the honest default. */
    corroboration: maliciousCorroborationSchema.optional(),
    /** `true` hides findings someone has already acknowledged. Default shows everything. */
    unacknowledged: z
      .enum(["true", "false"])
      .transform((v) => v === "true")
      .prefault("false"),
  })
  .merge(maliciousFindingSort.querySchema);
export type ListMaliciousQuery = z.infer<typeof listMaliciousQuerySchema>;

/**
 * One malicious package, and how far into the estate it reached.
 *
 * The two project counts are the whole point of the row and must never be merged.
 * `currentProjects` is what you still ship and can remove today; `affectedProjects`
 * counts everything that ever contained it, which is the set whose build credentials are
 * suspect. A package with 0 current and 4 historical is not a clean result -- it is four
 * pipelines that need their tokens rotated.
 */
export interface MaliciousFinding {
  /** Upstream OSV id, e.g. `MAL-2024-1677`. */
  id: string;
  ecosystem: string;
  packageName: string;
  summary: string | null;
  matchMode: MaliciousMatchMode;
  /** Versions of this package found in the estate, not the versions the report lists. */
  observedVersions: string[];
  aliases: string[];
  /** Upstream reporters, e.g. `ghsa-malware`. Shown so a claim can be attributed. */
  sources: string[];
  /** `sources.length`, carried explicitly so a table can sort and filter on it. */
  reporterCount: number;
  /** Derived from `sources`. Never rendered without the reporters themselves beside it. */
  corroboration: MaliciousCorroboration;
  referenceUrl: string | null;
  publishedAt: string | null;
  /** Projects whose current build still contains it. */
  currentProjects: number;
  /** Projects that have ever contained it, in any retained build. */
  affectedProjects: number;
  /** Earliest and latest build that carried it, across the whole retained history. */
  firstShippedAt: string | null;
  lastShippedAt: string | null;
  /** The strongest acknowledgement covering this report, if any. Never hides the row. */
  acknowledgement: MaliciousAckSummary | null;
  /**
   * Every report of this package: the row is one package, and the OpenSSF feed, JFrog Xray and
   * the vulnerability scanners can each report it. This row's own report first.
   */
  reports: MaliciousReportRef[];
  /** Which checks found it: `openssf`, `grype`, `trivy`, `osv`, `xray`. */
  foundBy: string[];
  /** Used while building only, not found in the product (in the current builds, else in the older ones). */
  buildOnly: boolean;
}

/** One report of a malicious package, as listed beside another. */
export interface MaliciousReportRef {
  id: string;
  /** `ossf`: the OpenSSF feed. `xray`: JFrog Xray. `scanner`: a vulnerability scanner's advisory. */
  origin: "ossf" | "xray" | "scanner";
  summary: string | null;
  referenceUrl: string | null;
}

export interface MaliciousAckSummary {
  id: string;
  state: MaliciousAckState;
  note: string;
  /** Null when the acknowledgement covers every project. */
  projectId: string | null;
  projectName: string | null;
  acknowledgedByEmail: string | null;
  createdAt: string;
}

/**
 * One malicious package in full, with every project it ever touched.
 *
 * `details` is upstream's write-up and is usually a precise description of what the payload
 * did -- which files it read, where it posted them. It is the difference between a user
 * knowing to rotate npm tokens specifically and rotating everything in a panic.
 */
export interface MaliciousFindingDetail extends MaliciousFinding {
  details: string | null;
  /** What the report says is affected: exact versions, or a range, or the whole package. */
  affectedVersions: string[];
  modifiedAt: string | null;
  withdrawnAt: string | null;
  impacts: MaliciousProjectImpact[];
  /** Every acknowledgement on this report, estate-wide and per project. */
  acknowledgements: MaliciousAckSummary[];
}

/**
 * How one project was affected.
 *
 * `inCurrentBuild` separates "remove it now" from "it is already gone, but it ran here" --
 * both of which need action, and different action. `builds` is how many retained scans of
 * this project contained it, which is the closest the platform can get to how many times
 * the payload was installed.
 */
export interface MaliciousProjectImpact {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  projectName: string;
  projectStatus: string;
  inCurrentBuild: boolean;
  /** Used while building only: the lock files are in `location`. */
  buildOnly: boolean;
  /** Not in the current build, whose source was not checked: the lock file may still list it. */
  sourceNotChecked: boolean;
  versions: string[];
  builds: number;
  firstSeenAt: string;
  lastSeenAt: string;
  /** The most recent build containing it, for a direct link into the scan. */
  lastScanId: string;
  /**
   * Where in this project's artifact the package was found.
   *
   * Unioned across every build that carried it rather than read from the newest one, because
   * a package that moved between builds was genuinely in both places and somebody is about to
   * go and delete it. `origin` separates "your dependency" from "inherited from the base
   * image", which decides whose Dockerfile has to change.
   */
  location: ComponentLocation;
  acknowledgement: MaliciousAckSummary | null;
}

// ---------------------------------------------------------------------------
// Dashboard summary
// ---------------------------------------------------------------------------

/**
 * The estate-wide headline.
 *
 * The whole object is null when detection is off or no feed has been installed -- never a
 * structure of zeros, which would read as a clean estate rather than an unexamined one.
 */
export interface MaliciousSummary {
  /**
   * Distinct UNACKNOWLEDGED malicious packages present in some current build.
   *
   * Every count below excludes findings somebody has already acknowledged, which makes this
   * block different from every other read in the feature. The findings list and the detail
   * view keep acknowledged findings visible and marked, because the record of what was
   * shipped must stay intact. This block feeds the dashboard alert, whose entire job is to
   * interrupt -- and a finding a human has already looked at and written a note about has
   * finished interrupting.
   *
   * The exclusion is per (package, project) pair, so a package cleaned up in one
   * project and untouched in another still counts for the second.
   */
  currentPackages: number;
  /** Projects whose current build contains at least one unacknowledged finding. */
  currentProjects: number;
  /** Distinct unacknowledged packages anywhere in retained history, including current. */
  everPackages: number;
  /** Projects that ever contained an unacknowledged one. */
  everProjects: number;
  /**
   * Packages fully acknowledged everywhere they appear, and therefore excluded above.
   *
   * Reported so the alert can say what it is not showing. A count that vanished silently
   * would leave a reader unable to tell a handled estate from an unexamined one.
   */
  acknowledgedPackages: number;
  /** Null when only JFrog Xray has checked: the OpenSSF feed was never downloaded. */
  feedBuiltAt: string | null;
  /** Components matched against the current feed, and how many are still queued (0 without a feed). */
  matchedComponents: number;
  pendingComponents: number;
  xrayActive: boolean;
  scannersActive: boolean;
  /**
   * Digest of the unacknowledged package ids, or null when there are none.
   *
   * Exists so the dashboard alert can be dismissed without being dismissed forever. The
   * client remembers the signature it dismissed; any change to the outstanding set produces a
   * different one and the alert returns. A permanently dismissible malware banner would be a
   * mute button on the one notice in this platform that must not have one.
   */
  signature: string | null;
}

// ---------------------------------------------------------------------------
// Admin writes
// ---------------------------------------------------------------------------

export const maliciousAckNoteSchema = z
  .string()
  .trim()
  .min(1, "a note is required")
  .max(2000)
  .regex(/^[^\p{C}\n\r]*[^\p{C}]*$/u, "must not contain control characters");

/**
 * Record a decision about a finding.
 *
 * `projectId` omitted means every project, which is right for a false-positive report
 * and wrong for remediation -- credentials are rotated per pipeline, so a `remediated` state
 * almost always names one. The acknowledgement covers that project in every environment.
 */
export const acknowledgeMaliciousRequestSchema = z.object({
  maliciousPackageId: z.string().trim().min(1).max(128),
  projectId: uuidSchema.optional(),
  state: maliciousAckStateSchema,
  /** Mandatory. An acknowledgement with no reason cannot be told apart from clearing a banner. */
  note: maliciousAckNoteSchema,
});
export type AcknowledgeMaliciousRequest = z.infer<typeof acknowledgeMaliciousRequestSchema>;

export interface MaliciousSettings {
  enabled: boolean;
  intervalHours: number;
  /** Where the feed is fetched from. Overridable so an air-gapped site can host a mirror. */
  feedUrl: string;
}

export const MALICIOUS_DEFAULT_FEED_URL =
  "https://github.com/ossf/malicious-packages/archive/refs/heads/main.tar.gz";

/** Bounds mirror the vulnerability database's: hourly at most, monthly at least. */
export const updateMaliciousSettingsSchema = z
  .object({
    enabled: z.boolean().optional(),
    intervalHours: z.coerce.number().int().min(1).max(24 * 30).optional(),
    feedUrl: z.string().trim().url().max(2048).optional(),
  })
  .refine((v) => Object.values(v).some((x) => x !== undefined), {
    message: "provide at least one field",
  });
export type UpdateMaliciousSettings = z.infer<typeof updateMaliciousSettingsSchema>;

export const listMaliciousHistoryQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
});
export type ListMaliciousHistoryQuery = z.infer<typeof listMaliciousHistoryQuerySchema>;

/**
 * Human wording for an acknowledgement state.
 *
 * Shared so the page, the detail view and any future report all say the same thing. Two
 * screens describing `not_affected` differently is how a reader concludes the platform is
 * guessing.
 */
export const MALICIOUS_ACK_LABELS: Record<MaliciousAckState, string> = {
  investigating: "Investigating",
  remediated: "Remediated",
  not_affected: "Not affected",
  false_positive: "False positive",
};

/** The JFrog Xray malicious-package check, for the admin page. */
export interface XrayMaliciousStatus {
  /** The checkbox. */
  enabled: boolean;
  /** Why it cannot run although ticked, in plain words; null when it can. */
  blockedBy: string | null;
  issuesKnown: number;
  issuesFlagged: number;
  /** Issue ids the sweep stored that have not been looked up (or are due again). */
  issuesWaiting: number;
  findings: number;
  lastRun: {
    at: string;
    looked: number;
    flagged: number;
    findingsAdded: number;
    findingsRemoved: number;
    error: string | null;
  } | null;
}

/** Names of the checks that find malicious packages, as `MaliciousFinding.foundBy` gives them. */
export const MALICIOUS_FOUND_BY_LABELS: Record<string, string> = {
  openssf: "OpenSSF",
  grype: "Grype",
  trivy: "Trivy",
  osv: "OSV",
  xray: "JFrog Xray",
};

/** "OpenSSF feed, Grype and OSV". */
export function foundByText(foundBy: readonly string[]): string {
  const names = foundBy.map((n) => MALICIOUS_FOUND_BY_LABELS[n] ?? n);
  return names.length <= 1 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}
