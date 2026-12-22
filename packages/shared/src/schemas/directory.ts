import { z } from "zod";

/**
 * The organization's directory, read so squad membership can follow it (Active Directory first).
 *
 * Read only, ever: the platform searches groups and people and never writes. Sign-in stays single
 * sign-on; the directory decides which squads a person is in, not whether they may sign in.
 *
 * Connectors are kinds of directory. `ldap` speaks LDAP; its preset only fills in the
 * attribute names a kind of LDAP server uses, so Active Directory and later OpenLDAP or FreeIPA are one
 * connector. Another protocol (Microsoft Graph for Entra ID) would be another connector, and
 * the code above the connectors does not change.
 */

export const directoryConnectorTypes = ["ldap"] as const;
export type DirectoryConnectorType = (typeof directoryConnectorTypes)[number];

// Only Active Directory so far: OpenLDAP and FreeIPA keep people and groups differently and are
// added once they can be tested against a real server, as AD is against Samba.
export const directoryPresets = ["active-directory"] as const;
export type DirectoryPreset = (typeof directoryPresets)[number];

/** Which attribute holds the address single sign-on reports, so the two can be matched. */
export const directoryEmailAttributes = ["mail", "userPrincipalName"] as const;
export type DirectoryEmailAttribute = (typeof directoryEmailAttributes)[number];

/**
 * How the connection is protected.
 *
 * - `ldaps`: TLS from the first byte, usually port 636.
 * - `starttls`: plain LDAP on 389 that switches to TLS before anything is sent. As safe as LDAPS;
 *   the same certificate is checked.
 * - `plain`: no encryption. The service account's password and everything read cross the network
 *   readable. Only for directories that offer nothing else, and only once an administrator has
 *   said so (`allowUnencrypted`).
 */
export const directorySecurityModes = ["ldaps", "starttls", "plain"] as const;
export type DirectorySecurity = (typeof directorySecurityModes)[number];

/** The port a mode uses when none is given. */
export function defaultDirectoryPort(security: DirectorySecurity): number {
  return security === "ldaps" ? 636 : 389;
}

/** A host name or address, optionally with `:port`. No scheme: `security` says how to connect. */
const hostSchema = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .regex(/^[A-Za-z0-9.-]+(:\d{1,5})?$/, "a host name such as dc1.corp.example, optionally with :port");

export const directoryConnectionInputSchema = z.object({
  type: z.enum(directoryConnectorTypes).default("ldap"),
  preset: z.enum(directoryPresets).default("active-directory"),
  /** Domain controllers / LDAP servers, tried in order. */
  servers: z.array(hostSchema).min(1, "at least one server").max(10),
  /** Missing on connections saved by 0.7.6 and earlier, which were all LDAPS. */
  security: z.enum(directorySecurityModes).default("ldaps"),
  /** Omitted: 636 for LDAPS, 389 otherwise. A server written as host:port overrides it. */
  port: z.number().int().min(1).max(65535).optional(),
  /** Must be true to save a `plain` connection: the administrator accepts it is unencrypted. */
  allowUnencrypted: z.boolean().default(false),
  /** Where people and groups are searched, e.g. DC=corp,DC=example. */
  baseDn: z.string().trim().min(3, "required, e.g. DC=corp,DC=example").max(500),
  /** The read-only service account: a user principal name, DOMAIN\name, or a DN. */
  bindUser: z.string().trim().min(1, "required").max(500),
  /** Omitted to keep the stored one. Sealed with SECRETS_KEY; never returned. */
  bindPassword: z.string().min(1).max(1000).optional(),
  emailAttribute: z.enum(directoryEmailAttributes).default("mail"),
  /**
   * An extra CA certificate (PEM) to trust for the servers' TLS certificates. Optional: the
   * certificates in the installation's ca/ folder (mounted at /certs) are trusted already.
   */
  caCertificate: z
    .string()
    .trim()
    .max(20_000)
    .refine((v) => v === "" || v.includes("-----BEGIN CERTIFICATE-----"), "a PEM certificate")
    .optional(),
});
export type DirectoryConnectionInput = z.input<typeof directoryConnectionInputSchema>;
export type DirectoryConnection = z.output<typeof directoryConnectionInputSchema>;

/**
 * Tests a connection. With no body, the saved one. With a connection, that one, without saving it:
 * an omitted password means the saved password.
 */
export const directoryTestRequestSchema = z.object({
  connection: directoryConnectionInputSchema.optional(),
});

/**
 * Asks the server for its domain's base DN (the defaultNamingContext every AD domain controller
 * publishes). Uses the form as it is, so it works before anything is saved; the base DN on the
 * form is not needed for this and is ignored.
 */
export const directoryDetectRequestSchema = z.object({
  connection: directoryConnectionInputSchema.extend({ baseDn: z.string().trim().max(500).default("") }).optional(),
});

export const directoryDetectResponseSchema = z.object({
  ok: z.boolean(),
  /** The domain's base, e.g. DC=corp,DC=example,DC=com. Null when it could not be read. */
  baseDn: z.string().nullable(),
  server: z.string().nullable(),
  /** Why it failed, in plain words, and what to do. */
  message: z.string().nullable(),
  hint: z.string().nullable(),
});
export type DirectoryDetectResponse = z.infer<typeof directoryDetectResponseSchema>;

export const directoryGroupSearchSchema = z.object({
  q: z.string().trim().min(2, "at least two characters").max(100),
});

/** The step a connection test stopped at - each needs a different fix. */
export const directoryDiagnosisCodes = [
  "ok",
  "not_configured",
  "secrets_key_missing",
  "unreachable",
  "tls_untrusted",
  "tls_failed",
  /** The server refuses to sign in over an unencrypted connection. */
  "encryption_required",
  "bind_rejected",
  "base_dn_not_found",
  "search_failed",
] as const;
export type DirectoryDiagnosisCode = (typeof directoryDiagnosisCodes)[number];

export interface DirectoryDiagnosis {
  ok: boolean;
  code: DirectoryDiagnosisCode;
  /** One sentence for the screen. */
  summary: string;
  /** What to do about it, or null. */
  hint: string | null;
  /** The server's own words, when there are any. */
  detail: string | null;
  /** The server that answered (or the last one tried). */
  server: string | null;
  /** How many groups a sample search found, once the search was reached. */
  sampleGroups: number | null;
  /** How the connection was protected, so the screen can warn about a plain one. */
  security?: DirectorySecurity;
  /** False when the form was tested before saving: the result is not kept. */
  saved?: boolean;
  at: string;
}

/** What the admin screen reads back. Never the password, only whether one is stored. */
export interface DirectorySettings {
  enabled: boolean;
  connection: (Omit<DirectoryConnection, "bindPassword"> & { passwordConfigured: boolean }) | null;
  lastTest: DirectoryDiagnosis | null;
  passwordSignIn: DirectoryPasswordSignIn & {
    /** Whether the login form takes AD passwords right now: switched on, module on, and allowed over this connection. */
    working: boolean;
    /** Why not, when switched on but not working. */
    blockedBy: "module_off" | "no_connection" | "plain_not_confirmed" | null;
  };
}

/**
 * Signing in with the AD user name and password on the login form. Off by default. It checks the
 * password against AD only, so the two-step check of single sign-on does not apply.
 */
export const directoryPasswordSignInSchema = z.object({
  enabled: z.boolean(),
  /**
   * The administrator accepts that over a plain (port 389, unencrypted) connection passwords
   * cross the network readable. Needed for AD sign-in on a plain connection; ignored otherwise.
   */
  plainConfirmed: z.boolean().default(false),
});
export type DirectoryPasswordSignIn = z.output<typeof directoryPasswordSignInSchema>;

/** Failed AD passwords for one user name before the form refuses it for a while. */
export const AD_SIGN_IN_MAX_FAILURES = 5;
/** How long, in minutes, the failures count and the refusal lasts. */
export const AD_SIGN_IN_LOCK_MINUTES = 15;

/** A group as the directory names it. `id` is permanent (AD: objectGUID); the name may change. */
export interface DirectoryGroup {
  id: string;
  name: string;
  dn: string;
  description: string | null;
}

/** A person as the directory knows them. */
export interface DirectoryPerson {
  id: string;
  email: string | null;
  name: string | null;
  enabled: boolean;
  /** The Windows sign-in name (AD: sAMAccountName), when read. */
  login?: string | null;
  /** The `mail` attribute, whichever attribute accounts are matched on. Only this is a real mailbox. */
  mail?: string | null;
}

// ---------------------------------------------------------------------------------------------
// The sync: linked squads' members from their directory groups
// ---------------------------------------------------------------------------------------------

/** A person in a sync plan: a platform account when there is one, else as the directory names them. */
export interface DirectorySyncPerson {
  userId: string | null;
  email: string | null;
  name: string | null;
}

export interface DirectorySyncSquadChange {
  squadId: string;
  squadName: string;
  groupName: string;
  /** Members now, before the change. */
  current: number;
  add: DirectorySyncPerson[];
  remove: DirectorySyncPerson[];
  /** Why this squad is left as it is this time (its group is gone, for instance), or null. */
  skipped: string | null;
}

/** What a sync would do, or did. Nothing in it has happened until the run says "applied". */
export interface DirectorySyncPlan {
  computedAt: string;
  squads: DirectorySyncSquadChange[];
  totals: { add: number; remove: number };
  /** Accounts matched to their directory person for the first time (by email). */
  newlyMatched: number;
  /** Addresses changed in the directory, followed here: the account keeps everything else. */
  emailUpdates: Array<{ userId: string; from: string; to: string }>;
  /** Disabled in the directory: removed from linked squads, and (SSO accounts) deactivated. */
  deactivate: DirectorySyncPerson[];
  /** In a linked group, with no account here yet: they get one, and their squads, at first sign-in. */
  notInPlatform: DirectorySyncPerson[];
  /** In a linked group with no email in the directory, so they cannot be matched to anybody. */
  noEmail: DirectorySyncPerson[];
  /** Refused matches, e.g. an address that now belongs to a different directory person. */
  conflicts: Array<{ email: string; reason: string }>;
  /** Why this plan waits for an administrator, empty when it may run on its own. */
  holdReasons: string[];
  /**
   * What the squad-group rule found. Applied on every run, held or not: it only lists groups and
   * marks squads, and changes nobody's access. Null when no rule is set.
   */
  discovery: DirectoryDiscovery | null;
}

export interface DirectoryDiscovery {
  /** Groups matching the rule, linked or not. */
  matched: number;
  /** Matching groups no squad is linked to, now waiting for approval (dismissed ones not counted). */
  waiting: number;
  /** Of those, found for the first time in this run. */
  newlyWaiting: string[];
}

export const directorySyncStatuses = ["applied", "held", "failed", "nothing_to_do"] as const;
export type DirectorySyncStatus = (typeof directorySyncStatuses)[number];

export interface DirectorySyncRun {
  at: string;
  /** "nightly" only in runs recorded by 0.7.6 and earlier; now "scheduled". */
  trigger: "scheduled" | "nightly" | "manual" | "approval";
  status: DirectorySyncStatus;
  plan: DirectorySyncPlan | null;
  /**
   * People added to squads by a held run. Additions never wait for approval; only removals,
   * deactivations and address changes do. Absent in runs recorded before 0.9.2.
   */
  addedWhileHeld?: number;
  /** Why it failed; nothing was changed. */
  error: string | null;
}

/** A JavaScript regular expression, refused when it does not compile. */
const patternSchema = z
  .string()
  .trim()
  .min(1)
  .max(500)
  .refine((v) => {
    try {
      new RegExp(v);
      return true;
    } catch {
      return false;
    }
  }, "not a valid regular expression");

export const directorySyncSettingsSchema = z.object({
  /** Hours between syncs, 1 to 24. Everyone is also brought up to date when they sign in. */
  everyHours: z.number().int().min(1).max(24).default(1),
  /**
   * Which directory groups are squads: a regular expression on the group's name, e.g. ^adm.
   * Matching groups wait for an administrator to approve them. Null: no rule, squads are linked
   * by hand only.
   */
  groupPattern: patternSchema.nullable().default(null),
  /** Match the pattern whatever the case. AD itself compares names without case. */
  groupPatternIgnoreCase: z.boolean().default(true),
  /** Look for squad groups only here (an OU's DN). Null: the whole base DN. */
  groupSearchBase: z.string().trim().min(3).max(500).nullable().default(null),
  /** A sync removing more people than this, across all squads, waits for approval. */
  maxRemovals: z.number().int().min(0).max(100_000).default(10),
  /** A sync removing more than this share of one squad's members waits for approval. */
  maxSquadSharePct: z.number().int().min(0).max(100).default(25),
});
export type DirectorySyncSettings = z.output<typeof directorySyncSettingsSchema>;

export const directorySyncRequestSchema = z.object({
  /** Apply even though the plan would wait for approval: the administrator has seen it. */
  approve: z.boolean().default(false),
});

export interface DirectorySyncState {
  settings: DirectorySyncSettings;
  /** The server's time zone. */
  timeZone: string;
  running: boolean;
  lastRun: DirectorySyncRun | null;
  /** When a sync last changed anything; null before the first. */
  lastAppliedAt: string | null;
  /** When the next scheduled sync is due, so a screen can show it in the viewer's own time. */
  nextRunAt: string;
}

// ---------------------------------------------------------------------------------------------
// The squad-group rule and the groups waiting for approval
// ---------------------------------------------------------------------------------------------

/** Tries a rule on the directory before saving it. */
export const directoryRulePreviewSchema = z.object({
  pattern: patternSchema,
  ignoreCase: z.boolean().default(true),
  searchBase: z.string().trim().min(3).max(500).nullable().default(null),
});
export type DirectoryRulePreviewInput = z.input<typeof directoryRulePreviewSchema>;

export interface DirectoryRulePreview {
  /** Matching groups, by name, at most `limit`. */
  groups: Array<DirectoryGroup & { squadName: string | null }>;
  /** How many match in all. */
  matched: number;
  /** How many groups were read from the directory and tried. */
  scanned: number;
  /**
   * The fixed start of the pattern, if it has one (^adm gives "adm"): only groups starting with it
   * are read from the directory, which is much faster in a big one.
   */
  prefix: string | null;
}

/** A group the rule found that no squad is linked to. */
export interface DirectoryGroupCandidate {
  groupId: string;
  groupName: string;
  groupDn: string;
  description: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  dismissedAt: string | null;
}

/**
 * Approves a waiting group: a new squad (named `name`, the group's name when omitted), or the
 * existing squad `squadId`, which then also takes its members from the group.
 */
export const approveDirectoryGroupSchema = z
  .object({
    name: z.string().trim().min(1).max(200).optional(),
    squadId: z.string().uuid().optional(),
  })
  .refine((v) => !(v.name && v.squadId), "either a name for a new squad or an existing squad, not both");
export type ApproveDirectoryGroup = z.infer<typeof approveDirectoryGroupSchema>;

// ---------------------------------------------------------------------------------------------
// Searching the directory
// ---------------------------------------------------------------------------------------------

/** Rows on one page of directory search results. */
export const DIRECTORY_SEARCH_PAGE_SIZE = 20;
/** The most matches one search reads from the directory; past it the screen asks for a narrower search. */
export const DIRECTORY_SEARCH_MAX = 5000;

export const directorySearchSchema = z.object({
  q: z.string().trim().min(2, "at least two characters").max(100),
  /** Which page of people, and of groups, counted from 1. Each list pages on its own. */
  peoplePage: z.coerce.number().int().min(1).max(1000).default(1),
  groupsPage: z.coerce.number().int().min(1).max(1000).default(1),
});

/** The account here a directory person is matched to, if any. */
export interface DirectoryAccountRef {
  id: string;
  email: string;
  /** Null: the account exists but has never been signed in to. */
  lastLoginAt: string | null;
  isActive: boolean;
}

export interface DirectoryPersonHit extends DirectoryPerson {
  /** Matched by directory id, or else by email. Null: nobody here yet. */
  account: DirectoryAccountRef | null;
  /** No account matched, but one has their email and belongs to a different directory person. */
  addressTaken: boolean;
}

export interface DirectoryGroupHit extends DirectoryGroup {
  /** The squad that takes its members from this group, if any. */
  squad: { id: string; name: string; status: "ok" | "gone" | "unmatched" } | null;
  /** On the waiting list, dismissed from it, or neither. */
  waiting: "waiting" | "dismissed" | null;
}

/** One page of a search's matches. */
export interface DirectoryHitPage<T> {
  items: T[];
  /** The page shown, counted from 1. Past the last page, the last page is shown. */
  page: number;
  pageSize: number;
  /** Matches found, at most DIRECTORY_SEARCH_MAX. */
  total: number;
  /** More matched than DIRECTORY_SEARCH_MAX: only the first ones are listed. */
  more: boolean;
}

export interface DirectorySearchResult {
  people: DirectoryHitPage<DirectoryPersonHit>;
  groups: DirectoryHitPage<DirectoryGroupHit>;
}

/** One person: their groups in the directory, and their squads here. */
export interface DirectoryPersonDetail {
  person: DirectoryPersonHit;
  /** Every group they are in, nested ones included. */
  groups: DirectoryGroupHit[];
  /** Squads they are on here, and how. Empty without an account. */
  squads: Array<{ id: string; name: string; source: "directory" | "manual" }>;
}

/** One group: everybody in it, nested groups included, and its squad here. */
export interface DirectoryGroupDetail {
  group: DirectoryGroupHit;
  members: DirectoryPersonHit[];
}
