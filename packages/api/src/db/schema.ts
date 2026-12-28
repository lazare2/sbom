import { sql } from "drizzle-orm";
import {
  check,
  type AnyPgColumn,
  bigint,
  bigserial,
  boolean,
  date,
  doublePrecision,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import type {
  ProjectInstanceStatus,
  Attributes,
  AttributeType,
  AuthProviderName,
  BaseImage,
  AffectedPackage,
  CveRecordOutcome,
  CveRecordTrigger,
  FindingSourceDetail,
  FixAnswer,
  FixDetails,
  FixRanges,
  FixState,
  MaliciousAckState,
  MaliciousFeedOutcome,
  MaliciousFeedTrigger,
  MaliciousMatchMode,
  RepositoryGone,
  RepositoryLookState,
  RepositoryPackagesState,
  RepositoryRoundProblem,
  ScanSource,
  SourceLeftOut,
  SourceLockFile,
  SourceReason,
  SourceState,
  ScanVulnStatus,
  SeverityCounts,
  UserRole,
  VexJustification,
  VexStatus,
  VulnDbUpdateOutcome,
  VulnDbUpdateTrigger,
  VulnProvider,
  VulnSeverity,
} from "@sbom/shared";

import type { CveProduct } from "../services/scanner/cve-records.js";

/**
 * The complete relational schema, in one module.
 *
 * Deliberately a single file rather than a `schema/` directory: drizzle-kit
 * loads this file through a CJS require hook that does not resolve ESM `.js`
 * specifiers back to `.ts` sources, so cross-file schema imports break
 * `drizzle-kit generate`. Colocation also lets `project.latest_scan_id` and
 * `scan.instance_id` reference each other without a circular import.
 *
 * Conventions:
 *  - `snake_case` in the DB (see `casing` in drizzle.config.ts), camelCase in TS.
 *  - All timestamps are `timestamptz`.
 *  - Secrets (session tokens, reset tokens, ingest tokens) are stored as
 *    SHA-256 hashes only.
 */

// ---------------------------------------------------------------------------
// Users, sessions, credentials
// ---------------------------------------------------------------------------

/**
 * Accounts are created by admins only - there is no self-service signup, and no
 * invite email: the `email` column is a login identifier, not a mailbox, so
 * nothing can be delivered to it. An admin sets or generates a password and
 * hands it over out of band.
 *
 * `passwordHash` is nullable only for accounts owned by an external provider
 * such as a future LDAP, which is what `authProvider` selects. Local accounts
 * always have one.
 */
export const user = pgTable(
  "user",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    email: text("email").notNull(),
    passwordHash: text("password_hash"),
    role: text("role").$type<UserRole>().notNull().default("user"),
    authProvider: text("auth_provider").$type<AuthProviderName>().notNull().default("local"),
    /**
     * The identity at the directory this account is matched to, once one has signed in.
     *
     * Recorded on the first successful sign-in and matched on from then on, rather than
     * matching on the email address every time. An email is an attribute a directory renames;
     * the subject claim is not. Matching on email forever means a rename upstream silently
     * orphans the account and the next sign-in creates a second one - or, if the old address
     * was reassigned to somebody else, signs that person into this account.
     *
     * Null for a local account, and null for a directory account an administrator has created
     * but nobody has signed into yet. That second state is the normal one under
     * pre-provisioning, so null here is not an error and must not be treated as one.
     *
     * Uniqueness is enforced by a partial unique index in the migration, not here: two rows
     * claiming one directory identity would make a sign-in ambiguous, and that guarantee
     * belongs in the database rather than in whichever code path happens to write next.
     */
    authSubject: text("auth_subject"),
    /**
     * The person's permanent id in the organization's directory (Active Directory: objectGUID),
     * once they have been matched to it by email. Followed from then on, so a changed address
     * updates this account and a reused address can never reach it. Null until matched.
     */
    directoryId: text("directory_id"),
    isActive: boolean("is_active").notNull().default(true),
    /**
     * Set whenever an admin issues a password, because at that moment a
     * credential for this account exists in someone else's hands (and possibly
     * in a chat log). Login still succeeds - it has to, or the user could never
     * clear the flag - but every other authenticated route is refused until the
     * password is changed.
     */
    mustChangePassword: boolean("must_change_password").notNull().default(false),
    /**
     * Whether this account sees only the groups and projects granted to it.
     *
     * A stored flag rather than "has rows in `user_group` or `user_project`", because
     * those two states are different and the difference is the whole feature. No rows with
     * the flag off means *unrestricted* - every project in the environments they were
     * granted, which is how every account behaved before this existed and how they must keep
     * behaving after it. No rows with the flag on means *nothing*, which is a real state: an
     * account can be restricted before anyone has decided what it should reach.
     *
     * Inferring it from row counts collapses those into one, and the collapse fails in the
     * dangerous direction - removing somebody's last group would silently promote them to
     * seeing the entire estate.
     *
     * Ignored while the account is an admin, exactly like the environment grants.
     */
    projectAccessRestricted: boolean("project_access_restricted")
      .notNull()
      .default(false),
    /**
     * The person's name, for the people reading the user list rather than for signing in.
     *
     * Nullable because a local account is created by identifier alone and a directory token
     * need not carry a name. Filled from the directory's claims on a directory sign-in only while
     * empty, so a correction an administrator typed is never overwritten by the next login.
     */
    firstName: text("first_name"),
    lastName: text("last_name"),
    /**
     * Where automatic emails go. Never filled from `email`, which is only a login name.
     * `directory`: from the directory's mail attribute, only ever into an empty field.
     * `manual`: typed by an administrator (also when cleared), so the directory leaves it alone.
     */
    notificationEmail: text("notification_email"),
    notificationEmailSource: text("notification_email_source").$type<"manual" | "directory">(),
    /** The person's own choice in My Profile. Covers only Daily Summaries sent to them personally. */
    dailySummaryOptOut: boolean("daily_summary_opt_out").notNull().default(false),
    lastLoginAt: timestamp("last_login_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    // Case-insensitive uniqueness without depending on the citext extension.
    // Emails are normalised to lowercase on write; this index is the backstop
    // that stops `Alice@x.com` from becoming a second account.
    uniqueIndex("user_email_lower_uniq").on(sql`lower(${t.email})`),
    index("user_role_idx").on(t.role),
    // One account per directory person. NULLs (not yet matched) do not collide.
    uniqueIndex("user_directory_id_uniq").on(t.directoryId),
  ],
);

/**
 * Server-side sessions. We store the SHA-256 of the cookie value, not the value
 * itself, so a dump of this table cannot be replayed as a valid login.
 *
 * Chosen over JWT deliberately: an admin deactivating a user has to take effect
 * immediately, which means a revocation lookup on every request regardless.
 */
export const session = pgTable(
  "session",
  {
    tokenHash: text("token_hash").primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull().defaultNow(),
    ipAddress: text("ip_address"),
    userAgent: text("user_agent"),
  },
  (t) => [
    index("session_user_idx").on(t.userId),
    // Drives the expired-session sweep.
    index("session_expires_idx").on(t.expiresAt),
  ],
);

/*
 * There is deliberately no `user_token` table.
 *
 * An earlier revision had one for emailed password-reset and account-setup
 * links. Those links have no delivery channel - user emails are identifiers,
 * not mailboxes - so the only recovery path is an admin issuing a password
 * directly. A token table with no way to send a token is a liability, not a
 * feature: it is a second credential store to keep expired and swept.
 */

// ---------------------------------------------------------------------------
// Environments
// ---------------------------------------------------------------------------

/**
 * An isolated estate. Everything a project, a build or a finding says about
 * the software is scoped to exactly one of these, and nothing is ever counted
 * across two.
 *
 * The motivating case: the same service exists in `test` and in `production` as
 * two unrelated projects, because the test copy carries changes that have not
 * shipped yet. Blending their component counts, their package usage or their
 * vulnerability totals produces a number that describes neither estate.
 *
 * Deliberately NOT a tenant boundary in the SaaS sense. Users, the vulnerability
 * database, the malicious-package feed and the attribute definitions are shared,
 * because they describe either the people using the platform or the world outside
 * it, and neither is a property of one estate. What is scoped is everything the
 * platform observed: projects, their builds, the groups that organise them,
 * the suppressions applied to their findings, and the reports about them.
 *
 * A project never moves between environments. That is what makes the
 * denormalised environment_id on child rows safe to rely on: it cannot go stale,
 * because nothing can change it.
 */
export const environment = pgTable(
  "environment",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /**
     * Also the ingest identifier. A pipeline names its environment in the upload,
     * so this string appears in CI configuration -- which is why renaming one is
     * warned about rather than treated as cosmetic.
     */
    name: text("name").notNull(),
    /** Free text shown on the environment's admin row. What this estate is for. */
    description: text("description"),
    /**
     * Where this estate sits on the way to production: test before preprod before prod.
     * Orders the columns of the cross-environment overview and every environment list, so
     * a build reads left to right in the direction it is promoted.
     */
    stageOrder: integer("stage_order").notNull().default(0),
    /** The estate real users are on. Ranked first wherever findings are prioritised. */
    isProduction: boolean("is_production").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    // Case-insensitive for the same reason project names are: ingest matches on
    // this string, and Production and production must not be two estates.
    uniqueIndex("environment_name_lower_uniq").on(sql`lower(${t.name})`),
  ],
);

/**
 * One service, across every environment it is deployed to.
 *
 * A `project_instance` row is a project's instance in one estate: its builds, its scans, its
 * findings there. The project is what people own and are granted. Access, groups, accepted
 * risks and malicious-package acknowledgements all attach here, so granting a squad
 * `payments-api` covers test, preprod and prod at once - including an estate created later.
 *
 * Identified by name, case-insensitively, and the same name in every environment is the same
 * project by definition. That is the rule ingest follows: an upload under a name the platform
 * has never seen creates the project, and an upload under a known name in a new estate adds an
 * instance to it.
 */
export const project = pgTable(
  "project",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    name: text("name").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
    /**
     * When the project's attributes (squad and tribe included) last changed. Attributes are the
     * project's and the same in every environment, so the date is kept here once. Builds and other
     * edits do not move it.
     */
    attributesUpdatedAt: timestamp("attributes_updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [uniqueIndex("project_name_lower_uniq").on(sql`lower(${t.name})`)],
);

/**
 * Narrowing an account to particular groups, within the environments it was granted.
 *
 * The second of two access dimensions, and they answer different questions. An environment
 * decides *which estate* - a hard partition, every project in exactly one. A group is an
 * annotation: a project belongs to none, one, or several, so this cannot be a partition
 * and is not treated as one. It narrows what an account sees inside estates it already has.
 *
 * Granting a group is granting its membership as it changes. A project added to the
 * group next month becomes visible without anybody revisiting this table, which is the reason
 * to grant a group rather than its members - and the reason a group's membership is an
 * access decision rather than only an organisational one.
 *
 * Rows are kept for administrators too. They are not consulted while the role is `admin`,
 * and they are what stops a later demotion to a read-only role from handing somebody the
 * whole estate.
 */
export const userGroup = pgTable(
  "user_group",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    groupId: uuid("group_id")
      .notNull()
      .references(() => projectGroup.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "user_group_pkey", columns: [t.userId, t.groupId] }),
    /*
      Deleting a group cascades the grant away rather than leaving it dangling. That is the
      safe direction: the grant disappears and the account loses access, whereas an orphaned
      row would either error or, worse, be skipped silently and read as unrestricted.
    */
    index("user_group_group_idx").on(t.groupId),
  ],
);

/**
 * A team of people, granted projects together.
 *
 * The unit an administrator actually thinks in. Granting access account by account means
 * revisiting every member whenever the team's services change, and revisiting every service
 * whenever somebody joins or leaves; a squad holds both lists once. Adding a person to it grants
 * everything it reaches, and removing them takes it away, with nobody re-ticking projects.
 *
 * Not the same thing as an `project_group`, and not folded into it. A group is a set of
 * *projects* and lives in one environment; a squad is a set of *people* and spans every
 * environment its grants reach. The two meet in `squad_group`: a squad granted a group follows
 * that group's membership as it changes.
 *
 * Platform-wide rather than per environment, like accounts. A squad owning services in test and
 * in production is one team, and splitting it per estate would make "who is on this team" a
 * question with several answers.
 *
 * `email` is the team's own address, kept for reporting to the squad about its projects.
 * Nothing is sent to it yet; it is held here so the address lives beside the membership it
 * describes rather than in a spreadsheet that drifts from it.
 */
export const squad = pgTable(
  "squad",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    name: text("name").notNull(),
    email: text("email"),
    description: text("description"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    // Case-insensitive, for the reason group names are: "Payments" and "payments" would split
    // one team's membership in two while looking like one squad in every list.
    uniqueIndex("squad_name_lower_uniq").on(sql`lower(${t.name})`),
  ],
);

/** Who is on a squad. Cascades both ways: neither side can be left pointing at nothing. */
export const squadMember = pgTable(
  "squad_member",
  {
    squadId: uuid("squad_id")
      .notNull()
      .references(() => squad.id, { onDelete: "cascade" }),
    userId: uuid("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    /**
     * Team lead of this squad: may accept a risk on the squad's projects, alone, with a reason
     * and an end date. A mark on the membership rather than a kind of account, so a person can
     * lead one squad and be a member of another. Every existing member starts as not a lead.
     */
    isLead: boolean("is_lead").notNull().default(false),
    /**
     * How the person got here. `directory`: through the squad's directory group, so the sync adds
     * and removes them. `manual`: added by hand; the sync never removes them, even from a squad
     * linked to a group, so a contractor who is not in the group can still be on the team.
     */
    source: text("source").$type<"directory" | "manual">().notNull().default("manual"),
  },
  (t) => [
    primaryKey({ name: "squad_member_pkey", columns: [t.squadId, t.userId] }),
    // The direction every request takes: "which squads is this account in".
    index("squad_member_user_idx").on(t.userId),
  ],
);

/**
 * A squad whose members come from a directory group (Active Directory first).
 *
 * One group per squad, and a group feeds one squad: two squads fed by one group would be one team
 * under two names, and a squad fed by two would need a rule for people in only one of them. The
 * group's name and DN are kept as last seen, for the screen; `groupId` (AD: objectGUID) is what
 * is followed, so a renamed or moved group stays linked.
 *
 * Linked, the group's members are kept on the squad by the sync (squad_member.source
 * "directory"). People can be added by hand as well ("manual"); the sync leaves them be. The
 * team-lead mark stays the platform's.
 */
export const squadDirectoryLink = pgTable(
  "squad_directory_link",
  {
    squadId: uuid("squad_id")
      .primaryKey()
      .references(() => squad.id, { onDelete: "cascade" }),
    groupId: text("group_id").notNull(),
    groupName: text("group_name").notNull(),
    groupDn: text("group_dn").notNull(),
    linkedAt: timestamp("linked_at", { withTimezone: true }).notNull().defaultNow(),
    linkedBy: uuid("linked_by").references(() => user.id, { onDelete: "set null" }),
    /** `rule`: approved from the groups the squad-group rule found. `manual`: linked by hand. */
    origin: text("origin").$type<"manual" | "rule">().notNull().default("manual"),
    /**
     * `ok`; `gone`: the group no longer exists in the directory; `unmatched`: a group approved
     * from the rule no longer matches it. Not ok, the squad is left as it is - members, projects
     * and all - for an administrator to decide; nothing disappears overnight.
     */
    status: text("status").$type<"ok" | "gone" | "unmatched">().notNull().default("ok"),
    statusSince: timestamp("status_since", { withTimezone: true }),
  },
  (t) => [uniqueIndex("squad_directory_link_group_uniq").on(t.groupId)],
);

/**
 * A linked squad's directory group as the last sync read it: everybody in it, with or without an
 * account here. Lets a squad show the people who will join it when they first sign in. Replaced
 * for each squad on every sync that could read its group; kept as it was while the group is gone.
 */
export const squadDirectoryMember = pgTable(
  "squad_directory_member",
  {
    squadId: uuid("squad_id")
      .notNull()
      .references(() => squad.id, { onDelete: "cascade" }),
    /** The person's permanent id (AD: objectGUID). */
    directoryId: text("directory_id").notNull(),
    email: text("email"),
    name: text("name"),
    login: text("login"),
    enabled: boolean("enabled").notNull().default(true),
    seenAt: timestamp("seen_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "squad_directory_member_pkey", columns: [t.squadId, t.directoryId] })],
);

/**
 * Every sign-in attempt, kept 90 days, for Admin > Users > Sign-ins: who, when, how, whether it
 * worked, and whether it created the account or brought squads. Never holds a password.
 */
export const signInEvent = pgTable(
  "sign_in_event",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    at: timestamp("at", { withTimezone: true }).notNull().defaultNow(),
    /** The account, when one was found or created. */
    userId: uuid("user_id").references(() => user.id, { onDelete: "set null" }),
    /** What identified the person: the typed user name, or the address single sign-on gave. */
    login: text("login").notNull(),
    /** password | sso | ad */
    method: text("method").notNull(),
    /** The AD person an AD password attempt was for (objectGUID): the attempt limit counts per person. */
    directoryId: text("directory_id"),
    /** ok, or why not: wrong_password, no_account, inactive, identity_conflict, local_account, unavailable, ... */
    outcome: text("outcome").notNull(),
    accountCreated: boolean("account_created").notNull().default(false),
    /** Names of the squads this sign-in added the person to. */
    squadsAdded: text("squads_added").array().notNull().default(sql`'{}'::text[]`),
    ipAddress: text("ip_address"),
    userAgent: text("user_agent"),
  },
  (t) => [
    index("sign_in_event_at_idx").on(t.at),
    index("sign_in_event_user_idx").on(t.userId),
    index("sign_in_event_directory_idx").on(t.directoryId, t.at),
  ],
);

/**
 * Directory groups the squad-group rule found that no squad is linked to yet: they wait here
 * for an administrator to make each a squad, link it to an existing squad, or dismiss it.
 * Refreshed by every sync. A dismissed group stays dismissed, also if it disappears and returns.
 */
export const directoryGroupCandidate = pgTable("directory_group_candidate", {
  /** The group's permanent id (AD: objectGUID). */
  groupId: text("group_id").primaryKey(),
  groupName: text("group_name").notNull(),
  groupDn: text("group_dn").notNull(),
  description: text("description"),
  firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
  lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull().defaultNow(),
  dismissedAt: timestamp("dismissed_at", { withTimezone: true }),
  dismissedBy: uuid("dismissed_by").references(() => user.id, { onDelete: "set null" }),
});

/**
 * A group granted to a squad. Follows the group: a project added to it later is visible to
 * every member without anybody revisiting the squad.
 */
export const squadGroup = pgTable(
  "squad_group",
  {
    squadId: uuid("squad_id")
      .notNull()
      .references(() => squad.id, { onDelete: "cascade" }),
    groupId: uuid("group_id")
      .notNull()
      .references(() => projectGroup.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "squad_group_pkey", columns: [t.squadId, t.groupId] }),
    index("squad_group_group_idx").on(t.groupId),
  ],
);

/** A project granted to a squad directly, in every environment it is deployed to. */
export const squadProject = pgTable(
  "squad_project",
  {
    squadId: uuid("squad_id")
      .notNull()
      .references(() => squad.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "squad_project_pkey", columns: [t.squadId, t.projectId] }),
    index("squad_project_project_idx").on(t.projectId),
  ],
);

/** A project granted to one account directly, in every environment it is deployed to. */
export const userProject = pgTable(
  "user_project",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "user_project_pkey", columns: [t.userId, t.projectId] }),
    index("user_project_project_idx").on(t.projectId),
  ],
);

/**
 * A group of squads: the level above the team in the organization.
 *
 * Tribe -> squad -> user. A tribe has no members of its own; the people in it are the members
 * of its squads. What a tribe adds is a place to put projects that belong to the tribe as a
 * whole rather than to one team: every member of every squad in the tribe can see them.
 *
 * Platform-wide, like squads, and for the same reason.
 */
export const tribe = pgTable(
  "tribe",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    name: text("name").notNull(),
    email: text("email"),
    description: text("description"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [uniqueIndex("tribe_name_lower_uniq").on(sql`lower(${t.name})`)],
);

/**
 * Which tribes a squad sits under. Many-to-many: a squad shared between two tribes is a real
 * arrangement, and forcing one parent would make one of them lie about who works for it.
 */
export const squadTribe = pgTable(
  "squad_tribe",
  {
    squadId: uuid("squad_id")
      .notNull()
      .references(() => squad.id, { onDelete: "cascade" }),
    tribeId: uuid("tribe_id")
      .notNull()
      .references(() => tribe.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "squad_tribe_pkey", columns: [t.squadId, t.tribeId] }),
    index("squad_tribe_tribe_idx").on(t.tribeId),
  ],
);

/**
 * A project assigned to a tribe directly. Visible to every member of every squad in the
 * tribe, and the source of the project's "tribe" attribute.
 */
/**
 * Tribe managers: people who oversee a whole tribe. A manager counts as lead of every squad in
 * the tribe (see SQUAD_PEOPLE in modules/squads/reach.ts), so reading, My teams and accepting
 * risks follow from the same rules as a squad lead's. A role on the tribe, not a kind of
 * account, so one person can manage one tribe and be a plain member elsewhere.
 */
export const tribeManager = pgTable(
  "tribe_manager",
  {
    tribeId: uuid("tribe_id")
      .notNull()
      .references(() => tribe.id, { onDelete: "cascade" }),
    userId: uuid("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "tribe_manager_pkey", columns: [t.tribeId, t.userId] }),
    index("tribe_manager_user_idx").on(t.userId),
  ],
);

/** A project assigned to a tribe: every squad under the tribe reaches it, in every environment. */
export const tribeProject = pgTable(
  "tribe_project",
  {
    tribeId: uuid("tribe_id")
      .notNull()
      .references(() => tribe.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "tribe_project_pkey", columns: [t.tribeId, t.projectId] }),
    index("tribe_project_project_idx").on(t.projectId),
  ],
);

// ---------------------------------------------------------------------------
// Projects
// ---------------------------------------------------------------------------

export const projectInstance = pgTable(
  "project_instance",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    environmentId: uuid("environment_id")
      .notNull()
      .references(() => environment.id, { onDelete: "cascade" }),
    /**
     * The project this is an instance of. Always the project whose name matches this
     * project's, case-insensitively: a rename renames the project and every instance.
     */
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    status: text("status").$type<ProjectInstanceStatus>().notNull().default("active"),
    /**
     * Admin-editable custom attributes (squad, owner, severity, plus whatever
     * gets added later). JSONB rather than fixed columns so adding an attribute
     * is an admin action against `attributeDefinition`, not a migration.
     */
    attributes: jsonb("attributes").$type<Attributes>().notNull().default({}),
    /**
     * Current-state pointer, maintained on ingest and on merge. Nullable
     * because pre-registered projects exist before their first scan.
     */
    latestScanId: uuid("latest_scan_id").references((): AnyPgColumn => scan.id, {
      onDelete: "set null",
    }),
    /** Denormalised from the latest scan so the list view needs no join. */
    lastScanAt: timestamp("last_scan_at", { withTimezone: true }),
    scanCount: integer("scan_count").notNull().default(0),
    /** Who created the record: a person (admin form), or null for a CI-created one. */
    createdByUserId: uuid("created_by_user_id").references((): AnyPgColumn => user.id, { onDelete: "set null" }),
    /**
     * A readable "by" kept alongside the id, so it survives the user being deleted and
     * covers CI: the creator's email, or "CI scan (<token name>)". Null on records made
     * before 0.7.4, where nobody recorded it.
     */
    createdByLabel: text("created_by_label"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    // Ingest matches `app_name` case-insensitively, so uniqueness must be too:
    // `my-service` and `My-Service` are one project, not two.
    uniqueIndex("project_instance_name_lower_uniq").on(t.environmentId, sql`lower(${t.name})`),
    // One instance of a project per estate.
    uniqueIndex("project_instance_project_env_uniq").on(t.projectId, t.environmentId),
    index("project_instance_environment_idx").on(t.environmentId),
    index("project_instance_status_idx").on(t.status),
    index("project_instance_last_scan_at_idx").on(t.lastScanAt),
    /**
     * Supports filtering the list view by squad / owner / severity.
     *
     * NOTE for the query layer: a default jsonb GIN index serves the containment
     * operators (`@>`, `?`, `?|`, `?&`) but NOT `attributes->>'squad' = 'x'`.
     * Attribute filters must therefore be written as
     * `attributes @> '{"squad":"payments"}'::jsonb` to be index-assisted - the
     * `->>` form compiles to a sequential scan over every project.
     */
    index("project_instance_attributes_gin").using("gin", t.attributes),
  ],
);

/**
 * Permanent name mappings created by the "merge always" resolution. Ingest
 * consults this after a direct name match fails and before auto-creating a
 * pending project, so future scans under the old CI name land on the right
 * app instead of spawning a fresh pending one every build.
 */
export const projectAlias = pgTable(
  "project_alias",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    environmentId: uuid("environment_id")
      .notNull()
      .references(() => environment.id, { onDelete: "cascade" }),
    aliasName: text("alias_name").notNull(),
    instanceId: uuid("instance_id")
      .notNull()
      .references(() => projectInstance.id, { onDelete: "cascade" }),
    createdByUserId: uuid("created_by_user_id").references(() => user.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("project_alias_name_lower_uniq").on(t.environmentId, sql`lower(${t.aliasName})`),
    index("project_alias_instance_idx").on(t.instanceId),
  ],
);

/**
 * A named set of projects, for the questions that span several of them.
 *
 * Distinct from `project.attributes`, which is the other way to label a project
 * and cannot do this job: an attribute holds one value per key, so a project has one
 * squad and cannot have three. Membership here is many-to-many in both directions, which is
 * the whole point - a project belongs to its product *and* to "public facing" *and* to
 * "PCI scope" at the same time.
 *
 * Two quite different uses share this one table, deliberately:
 *
 *   - A label. "Public facing" is a trait many unrelated projects happen to have, and
 *     the question is which ones - the answer is a list.
 *   - A composite. Eight images that together are one product, deployed as eight
 *     projects because that is how they are built. The question is how exposed the
 *     product is - the answer is one number.
 *
 * Storing them separately would duplicate the table, the membership table, the admin screens
 * and the filter for no gain: the difference between the two is entirely in how a reader
 * aggregates them, not in what is stored.
 */
export const projectGroup = pgTable(
  "project_group",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    name: text("name").notNull(),
    /** Free text shown on the group's page. What this group is for, in the owner's words. */
    description: text("description"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    // Case-insensitive, matching how project names are treated: "Public Facing" and
    // "public facing" are one group, and letting both exist would split its membership in
    // two while looking like a single group in every list.
    uniqueIndex("project_group_name_lower_uniq").on(sql`lower(${t.name})`),
  ],
);

/**
 * Membership. Rows are created and removed by an admin, never by ingest.
 *
 * A CI pipeline could plausibly declare its own groups, and that was considered: it would be
 * self-maintaining, since the pipeline knows what product it belongs to. It is not done
 * because any holder of an ingest token could then create a group, and a typo would silently
 * become a real one - "checkuot" alongside "checkout", each with part of the membership and
 * nothing on screen to say they are the same thing.
 */
export const projectGroupMember = pgTable(
  "project_group_member",
  {
    groupId: uuid("group_id")
      .notNull()
      .references(() => projectGroup.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    /*
      The composite key is the uniqueness guarantee as well as the index: adding a
      project to a group it is already in must be a no-op rather than a second row, or
      "affects 6 of 8 members" would start counting the same member twice.
    */
    primaryKey({ name: "project_group_member_pkey", columns: [t.groupId, t.projectId] }),
    /*
      The reverse direction. The primary key serves "which projects are in this group";
      this serves "which groups is this project in", which the projects list asks
      once per row to render its chips.
    */
    index("project_group_member_project_idx").on(t.projectId),
  ],
);

/**
 * Describes the attribute keys the UI renders and validates against. Seeded
 * with squad / owner / severity; an admin can add more without a migration.
 */
export const attributeDefinition = pgTable(
  "attribute_definition",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    key: text("key").notNull(),
    label: text("label").notNull(),
    type: text("type").$type<AttributeType>().notNull().default("string"),
    /** Allowed values when `type` is `select`; null otherwise. */
    options: jsonb("options").$type<string[] | null>(),
    sortOrder: integer("sort_order").notNull().default(0),
    isActive: boolean("is_active").notNull().default(true),
    /**
     * Must have a value when an administrator creates, edits or confirms a project.
     * Never enforced on CI ingest: refusing a build's SBOM over a missing label loses the one
     * thing that cannot be recovered later.
     */
    isRequired: boolean("is_required").notNull().default(false),
    /**
     * Set on the two attributes that mirror access: "squad" and "tribe". Their value is the list
     * of squads or tribes the project is assigned to directly, kept in step with
     * `squad_project` and `tribe_project` in both directions. Null for every other
     * attribute, which stays free data.
     */
    linkedTo: text("linked_to").$type<"squad" | "tribe">(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("attribute_definition_key_uniq").on(t.key),
    uniqueIndex("attribute_definition_linked_uniq").on(t.linkedTo),
    index("attribute_definition_sort_idx").on(t.sortOrder),
  ],
);

// ---------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------

/**
 * Append-only scan history. One row per CI build that submitted an SBOM.
 *
 * Rows are never deleted except by the two explicit admin actions: deleting a
 * project (cascade) and merging a pending project (rows are reassigned,
 * not removed).
 */
export const scan = pgTable(
  "scan",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    instanceId: uuid("instance_id")
      .notNull()
      .references(() => projectInstance.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),

    // --- CI/CD provenance -------------------------------------------------
    commitSha: text("commit_sha"),
    buildNumber: text("build_number"),
    pipelineId: text("pipeline_id"),
    imageRef: text("image_ref"),
    branch: text("branch"),
    /**
     * The repository the build came from, when the pipeline says (GitLab's CI_PROJECT_ID and
     * CI_PROJECT_URL; Jenkins' GIT_URL). Optional: used to suggest linking the project to it.
     */
    repositoryId: text("repository_id"),
    repositoryUrl: text("repository_url"),
    /** What the pipeline says about the image and itself (all optional): sha256:..., v1.4.0, the pipeline's page. */
    imageDigest: text("image_digest"),
    versionTag: text("version_tag"),
    buildUrl: text("build_url"),
    /** Which named ingest token submitted this, for traceability. Null for manual uploads. */
    ingestTokenName: text("ingest_token_name"),

    /**
     * `ci` for a pipeline posting to /api/v1/scans, `manual` for a signed-in user
     * uploading from the scan-history tab.
     *
     * Provenance only. Every read path treats the two identically - a manual
     * upload is a real build of the project and becomes its current state, in
     * exactly the way a pipeline's would.
     */
    source: text("source").$type<ScanSource>().notNull().default("ci"),
    /**
     * Who uploaded, when source is `manual`.
     *
     * The email is denormalised alongside the reference for the same reason
     * audit_log denormalises its actor: ON DELETE SET NULL means removing an
     * account would otherwise erase who submitted a scan that is still shaping the
     * estate's current state.
     */
    uploadedByUserId: uuid("uploaded_by_user_id").references(() => user.id, { onDelete: "set null" }),
    uploadedByEmail: text("uploaded_by_email"),
    /** Optional free-text reason supplied at upload time - why this was done by hand. */
    uploadNote: text("upload_note"),

    /**
     * Whether this scan's packages have been matched against the vulnerability
     * database yet.
     *
     * Denormalised so a history table can label each build without a correlated
     * subquery over every one of its components. `pending` is the honest default
     * for a scan that has just been ingested, and for every scan that already
     * existed when vulnerability scanning was switched on.
     *
     * Deliberately not `skipped` when scanning is disabled: the scan genuinely has
     * not been matched, and recording it as skipped would make enabling the feature
     * look like it had nothing to do.
     */
    vulnStatus: text("vuln_status").$type<ScanVulnStatus>().notNull().default("pending"),

    // --- raw SBOM ---------------------------------------------------------
    /** Key into the BlobStore (filesystem or S3), not the payload itself. */
    sbomBlobKey: text("sbom_blob_key").notNull(),
    sbomSizeBytes: bigint("sbom_size_bytes", { mode: "number" }).notNull().default(0),
    /** SHA-256 of the raw upload; also the basis of the content-addressed blob key. */
    sbomSha256: text("sbom_sha256").notNull(),

    /**
     * When this scan's component locations were extracted from its SBOM.
     *
     * The column exists so that a missing path stays interpretable. Without it, a
     * `scan_component` row with no paths has two completely different meanings - the SBOM
     * carried no location for that package, or this scan predates the platform recording
     * locations at all - and the screen would have to render the same blank for both.
     *
     * Set at ingest for anything parsed by the current code, and by the backfill job for
     * everything older. Null means nobody has looked yet, which is what the backfill selects
     * on and what the UI reports as "not extracted" rather than as "no path".
     */
    locationsExtractedAt: timestamp("locations_extracted_at", { withTimezone: true }),

    /**
     * When this scan's dependency edges were extracted from its SBOM.
     *
     * A second marker rather than a reuse of the one above, and the separation is the whole
     * point. Every scan already backfilled for locations carries a non-null
     * locations_extracted_at; if dependants shared that column, those scans would look
     * already-processed and would never be visited, so the feature would silently cover only
     * builds ingested after this change.
     *
     * Null means nobody has looked. That is what the backfill selects on, and what lets the
     * UI say "not extracted" rather than "nothing depends on this" -- two states that must
     * never render the same way.
     */
    dependenciesExtractedAt: timestamp("dependencies_extracted_at", { withTimezone: true }),

    // --- SBOM document metadata ------------------------------------------
    specVersion: text("spec_version"),
    serialNumber: text("serial_number"),
    /** From CycloneDX `metadata.tools` - normally syft and its version. */
    toolName: text("tool_name"),
    toolVersion: text("tool_version"),

    componentCount: integer("component_count").notNull().default(0),

    // --- observed runtime platform ---------------------------------------
    /**
     * What the image is built on, derived from the SBOM's own contents:
     * the OS distribution and the language runtimes present.
     *
     * Stored as columns on `scan` rather than as `component` rows because this
     * describes the scan, not a dependency: it is read on every list and detail
     * page and must not require a join through `scan_component`. The OS package
     * itself is still recorded as a component too - these are a denormalised
     * summary, not a replacement.
     *
     * All nullable. A scratch or distroless image genuinely has no OS release
     * file and no runtime binary, and null is the honest answer for it.
     */
    osName: text("os_name"),
    osVersion: text("os_version"),
    /** The distro's own pretty name, e.g. `Alpine Linux v3.20`. */
    osPretty: text("os_pretty"),
    /**
     * `[{ "name": "node", "version": "22.11.0" }]`, canonical names, sorted.
     *
     * jsonb rather than a child table: it is a short list read as a unit on
     * every page that shows a scan, and a `runtime` table would add a join to
     * the hottest read path to model at most a handful of rows per scan.
     */
    runtimes: jsonb("runtimes").$type<Array<{ name: string; version: string | null }>>(),
  },
  (t) => [
    // The scan-history query: newest-first for one project.
    index("scan_instance_created_idx").on(t.instanceId, t.createdAt.desc()),
    index("scan_created_idx").on(t.createdAt.desc()),
    index("scan_commit_sha_idx").on(t.commitSha),
    /**
     * Supports the projects-list OS filter and the dashboard's platform
     * breakdown, both of which reach `scan` through `project.latest_scan_id`.
     */
    index("scan_os_idx").on(t.osName, t.osVersion),
    /**
     * Serves `runtimes @> '[{"name":"node"}]'::jsonb`, which is how the runtime
     * filter has to be written - a `->>` comparison on an array element cannot
     * use an index at all.
     */
    index("scan_runtimes_gin").using("gin", t.runtimes),
    /**
     * Serves the manual upload's duplicate check: "has this project already
     * received this exact SBOM". Scoped to one project on purpose - the same
     * bytes legitimately appear under several projects, and the blob store
     * already deduplicates the payload itself.
     */
    index("scan_instance_sha_idx").on(t.instanceId, t.sbomSha256),
    /**
     * Partial, like component_kind_idx: `ci` is the overwhelming majority, so a
     * full index on `source` would be almost entirely dead entries. This one
     * answers "every scan that was uploaded by hand" - the question an auditor
     * asks - while costing nothing on the ingest path.
     */
    index("scan_source_idx").on(t.source, t.createdAt.desc()).where(sql`${t.source} <> 'ci'`),
  ],
);

// ---------------------------------------------------------------------------
// Components
// ---------------------------------------------------------------------------

/**
 * Deduplicated package identity. One row per distinct package across the whole
 * organization, referenced by every scan that contains it.
 *
 * `id` is a bigserial rather than a uuid on purpose: it is the foreign key in
 * `scanComponent`, by far the largest table, and 8 bytes per row instead of 16
 * matters at hundreds of millions of rows.
 */
export const component = pgTable(
  "component",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),

    /**
     * Stable dedupe key: SHA-256 of the purl when the SBOM provides one, else of
     * `ecosystem|name|version`.
     *
     * Preferring the purl over a name+version+ecosystem triple matters for OS
     * packages: two deb entries can share name and version but differ by
     * architecture or epoch, which the purl qualifiers capture and a bare triple
     * silently collapses.
     */
    identityHash: text("identity_hash").notNull(),

    name: text("name").notNull(),
    /** Nullable: CycloneDX permits a component with no resolvable version. */
    version: text("version"),

    /**
     * What sort of thing this is: `library` (an ordinary dependency), `os` (the
     * base distribution), or `runtime` (an interpreter or project server
     * found by Syft's binary classifier).
     *
     * All three are genuinely part of the inventory and all three stay
     * searchable - "which images carry nginx" is a real question. The
     * distinction exists because they answer different ones, and mixing them
     * silently distorts aggregates: without it, "most widely deployed packages"
     * ranks `alpine` alongside `log4j-core`, which makes a blast-radius list
     * that nobody should act on.
     */
    kind: text("kind").$type<"library" | "os" | "runtime">().notNull().default("library"),
    /** npm, pypi, deb, apk, maven, golang, ... Free text so unknown types are kept, not dropped. */
    ecosystem: text("ecosystem").notNull().default("unknown"),
    purl: text("purl"),
    /**
     * Primary CPE from the SBOM, if present. Unused in this phase; captured
     * because it is a join key a future CVE-matching phase will want, and it is
     * free to record now but expensive to backfill later.
     */
    cpe: text("cpe"),

    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),

    /**
     * When this component was last matched against the vulnerability database,
     * and which database build it was matched against.
     *
     * These two columns ARE the scanner's work queue. There is no job table: the
     * set of components needing a scan is derived as
     * `vuln_scanned_at IS NULL OR vuln_db_built_at < <current db build>`.
     *
     * That is deliberate and load-bearing. A queue can be lost, double-consumed,
     * or drift out of sync with reality; derived state cannot. The same expression
     * covers all four cases that need a scan - a brand-new package, the first time
     * scanning is enabled, a newly published database, and a sweep that was killed
     * halfway - and a worker restarted mid-sweep resumes exactly where it stopped
     * without any recovery logic.
     */
    vulnScannedAt: timestamp("vuln_scanned_at", { withTimezone: true }),
    /** `built` timestamp of the grype DB that produced this component's findings. */
    vulnDbBuiltAt: timestamp("vuln_db_built_at", { withTimezone: true }),
    /**
     * Which vulnerability database produced this component's findings.
     *
     * The third term in the derived work queue, and the whole of what makes switching
     * providers safe. With it, the pending set becomes "never scanned, OR assessed by a
     * provider that is no longer the active one, OR assessed against an older database
     * build" - so changing the setting re-queues the estate on its own. Nothing is wiped,
     * nothing is migrated, and a switch made by accident is undone by switching back.
     *
     * Without it there is no honest option. Keeping the old findings blends two databases
     * that identify the same advisory differently; deleting them throws away assessment
     * history to answer a question the column answers for free.
     *
     * Null means the component predates this column, which is indistinguishable from
     * "assessed by nobody" and correctly re-queues it once.
     *
     * Since findings are merged from several scanners this holds the set that assessed the
     * component, e.g. `grype+trivy+osv`, rather than one provider name.
     */
    vulnProvider: text("vuln_provider"),

    /**
     * The same derived-work-queue pattern as the two columns above, for malicious-package
     * matching, and deliberately a separate pair rather than a reuse of them.
     *
     * The two checks answer to different feeds on different schedules -- Grype's database is
     * gigabytes and refreshed daily, the malicious feed is tens of megabytes and can refresh
     * hourly -- and either may be switched off while the other runs. Sharing one watermark
     * would make enabling one silently re-queue every component for the other, and would make
     * "not assessed for malware" indistinguishable from "not assessed for vulnerabilities".
     */
    malScannedAt: timestamp("mal_scanned_at", { withTimezone: true }),
    /** `feed_built_at` of the malicious-package feed this component was matched against. */
    malFeedBuiltAt: timestamp("mal_feed_built_at", { withTimezone: true }),
  },
  (t) => [
    // Must be UNIQUE: ingest dedupes via
    // `INSERT ... ON CONFLICT (identity_hash) DO NOTHING`, which requires it.
    uniqueIndex("component_identity_hash_uniq").on(t.identityHash),
    /**
     * Serves the sweep's "what still needs scanning" claim query. Partial, because
     * once the estate is caught up almost every row is excluded - indexing all of
     * them would be a large, almost entirely dead index on the platform's biggest
     * dimension table.
     */
    index("component_vuln_pending_idx")
      .on(t.vulnDbBuiltAt)
      .where(sql`${t.vulnScannedAt} IS NULL OR ${t.vulnDbBuiltAt} IS NULL`),
    // Partial / fuzzy package-name search. Requires the pg_trgm extension,
    // installed by the first migration.
    index("component_name_trgm_idx").using("gin", sql`${t.name} gin_trgm_ops`),
    // Exact, case-insensitive name lookup - the common search path.
    index("component_name_lower_idx").on(sql`lower(${t.name})`, t.version),
    index("component_ecosystem_idx").on(t.ecosystem),
    index("component_purl_idx").on(t.purl),
    /**
     * Partial index on the non-library rows only. There are a handful of OS and
     * runtime components across the whole estate against potentially millions of
     * libraries, so indexing `kind` in full would be almost entirely dead
     * entries; this way the aggregate queries that exclude them stay cheap
     * without paying for an index on the common value.
     */
    index("component_kind_idx").on(t.kind).where(sql`${t.kind} <> 'library'`),
  ],
);

/**
 * The scan-to-component join. This powers both per-scan dependency listing and
 * global cross-project search, and it is the table that grows without
 * bound: roughly (scans per day) x (packages per image).
 *
 * `instanceId` and `createdAt` are denormalised from `scan` for two reasons:
 *   1. Global historical search ("which projects have ever shipped log4j") becomes a
 *      single index scan with no join back to `scan`.
 *   2. `createdAt` provides a future range-partition key without touching any
 *      query in the read layer.
 */
export const scanComponent = pgTable(
  "scan_component",
  {
    scanId: uuid("scan_id")
      .notNull()
      .references(() => scan.id, { onDelete: "cascade" }),
    componentId: bigint("component_id", { mode: "number" })
      .notNull()
      .references(() => component.id, { onDelete: "restrict" }),
    instanceId: uuid("instance_id")
      .notNull()
      .references(() => projectInstance.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),

    /**
     * Where this package sits inside this particular artifact.
     *
     * On the join row rather than on component, and that placement is the whole design. A
     * component row is global and shared - one lodash@4.17.20 row that a hundred scans point
     * at - while the path is different in every one of them. Hanging a path off component
     * would make the last ingest overwrite every other project's answer.
     *
     * Null means no location was recorded: an OS package, whose paths locate the package
     * manager's database rather than the package; an SBOM from a tool that does not emit
     * locations; or a scan ingested before this column existed. The three are told apart at
     * read time by the component's ecosystem and by whether a backfill has run, never by
     * treating an absent path as an empty one.
     *
     * Capped at COMPONENT_LOCATION_PATH_CAP entries. path_count carries the true total, so a
     * truncated list is rendered as "3 of 81" rather than silently implying completeness.
     */
    paths: text("paths").array(),
    pathCount: integer("path_count"),
    /**
     * Image layer digest, for image scans.
     *
     * Kept as corroborating evidence rather than as a classifier. The tempting rule - a layer
     * containing distro packages is the base image - was measured against real images and does
     * not hold: every layer of python:3.12-slim contains deb packages, and node:20-alpine puts
     * its 203 global npm packages in a layer with none. It is recorded so that a reader who
     * distrusts the derived origin label has the ground truth to check against.
     */
    layerId: text("layer_id"),

    /**
     * The packages in this same build that depend on this one.
     *
     * On the join row for the same reason paths are: a component row is global and shared,
     * while what depends on a package is a property of the build it was found in. lodash is
     * pulled in by different things in different projects, and hanging this off
     * `component` would make the last ingest overwrite every other project's answer.
     *
     * Stored as display labels rather than references. The alternative -- component ids
     * resolved at read time -- would put a join on the hottest read path in the system to
     * render text that cannot change once the build is ingested.
     *
     * Null means no edge was recorded, which is the common case and not a defect. Syft reads
     * these from a lockfile or a package manager's own metadata, so an image scan carries the
     * distro's graph and nothing for the application packages inside it. Rendering null as
     * "nothing depends on this" would therefore be wrong for every npm package in an image.
     *
     * Capped at COMPONENT_DEPENDANT_CAP entries; pulled_in_by_count carries the true total so
     * a truncated list reads "5 of 71" rather than implying it is complete.
     */
    pulledInBy: text("pulled_in_by").array(),
    pulledInByCount: integer("pulled_in_by_count"),

    /** The uploaded SBOM lists it. False only for a package that is in the project's lock file alone. */
    inImage: boolean("in_image").notNull().default(true),
    /** The lock files that list it, when the project's source was read. Null: in none, or not read. */
    sourcePaths: text("source_paths").array(),
  },
  (t) => [
    // Per-scan component listing and the diff queries read by scan_id prefix.
    primaryKey({ name: "scan_component_pkey", columns: [t.scanId, t.componentId] }),
    /**
     * The one index that serves global search. Column order is deliberate:
     *   - `component_id` is always the equality predicate
     *   - `instance_id` gives the DISTINCT for historical scope
     *   - `scan_id` lets the current-scope query check against
     *     `project.latest_scan_id` without leaving the index
     * One covering index instead of three narrower ones keeps write
     * amplification down on the hottest insert path in the system.
     */
    index("scan_component_search_idx").on(t.componentId, t.instanceId, t.scanId),
    // Used when reassigning scans during a merge.
    index("scan_component_instance_idx").on(t.instanceId),
  ],
);

// ---------------------------------------------------------------------------
// Saved package lists
// ---------------------------------------------------------------------------

/**
 * A submitted bulk package list, kept so its results have a shareable URL.
 *
 * Bulk search takes a pasted list, which can be hundreds of lines and therefore
 * has to travel in a request body - and a POST has no address to send someone.
 * Persisting the list gives `/search/list/:id` a real link, which matters because
 * the output of one of these searches is normally pasted into a ticket that other
 * people then read.
 *
 * What is stored is the *question*, never the answer. Results are recomputed on
 * every open: "which projects ship this package" changes with every scan, and
 * a cached result behind a permanent link would be a stale answer wearing a
 * current URL.
 */
export const packageQuery = pgTable(
  "package_query",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    environmentId: uuid("environment_id")
      .notNull()
      .references(() => environment.id, { onDelete: "cascade" }),
    /**
     * SHA-256 of the normalised, deduplicated entry list.
     *
     * Content-addressed so resubmitting the same list returns the same URL rather
     * than accumulating a row per click. Derived from the parsed entries, not the
     * raw text, so reordering lines or changing whitespace still collapses.
     */
    inputHash: text("input_hash").notNull(),
    /**
     * The text exactly as pasted, so reopening the link repopulates the box with
     * what was typed - including the lines that failed to parse, which are the
     * ones someone will want to fix.
     */
    rawInput: text("raw_input").notNull(),
    /** Parsed entry count, for listing saved lists without re-parsing. */
    entryCount: integer("entry_count").notNull().default(0),
    createdByUserId: uuid("created_by_user_id").references(() => user.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    /** Bumped on every open, so a retention sweep can distinguish live links from abandoned ones. */
    lastAccessedAt: timestamp("last_accessed_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    // Must be UNIQUE: the submit path upserts on this to make resubmission
    // idempotent.
    uniqueIndex("package_query_input_hash_uniq").on(t.environmentId, t.inputHash),
    index("package_query_last_accessed_idx").on(t.lastAccessedAt),
  ],
);

// ---------------------------------------------------------------------------
// Ingest tokens
// ---------------------------------------------------------------------------

/**
 * Shared bearer tokens presented by CI/CD on `POST /api/v1/scans`.
 *
 * These identify "a trusted CI system", not a project - project
 * identity comes entirely from the `app_name` form field. Multiple named tokens
 * are supported so Jenkins and GitLab (or per-environment runners) can be
 * rotated and revoked independently, even though only one may be in use today.
 *
 * Only the SHA-256 of the token is stored. Env-configured bootstrap tokens
 * (`INGEST_TOKENS`) are accepted in addition to these rows, which gives a
 * break-glass path if every DB token ends up revoked.
 */
export const ingestToken = pgTable(
  "ingest_token",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /**
     * The estate this token may write to. NULL is the super token: it can write to
     * any environment, and therefore has to name one on every upload -- an omitted
     * name is refused rather than defaulted, because guessing which estate a
     * production build belongs to is not a recoverable mistake.
     */
    environmentId: uuid("environment_id").references(() => environment.id, {
      onDelete: "cascade",
    }),
    name: text("name").notNull(),
    /** What the token is for, in the administrator's words. */
    description: text("description"),
    tokenHash: text("token_hash").notNull(),
    /** Last 4 characters of the plaintext, so the UI can tell tokens apart. */
    tokenSuffix: text("token_suffix").notNull(),
    isActive: boolean("is_active").notNull().default(true),
    createdByUserId: uuid("created_by_user_id").references(() => user.id, { onDelete: "set null" }),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("ingest_token_name_uniq").on(t.name),
    uniqueIndex("ingest_token_hash_uniq").on(t.tokenHash),
    index("ingest_token_active_idx").on(t.isActive),
  ],
);

// ---------------------------------------------------------------------------
// Repository servers
// ---------------------------------------------------------------------------

/**
 * A code host the platform reads repositories from (GitLab first). Several may be connected.
 *
 * The token is sealed with SECRETS_KEY (lib/secret-box.ts): the platform has to present it to the
 * server, so it is recoverable, but it is never returned by any endpoint, logged, or audited. A
 * read-only token (GitLab's read_api scope) is enough; the platform never writes to the server.
 */
export const repositoryServer = pgTable(
  "repository_server",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /** Which kind of server: only `gitlab` so far. */
    kind: text("kind").notNull(),
    /** The administrator's name for it, shown everywhere the server is. */
    name: text("name").notNull(),
    /** Where it answers, e.g. https://gitlab.example.com, without a trailing slash. */
    url: text("url").notNull(),
    tokenSealed: text("token_sealed").notNull(),
    /** A CA certificate to trust for this server, when its certificate is signed by an internal CA. */
    caCertificate: text("ca_certificate"),
    /** The last connection test: kept for the screen, cleared by any change to the connection. */
    lastTest: jsonb("last_test"),
    /** When `repository_list` was last filled from this server in full (at most once a day). */
    listedAt: timestamp("listed_at", { withTimezone: true }),
    createdByUserId: uuid("created_by_user_id").references(() => user.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [uniqueIndex("repository_server_name_uniq").on(sql`lower(${t.name})`)],
);

/**
 * Every repository a server lists (not archived), refreshed at most once a day: suggestions are
 * scored against it locally instead of asking GitLab one search per project. Names and paths only.
 */
export const repositoryList = pgTable(
  "repository_list",
  {
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    name: text("name").notNull(),
    webUrl: text("web_url").notNull(),
    listedAt: timestamp("listed_at", { withTimezone: true }).notNull().defaultNow(),
    /** When it first was in the list: a look for links from before says nothing about it. */
    firstListedAt: timestamp("first_listed_at", { withTimezone: true }).notNull().defaultNow(),
    defaultBranch: text("default_branch"),
    lastActivityAt: timestamp("last_activity_at", { withTimezone: true }),
    /** Belongs to a person, not to a group. */
    personal: boolean("personal").notNull().default(false),
  },
  (t) => [primaryKey({ columns: [t.serverId, t.repoId] })],
);

/**
 * What a look at a repository's default branch found (modules/repositories/look): facts only, never
 * the text of a file. No row: not looked at yet. Kept when the look is switched off.
 */
export const repositoryLook = pgTable(
  "repository_look",
  {
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    webUrl: text("web_url").notNull(),
    state: text("state").$type<RepositoryLookState>().notNull(),
    /** Codes saying why it is incomplete or could not be read. */
    reasons: text("reasons").array().notNull().default([]),
    /** archived, deleting or missing: GitLab no longer lists it, and this is what it says. */
    gone: text("gone").$type<Exclude<RepositoryGone, "outside">>(),
    /** The reader that looked; a better one looks again. */
    reader: integer("reader").notNull(),
    branch: text("branch"),
    commitSha: text("commit_sha"),
    /** GitLab's last activity at the time of the look: unchanged means nothing to do. */
    activityAt: timestamp("activity_at", { withTimezone: true }),
    languages: text("languages").array().notNull().default([]),
    gitlabLanguages: jsonb("gitlab_languages").$type<Array<{ name: string; percent: number }>>(),
    dockerfileCount: integer("dockerfile_count").notNull().default(0),
    /** What composer.json asks for, as written. */
    phpAsked: text("php_asked").array().notNull().default([]),
    skippedFolders: text("skipped_folders").array().notNull().default([]),
    requests: integer("requests").notNull().default(0),
    /** The last look that gave a result, and the last try. */
    lookedAt: timestamp("looked_at", { withTimezone: true }),
    triedAt: timestamp("tried_at", { withTimezone: true }).notNull().defaultNow(),
    /** Why the last try failed, when an older result is kept. */
    lastError: text("last_error"),
  },
  (t) => [primaryKey({ name: "repository_look_pkey", columns: [t.serverId, t.repoId] })],
);

/** The images a repository's Dockerfiles start from, one row per FROM that names one. */
export const repositoryBaseImage = pgTable(
  "repository_base_image",
  {
    serverId: uuid("server_id").notNull(),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    position: integer("position").notNull(),
    /** As written, ARG defaults filled in; null when it is not a valid name or only the build knows. */
    image: text("image"),
    state: text("state").$type<BaseImage["state"]>().notNull(),
    ships: boolean("ships").notNull(),
    /** The support list's product and the version in the tag, when it is a well-known image. */
    product: text("product"),
    version: text("version"),
  },
  (t) => [
    primaryKey({ name: "repository_base_image_pkey", columns: [t.serverId, t.repoId, t.path, t.position] }),
    foreignKey({ name: "repository_base_image_look_fk", columns: [t.serverId, t.repoId], foreignColumns: [repositoryLook.serverId, repositoryLook.repoId] }).onDelete("cascade"),
    index("repository_base_image_product_idx").on(t.product),
  ],
);

/** How the round through a server's repositories stands. In the database, so a restart goes on where it was. */
export const repositoryRound = pgTable("repository_round", {
  serverId: uuid("server_id")
    .primaryKey()
    .references(() => repositoryServer.id, { onDelete: "cascade" }),
  startedAt: timestamp("started_at", { withTimezone: true }),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
  /** The first round that ever finished. */
  firstDoneAt: timestamp("first_done_at", { withTimezone: true }),
  /** Asked for by a person: works outside the time window too. */
  manual: boolean("manual").notNull().default(false),
  requests: integer("requests").notNull().default(0),
  problem: text("problem").$type<RepositoryRoundProblem>(),
  problemText: text("problem_text"),
  problemSince: timestamp("problem_since", { withTimezone: true }),
  /** Left alone until then. */
  pausedUntil: timestamp("paused_until", { withTimezone: true }),
  archived: integer("archived"),
  tokenExpiresOn: date("token_expires_on"),
});

/**
 * A project's repositories. Belongs to the project, so it is the same in every environment. A
 * project may have several repositories and a repository several projects (a monorepo).
 *
 * `repoId` is the server's own id for the repository, which survives moves and renames; path,
 * name and address are copies for the screen, refreshed by the nightly check. Removing a server
 * removes its links.
 */
export const projectRepository = pgTable(
  "project_repository",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    name: text("name").notNull(),
    webUrl: text("web_url").notNull(),
    /** ok, archived, pending_deletion or not_found: what the server last said. */
    state: text("state").notNull().default("ok"),
    /** manual (searched and linked), suggestion (accepted) or ci (the pipeline named it). */
    origin: text("origin").notNull().default("manual"),
    linkedByUserId: uuid("linked_by_user_id").references(() => user.id, { onDelete: "set null" }),
    linkedAt: timestamp("linked_at", { withTimezone: true }).notNull().defaultNow(),
    checkedAt: timestamp("checked_at", { withTimezone: true }),
  },
  (t) => [
    uniqueIndex("project_repository_uniq").on(t.projectId, t.serverId, t.repoId),
    index("project_repository_repo_idx").on(t.serverId, t.repoId),
  ],
);

/**
 * Links the platform proposes and an administrator accepts or dismisses: from a build whose
 * pipeline named its repository, or from a repository with the project's name that holds the
 * project's last built commit. A dismissed one is kept, so it is not proposed again.
 */
export const repositoryLinkSuggestion = pgTable(
  "repository_link_suggestion",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    name: text("name").notNull(),
    webUrl: text("web_url").notNull(),
    /** ci, name_and_commit or name: why it is proposed, strongest first. */
    reason: text("reason").notNull(),
    /** How the name matched: exact, contains or similar. Null for ci (since 0.12.0). */
    match: text("match"),
    commitSha: text("commit_sha"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    dismissedAt: timestamp("dismissed_at", { withTimezone: true }),
    dismissedByUserId: uuid("dismissed_by_user_id").references(() => user.id, { onDelete: "set null" }),
  },
  (t) => [uniqueIndex("repository_link_suggestion_uniq").on(t.projectId, t.serverId, t.repoId)],
);

/**
 * What reading a build's source gave (modules/source): one row per build the platform looked at.
 * A build without a row was never looked at, which every screen shows as "not checked".
 */
export const scanSource = pgTable(
  "scan_source",
  {
    scanId: uuid("scan_id")
      .primaryKey()
      .references(() => scan.id, { onDelete: "cascade" }),
    state: text("state").$type<SourceState>().notNull(),
    /** Why, as a code the screens put in words (`sourceReasons` in @sbom/shared). */
    reason: text("reason").$type<SourceReason>(),
    /** What the reason is about: the other repository's name, the missing file, GitLab's own words. */
    detail: text("detail"),
    serverId: uuid("server_id").references(() => repositoryServer.id, { onDelete: "set null" }),
    repoId: bigint("repo_id", { mode: "number" }),
    repoPath: text("repo_path"),
    /** Every lock file found at the commit. */
    candidates: jsonb("candidates").$type<SourceLockFile[]>().notNull().default([]),
    /** The ones whose packages were added to the build. */
    lockFiles: text("lock_files").array().notNull().default([]),
    /**
     * Set only once the source was checked (read, or no front end): how, for comparing two builds.
     * a: picked by the platform, c: chosen by a person, then the lock files. See compare.ts.
     */
    method: text("method"),
    packageCount: integer("package_count"),
    sourceOnlyCount: integer("source_only_count"),
    mayIncludeDev: boolean("may_include_dev").notNull().default(false),
    /** Entries of the lock files that are not packages from a registry, counted by reason. */
    leftOut: jsonb("left_out").$type<SourceLeftOut>(),
    /** The search stopped at a limit, so lock files further down may exist. */
    incomplete: boolean("incomplete").notNull().default(false),
    attempts: integer("attempts").notNull().default(0),
    nextAttemptAt: timestamp("next_attempt_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
  },
  (t) => [
    index("scan_source_due_idx").on(t.nextAttemptAt).where(sql`${t.state} = 'checking'`),
  ],
);

/**
 * Lock files already read. A file at a commit never changes, so it is read once and used for every
 * build and environment. The lock file itself is not kept: `blobKey` is the list made from it.
 */
export const sourceLockFile = pgTable(
  "source_lock_file",
  {
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    commitSha: text("commit_sha").notNull(),
    path: text("path").notNull(),
    /** The reader that made the list; a corrected reader reads the file again. */
    reader: integer("reader").notNull(),
    kind: text("kind").notNull(),
    blobKey: text("blob_key").notNull(),
    packageCount: integer("package_count").notNull(),
    mayIncludeDev: boolean("may_include_dev").notNull(),
    leftOut: jsonb("left_out").$type<SourceLeftOut>().notNull(),
    readAt: timestamp("read_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "source_lock_file_pkey", columns: [t.serverId, t.repoId, t.commitSha, t.path] })],
);

/** Which lock files a project uses, chosen by a person: once per project and repository, for every environment. */
export const sourceChoice = pgTable(
  "source_choice",
  {
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    /** Empty with `imageOnly`: none of them, the image alone is checked. */
    paths: text("paths").array().notNull(),
    imageOnly: boolean("image_only").notNull().default(false),
    chosenByUserId: uuid("chosen_by_user_id").references(() => user.id, { onDelete: "set null" }),
    chosenByEmail: text("chosen_by_email"),
    chosenAt: timestamp("chosen_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "source_choice_pkey", columns: [t.projectId, t.serverId, t.repoId] })],
);

/** The projects whose source is read while the setting says "chosen projects". */
export const sourceProject = pgTable("source_project", {
  projectId: uuid("project_id")
    .primaryKey()
    .references(() => project.id, { onDelete: "cascade" }),
  addedAt: timestamp("added_at", { withTimezone: true }).notNull().defaultNow(),
});

/**
 * A repository secret scanning knows: one row per GitLab repository in scope (linked to a project,
 * or every repository when an administrator chose so). Holds where the last scan got to, so the
 * next one downloads and reads only newer commits. Never a copy of the code.
 */
export const secretRepository = pgTable(
  "secret_repository",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    webUrl: text("web_url").notNull(),
    defaultBranch: text("default_branch"),
    /** The newest commit of the default branch the last good scan read. */
    lastCommit: text("last_commit"),
    lastCommitAt: timestamp("last_commit_at", { withTimezone: true }),
    lastScanAt: timestamp("last_scan_at", { withTimezone: true }),
    /** ok, failed or too_large; null before the first scan. */
    lastStatus: text("last_status"),
    lastError: text("last_error"),
    /** Still in scope: false once unlinked (its findings are kept). */
    inScope: boolean("in_scope").notNull().default(true),
    /** Its own .gitleaks.toml / .gitleaksignore at the last scan, comma-separated. Never used to scan. */
    ignoreFiles: text("ignore_files"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [uniqueIndex("secret_repository_uniq").on(t.serverId, t.repoId)],
);

/**
 * A branch a repository's scans read: its default branch, and each branch listed for an
 * environment that it has. Holds where the last scan of that branch stopped, so the next one
 * reads only newer commits.
 */
export const secretRepositoryBranch = pgTable(
  "secret_repository_branch",
  {
    repositoryId: uuid("repository_id")
      .notNull()
      .references(() => secretRepository.id, { onDelete: "cascade" }),
    branch: text("branch").notNull(),
    /** The newest commit of the branch the last good scan read. */
    lastCommit: text("last_commit"),
    lastCommitAt: timestamp("last_commit_at", { withTimezone: true }),
    lastScanAt: timestamp("last_scan_at", { withTimezone: true }),
    /** Read by the last scan of the repository: false once unlisted or gone (its findings are kept). */
    scanned: boolean("scanned").notNull().default(true),
  },
  (t) => [primaryKey({ name: "secret_repository_branch_pkey", columns: [t.repositoryId, t.branch] })],
);

/** One scan of one repository: waiting, running, done or failed. The queue is the waiting rows. */
export const secretScanRun = pgTable(
  "secret_scan_run",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    repositoryId: uuid("repository_id")
      .notNull()
      .references(() => secretRepository.id, { onDelete: "cascade" }),
    /** scheduled or manual. Manual ones go first. */
    trigger: text("trigger").notNull(),
    /** waiting, running, done, unchanged, failed or too_large. */
    status: text("status").notNull().default("waiting"),
    requestedByUserId: uuid("requested_by_user_id").references(() => user.id, { onDelete: "set null" }),
    queuedAt: timestamp("queued_at", { withTimezone: true }).notNull().defaultNow(),
    startedAt: timestamp("started_at", { withTimezone: true }),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
    headCommit: text("head_commit"),
    newFindings: integer("new_findings"),
    error: text("error"),
  },
  (t) => [index("secret_scan_run_repo_idx").on(t.repositoryId, t.queuedAt), index("secret_scan_run_status_idx").on(t.status)],
);

/**
 * A secret gitleaks found. The secret itself is never stored: a SHA-256 of it (to recognize the
 * same secret elsewhere) and a masked hint. One row per rule, file and secret in a repository,
 * however many commits touch it; the commit is the one that added it.
 */
export const secretFinding = pgTable(
  "secret_finding",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    repositoryId: uuid("repository_id")
      .notNull()
      .references(() => secretRepository.id, { onDelete: "cascade" }),
    ruleId: text("rule_id").notNull(),
    description: text("description").notNull().default(""),
    file: text("file").notNull(),
    startLine: integer("start_line").notNull(),
    endLine: integer("end_line").notNull(),
    startColumn: integer("start_column").notNull(),
    endColumn: integer("end_column").notNull(),
    commit: text("commit"),
    commitMessage: text("commit_message"),
    committedAt: timestamp("committed_at", { withTimezone: true }),
    authorName: text("author_name"),
    authorEmail: text("author_email"),
    committerName: text("committer_name"),
    committerEmail: text("committer_email"),
    secretHash: text("secret_hash").notNull(),
    hint: text("hint").notNull(),
    entropy: doublePrecision("entropy"),
    /** Still in the current code of a scanned branch at the last scan; null before one checked. */
    inCurrent: boolean("in_current"),
    allowedInCode: boolean("allowed_in_code").notNull().default(false),
    allowedCommit: text("allowed_commit"),
    allowedAuthorName: text("allowed_author_name"),
    allowedAt: timestamp("allowed_at", { withTimezone: true }),
    allowedMessage: text("allowed_message"),
    /** comment (gitleaks:allow on the line) or ignore_file (listed in the repository's .gitleaksignore). */
    allowedHow: text("allowed_how"),
    /** Hidden by the platform's detection rules: rule, path or test_folder. Recomputed when they change. */
    hiddenBy: text("hidden_by"),
    /** open, revoked, false_positive or test_data. */
    status: text("status").notNull().default("open"),
    statusReason: text("status_reason"),
    statusByUserId: uuid("status_by_user_id").references(() => user.id, { onDelete: "set null" }),
    statusByEmail: text("status_by_email"),
    statusAt: timestamp("status_at", { withTimezone: true }),
    /** Decided for every repository with this value: later copies found get the same decision. */
    statusEverywhere: boolean("status_everywhere").notNull().default(false),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("secret_finding_uniq").on(t.repositoryId, t.ruleId, t.file, t.secretHash),
    index("secret_finding_hash_idx").on(t.secretHash),
    index("secret_finding_status_idx").on(t.status),
  ],
);

/**
 * A one-off scan of one repository, asked for by an administrator. Apart from the regular scans on
 * purpose: nothing here is counted in the Secrets area. Deleted with its findings after 30 days.
 */
export const secretOneOffScan = pgTable(
  "secret_one_off_scan",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    webUrl: text("web_url").notNull(),
    /** The branch asked for, then the one scanned; null: the default branch. */
    branch: text("branch"),
    headCommit: text("head_commit"),
    /** waiting, running, done, failed or too_large. */
    status: text("status").notNull().default("waiting"),
    requestedByUserId: uuid("requested_by_user_id").references(() => user.id, { onDelete: "set null" }),
    requestedByEmail: text("requested_by_email"),
    queuedAt: timestamp("queued_at", { withTimezone: true }).notNull().defaultNow(),
    startedAt: timestamp("started_at", { withTimezone: true }),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
    error: text("error"),
  },
  (t) => [index("secret_one_off_scan_status_idx").on(t.status, t.queuedAt)],
);

/** What a one-off scan found. As in secret_finding, never the secret: a masked hint only. */
export const secretOneOffFinding = pgTable(
  "secret_one_off_finding",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    scanId: uuid("scan_id")
      .notNull()
      .references(() => secretOneOffScan.id, { onDelete: "cascade" }),
    ruleId: text("rule_id").notNull(),
    file: text("file").notNull(),
    startLine: integer("start_line").notNull(),
    endLine: integer("end_line").notNull(),
    commit: text("commit"),
    committedAt: timestamp("committed_at", { withTimezone: true }),
    authorName: text("author_name"),
    authorEmail: text("author_email"),
    hint: text("hint").notNull(),
    inCurrent: boolean("in_current").notNull(),
    allowedHow: text("allowed_how"),
    hiddenBy: text("hidden_by"),
  },
  (t) => [index("secret_one_off_finding_scan_idx").on(t.scanId)],
);

/** The branches a finding was seen on; through the branch lists, its environments. */
export const secretFindingBranch = pgTable(
  "secret_finding_branch",
  {
    findingId: uuid("finding_id")
      .notNull()
      .references(() => secretFinding.id, { onDelete: "cascade" }),
    branch: text("branch").notNull(),
    /** In this branch's current files at its last scan; null when only its history was read so far. */
    inCurrent: boolean("in_current"),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "secret_finding_branch_pkey", columns: [t.findingId, t.branch] }),
    index("secret_finding_branch_branch_idx").on(t.branch),
  ],
);

// ---------------------------------------------------------------------------
// Audit trail
// ---------------------------------------------------------------------------

/**
 * Append-only record of admin write actions.
 *
 * The motivating case is pending-app resolution: a merge moves scan history
 * between projects and then deletes the source app, so without this table
 * "why is this app gone / why does it have someone else's scans" is
 * unanswerable. Kept generic so user and attribute changes land here too.
 *
 * `actorUserId` is nullable and `actorEmail` is denormalised so the trail
 * survives deletion of the actor's account.
 */
export const auditLog = pgTable(
  "audit_log",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /**
     * Which estate the action affected. NULL for platform-wide actions (user
     * management, the vulnerability database) and for actions against an
     * environment that has since been deleted -- set null rather than cascade,
     * because a trail that erases itself along with its subject cannot answer the
     * question it exists for.
     */
    environmentId: uuid("environment_id").references(() => environment.id, {
      onDelete: "set null",
    }),
    actorUserId: uuid("actor_user_id").references(() => user.id, { onDelete: "set null" }),
    actorEmail: text("actor_email"),
    /** e.g. `project.merge_always`, `user.deactivate`, `project.update`. */
    action: text("action").notNull(),
    /** `project_instance` | `project` | `user` | `scan` | `attribute_definition` | `ingest_token` */
    targetType: text("target_type").notNull(),
    targetId: text("target_id"),
    /** Action-specific payload: before/after values, counts, merge source and destination. */
    metadata: jsonb("metadata").$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("audit_log_created_idx").on(t.createdAt.desc()),
    index("audit_log_target_idx").on(t.targetType, t.targetId),
    index("audit_log_actor_idx").on(t.actorUserId),
  ],
);

/**
 * Requests the API refused or failed, kept so a failure can be read after the fact.
 *
 * Distinct from `audit_log`, which records what an administrator successfully *did*. This
 * records what did not work, and exists because the platform is routinely deployed on a
 * machine with no developer tooling: when a screen said "Body validation failed", the field
 * that was actually rejected could only be seen in the browser's network tab, and the server
 * logged nothing but the status code.
 *
 * ## Not append-only, unlike the audit trail
 *
 * The audit trail is evidence and must never be pruned. This is diagnostics, and unbounded
 * growth on a long-running deployment is a real cost -- a stuck CI pipeline can produce
 * thousands of identical rows overnight. Rows older than the retention window are deleted,
 * and an administrator can clear the table outright.
 *
 * ## What must never land here
 *
 * No request bodies, no headers, no credentials. `details` carries only the field-path to
 * message map that validation produces -- names and reasons, never submitted values -- and
 * is redacted by field name on the way in so a future schema whose message quotes what it
 * received cannot turn this into a log of secrets.
 */
export const apiError = pgTable(
  "api_error",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    occurredAt: timestamp("occurred_at", { withTimezone: true }).notNull().defaultNow(),
    method: text("method").notNull(),
    /** Path and query. Query values named like a secret are redacted before storage. */
    path: text("path").notNull(),
    statusCode: integer("status_code").notNull(),
    /** The platform's own error code, e.g. `validation_failed`, not an HTTP phrase. */
    code: text("code").notNull(),
    message: text("message").notNull(),
    /** Field path to messages, for a rejected body. NULL when the failure had no fields. */
    details: jsonb("details").$type<Record<string, string[]>>(),
    /**
     * Who hit it. Denormalised like the audit trail so the row still means something after
     * the account is deleted -- and null for an unauthenticated or CI request, which is
     * itself worth seeing.
     */
    actorUserId: uuid("actor_user_id").references(() => user.id, { onDelete: "set null" }),
    actorEmail: text("actor_email"),
  },
  (t) => [
    index("api_error_occurred_idx").on(t.occurredAt.desc()),
    index("api_error_code_idx").on(t.code),
    index("api_error_status_idx").on(t.statusCode),
  ],
);

// ---------------------------------------------------------------------------
// Vulnerabilities
// ---------------------------------------------------------------------------

/**
 * One row per advisory, as Grype identifies it.
 *
 * The primary key is Grype's own primary id, which is frequently a GHSA rather
 * than a CVE (`GHSA-jfh8-c2jp-5v3q` for Log4Shell, with `CVE-2021-44228` as an
 * alias). Keying on that and holding the CVE ids in `aliases` is what stops the
 * same underlying vulnerability being counted twice under two names, while still
 * letting someone search for the CVE number they read in the news.
 *
 * Severity, CVSS, EPSS and the known-exploited flag are stored as reported rather
 * than combined into a score of our own. The platform does not invent a risk
 * number: it shows what the upstream feeds say.
 */
export const vulnerability = pgTable(
  "vulnerability",
  {
    /** Grype's primary advisory id: GHSA-…, CVE-…, ALAS-…, RHSA-…. */
    id: text("id").primaryKey(),
    /**
     * The highest among its current findings, with the CVSS that goes with it. Only for places that
     * show an advisory without a package: a package's own severity is on `component_vulnerability`.
     *
     * This, CVSS, EPSS, KEV, the CWEs and the text are worked out from the current findings after
     * every store (`refreshAdvisories` in sweep.service.ts), so the order of storing never matters.
     */
    severity: text("severity").$type<VulnSeverity>().notNull().default("unknown"),
    /** CVSS base score, when the advisory carries one. Null is common and meaningful. */
    cvssBaseScore: doublePrecision("cvss_base_score"),
    cvssVector: text("cvss_vector"),
    /** Exploit Prediction Scoring System: probability of exploitation in the next 30 days. */
    epssScore: doublePrecision("epss_score"),
    epssPercentile: doublePrecision("epss_percentile"),
    /**
     * On CISA's Known Exploited Vulnerabilities list.
     *
     * Worth its own indexed column rather than being buried in a JSON blob: "is
     * anything we ship being actively exploited right now" is the one question
     * that justifies waking someone up, and it must be answerable in one index
     * scan.
     */
    knownExploited: boolean("known_exploited").notNull().default(false),
    /**
     * The fullest write-up any source gave, usually NVD's.
     *
     * Grype's primary record for a language package is a GitHub advisory whose
     * "description" is its one-line title; the NVD paragraph that says what the flaw is and
     * which versions it reaches arrives alongside it as a related record. This column holds
     * whichever is longest, and the title goes in `summary`.
     */
    description: text("description"),
    /** A one-line title, when the source has one distinct from `description`. */
    summary: text("summary"),
    /** CWE weakness ids, e.g. `CWE-863`: what class of flaw this is. */
    cwes: text("cwes").array().notNull().default([]),
    /** Which upstream feed reported it, e.g. `github:language:java`. */
    dataSource: text("data_source"),
    namespace: text("namespace"),
    /** CVE and other ids for the same advisory, so a CVE search reaches a GHSA row. */
    aliases: text("aliases").array().notNull().default([]),
    urls: text("urls").array().notNull().default([]),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("vulnerability_severity_idx").on(t.severity),
    /** Partial: the KEV list is a few thousand entries against millions of advisories. */
    index("vulnerability_kev_idx").on(t.knownExploited).where(sql`${t.knownExploited}`),
    /** Serves `aliases @> ARRAY['CVE-2021-44228']`, the CVE-number search path. */
    index("vulnerability_aliases_gin").using("gin", t.aliases),
  ],
);

/**
 * The findings table: which package is affected by which advisory.
 *
 * Keyed on `component_id`, NOT on `scan_id`, and that is the single most
 * consequential decision in this feature. A vulnerability is a property of a
 * package version, not of a build that happened to contain it - so matching the
 * platform's globally deduplicated component set covers every scan that has ever
 * contained those packages, including historical builds and projects nobody
 * has confirmed yet.
 *
 * Two things follow that would otherwise be expensive or impossible:
 *   - Re-evaluating the whole estate after a database update is one pass over
 *     distinct components (measured: ~2 minutes per 50,000) rather than one Grype
 *     run per project (measured: ~9 seconds each).
 *   - "Which projects are affected by CVE-2021-44228" is a join through the
 *     existing `scan_component_search_idx`, answered against today's data rather
 *     than against whatever was known on each build's scan date.
 */
export const componentVulnerability = pgTable(
  "component_vulnerability",
  {
    componentId: bigint("component_id", { mode: "number" })
      .notNull()
      .references(() => component.id, { onDelete: "cascade" }),
    vulnerabilityId: text("vulnerability_id")
      .notNull()
      .references(() => vulnerability.id, { onDelete: "cascade" }),
    /** `fixed`, `not-fixed`, `wont-fix` or `unknown`, as Grype reports it. */
    fixState: text("fix_state").$type<FixState>().notNull().default("unknown"),
    /** Versions that resolve it. The actionable half of a finding. */
    fixVersions: text("fix_versions").array().notNull().default([]),
    /**
     * The two columns above hold the final answer, worked out by `decideFix` from these and the
     * advisory. Null in rows from before 0.18.0 until the package is checked again: the final answer
     * is then the scanners' own.
     */
    baseFixState: text("base_fix_state").$type<FixState>(),
    baseFixVersions: text("base_fix_versions").array(),
    /** The version the advisory's description names for the installed major version. */
    textFixVersion: text("text_fix_version"),
    /** Rows of `advisory_affected` that are about this finding and count for this package. */
    advisoryIds: text("advisory_ids").array(),
    /** Where the final answer comes from. Null: nothing names a version, or an operating system package. */
    fixAnswer: text("fix_answer").$type<FixAnswer>(),
    fixDetails: jsonb("fix_details").$type<FixDetails>(),
    /** Every version named as fixed, offered or not. Null: the same as `fix_versions`. */
    fixBoundaries: text("fix_boundaries").array(),
    /** The affected ranges, only where the advisory gives this package no fixed version. Never shown. */
    fixRanges: jsonb("fix_ranges").$type<FixRanges>(),
    /** Grype's match type, e.g. `exact-direct-match` - why it believes this matches. */
    matchType: text("match_type"),
    /** The scanners that reported this pairing; their findings are merged into this row. */
    foundBy: text("found_by").array().notNull().default([]),
    /**
     * What each of those scanners said: its own advisory id, severity, fix state, fix
     * versions and matched range. Kept because the disagreements are the useful part -
     * "no fix" from one and "fixed in 7.0.9" from another says the fix is on a later line.
     */
    sourceDetails: jsonb("source_details").$type<FindingSourceDetail[]>().notNull().default([]),
    /** The highest severity any scanner gave for this package, and the CVSS that goes with it. */
    severity: text("severity").$type<VulnSeverity>().notNull().default("unknown"),
    cvssBaseScore: doublePrecision("cvss_base_score"),
    cvssVector: text("cvss_vector"),
    /**
     * What this package's answers say about the advisory itself. Read them from `vulnerability`,
     * which puts the answers of all packages together; these are what it is worked out from.
     */
    knownExploited: boolean("known_exploited").notNull().default(false),
    epssScore: doublePrecision("epss_score"),
    epssPercentile: doublePrecision("epss_percentile"),
    cwes: text("cwes").array().notNull().default([]),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
    /** Last sweep that still reported this pairing; lets a withdrawn advisory be pruned. */
    lastConfirmedAt: timestamp("last_confirmed_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "component_vulnerability_pkey", columns: [t.componentId, t.vulnerabilityId] }),
    /**
     * The reverse direction: "who is affected by this advisory". The primary key
     * already covers component-first lookups, so this is the only additional index
     * needed, and it is what makes the CVE search page a single scan.
     */
    index("component_vulnerability_vuln_idx").on(t.vulnerabilityId),
    /** Partial: fixable findings are the actionable worklist, and most are fixable. */
    index("component_vulnerability_fix_idx").on(t.fixState).where(sql`${t.fixState} = 'fixed'`),
  ],
);

/**
 * What one scanner answered for one package, before merging: its findings as it reported
 * them, and which database build and scanner version produced them.
 *
 * Kept so a change on one scanner's side (a new database, a new scanner version) re-runs only
 * that scanner: the sweep merges its fresh answer with the others' stored ones. Before 0.11.0 a
 * new Trivy database re-ran Grype, OSV and Xray over the whole estate as well.
 *
 * `findings` holds the scanner's findings without `componentId` and `source`, which the key
 * gives, and without the advisory's text (description, summary, links), which is the same on
 * every package and kept once in `scanner_advisory_text`. A package with no findings has an
 * empty array, which is an answer too: "checked, nothing found" is not the same as "not checked".
 */
export const componentScanResult = pgTable(
  "component_scan_result",
  {
    componentId: bigint("component_id", { mode: "number" })
      .notNull()
      .references(() => component.id, { onDelete: "cascade" }),
    /** `grype`, `trivy`, `osv` or `xray`. */
    scanner: text("scanner").notNull(),
    /** The database build the answer came from (Xray: when its connection was last changed). */
    dbBuiltAt: timestamp("db_built_at", { withTimezone: true }).notNull(),
    /** The scanner's version and naming rules; a change means its answers are matched again. */
    rules: text("rules").notNull().default(""),
    findings: jsonb("findings").$type<unknown[]>().notNull().default([]),
    /** The scanner has no name for this package (Xray only), so it was not asked about it. */
    skipped: boolean("skipped").notNull().default(false),
    checkedAt: timestamp("checked_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "component_scan_result_pkey", columns: [t.componentId, t.scanner] }),
    // Xray's round asks about the longest unchecked packages first.
    index("component_scan_result_checked_idx").on(t.scanner, t.checkedAt),
  ],
);

/**
 * What OSV's advisories say about every package they name, not only the installed one: another
 * package of the same advisory can have a fixed version where this one has none (`decide-fix.ts`).
 * Application packages only; an operating system's advisories name hundreds of packages each.
 */
export const advisoryAffected = pgTable("advisory_affected", {
  id: text("id").primaryKey(),
  /** The CVEs it is about. */
  cves: text("cves").array().notNull().default([]),
  publishedAt: timestamp("published_at", { withTimezone: true }),
  withdrawnAt: timestamp("withdrawn_at", { withTimezone: true }),
  affected: jsonb("affected").$type<AffectedPackage[]>().notNull().default([]),
  /** False when it names more packages than are kept: no new answer comes from it. */
  complete: boolean("complete").notNull().default(true),
  /**
   * The OSV data it was last read from. A row counts for a package only when it is as new as OSV's
   * answer for that package: OSV stops sending a withdrawn advisory, and its row stays behind.
   */
  osvBuiltAt: timestamp("osv_built_at", { withTimezone: true }).notNull(),
}, (t) => [index("advisory_affected_name_idx").on(sql`upper(${t.id})`), index("advisory_affected_cves_idx").using("gin", t.cves)]);

/** The vendors' own records of the CVE List: only published ones that name a version range. */
const cveRecordColumns = () => ({
  cveId: text("cve_id").primaryKey(),
  publishedAt: timestamp("published_at", { withTimezone: true }),
  updatedAt: timestamp("updated_at", { withTimezone: true }),
  issuer: text("issuer"),
  products: jsonb("products").$type<CveProduct[]>().notNull(),
});
export const cveRecordTable = pgTable("cve_record", cveRecordColumns());
/** What a load has read so far. Nobody else reads it, and it is empty while none is running. */
export const cveRecordNew = pgTable("cve_record_new", cveRecordColumns());
/** Records a load changed or removed, until the findings about them were worked out again. */
export const cveRecordChange = pgTable("cve_record_change", {
  cveId: text("cve_id").primaryKey(),
  loadId: bigint("load_id", { mode: "number" }).notNull(),
});
/** Every load of the records. The newest that worked says how old the records in use are. */
export const cveRecordLoad = pgTable("cve_record_load", {
  id: bigserial("id", { mode: "number" }).primaryKey(),
  startedAt: timestamp("started_at", { withTimezone: true }).notNull().defaultNow(),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
  trigger: text("trigger").$type<CveRecordTrigger>().notNull(),
  outcome: text("outcome").$type<CveRecordOutcome>(),
  message: text("message"),
  sourceUrl: text("source_url"),
  /** `CVE_READER` when it was read: an older one is loaded again. */
  reader: integer("reader").notNull(),
  recordsPublished: integer("records_published"),
  recordsKept: integer("records_kept"),
  recordsChanged: integer("records_changed"),
  filesUnreadable: integer("files_unreadable"),
  filesTooLarge: integer("files_too_large"),
  /** The newest change of any record in the archive. An older archive never replaces a newer one. */
  newestRecordAt: timestamp("newest_record_at", { withTimezone: true }),
  actorUserId: uuid("actor_user_id").references(() => user.id, { onDelete: "set null" }),
  actorEmail: text("actor_email"),
  // One at a time, whoever starts it.
}, (t) => [uniqueIndex("cve_record_load_running_uq").on(sql`(true)`).where(sql`${t.finishedAt} IS NULL`)]);

/**
 * The published versions of the packages with a fix to check, by the source that was asked: `public`
 * or `own` (the organization's package repository). Read and written by `modules/package-versions`.
 */
export const packageVersions = pgTable("package_versions", {
  source: text("source").$type<"public" | "own">().notNull(),
  /** `packageNameKey`: with the ecosystem in front. */
  key: text("key").notNull(),
  ecosystem: text("ecosystem").notNull(),
  name: text("name").notNull(),
  /** The components with this name that have such a finding: worked out again when the list changes. */
  componentIds: bigint("component_ids", { mode: "number" }).array().notNull().default([]),
  /** The versions named as fixed now, and those named when the list was last read. */
  wanted: text("wanted").array().notNull().default([]),
  askedFor: text("asked_for").array(),
  /** `[version, day published or null, "withdrawn" or "unlisted"]`. The last list that was read, also after an error. */
  versions: jsonb("versions").$type<Array<[string, (string | null)?, string?]>>(),
  readAt: timestamp("read_at", { withTimezone: true }),
  outcome: text("outcome"),
  message: text("message"),
  triedAt: timestamp("tried_at", { withTimezone: true }),
  /** Failed tries since the last list. */
  tries: integer("tries").notNull().default(0),
  nextAt: timestamp("next_at", { withTimezone: true }).notNull().defaultNow(),
  gatheredAt: timestamp("gathered_at", { withTimezone: true }).notNull().defaultNow(),
  /** The list changed, and the findings were not worked out again yet. */
  changedAt: timestamp("changed_at", { withTimezone: true }),
}, (t) => [
  primaryKey({ name: "package_versions_pkey", columns: [t.source, t.key] }),
  index("package_versions_next_idx").on(t.source, t.nextAt),
]);

/** One scanner's text for one advisory, as it last reported it; shared by its stored answers. */
export const scannerAdvisoryText = pgTable(
  "scanner_advisory_text",
  {
    scanner: text("scanner").notNull(),
    vulnerabilityId: text("vulnerability_id").notNull(),
    description: text("description"),
    summary: text("summary"),
    /** The database build each text came from: a newer one replaces it, an older one never does. */
    descriptionBuiltAt: timestamp("description_built_at", { withTimezone: true }),
    summaryBuiltAt: timestamp("summary_built_at", { withTimezone: true }),
    urls: text("urls").array().notNull().default([]),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "scanner_advisory_text_pkey", columns: [t.scanner, t.vulnerabilityId] })],
);

/**
 * Per-scan severity counts, frozen when the scan was matched.
 *
 * Serves two purposes that the live findings table cannot:
 *   1. An exposure trend - "how bad were we in June" - which a live join can only
 *      ever answer for today.
 *   2. Pre-aggregated ranking. "Top 10 vulnerable projects" reads one row per
 *      project here instead of joining millions of `scan_component` rows.
 *
 * The split between application dependencies and base image is not cosmetic.
 * Measured on a realistic container SBOM: 2,845 findings, of which 2,817 came from
 * base-image OS packages. Ranked together, every "most vulnerable" list is really a
 * list of who has the oldest base image, and the application's own dependencies -
 * the part a squad can actually act on - are statistically invisible.
 */
export const scanVulnSummary = pgTable(
  "scan_vuln_summary",
  {
    scanId: uuid("scan_id")
      .primaryKey()
      .references(() => scan.id, { onDelete: "cascade" }),
    instanceId: uuid("instance_id")
      .notNull()
      .references(() => projectInstance.id, { onDelete: "cascade" }),
    computedAt: timestamp("computed_at", { withTimezone: true }).notNull().defaultNow(),
    /** Which database build produced these counts, so a stale figure is explainable. */
    dbBuiltAt: timestamp("db_built_at", { withTimezone: true }),
    grypeVersion: text("grype_version"),

    /*
     * Columns for what is ranked and filtered on; jsonb for the full breakdown
     * that is only ever read as a unit. Splitting it this way keeps the ranking
     * queries indexable without fourteen integer columns whose only job is to be
     * rendered in one chart.
     */
    appFindings: integer("app_findings").notNull().default(0),
    appCritical: integer("app_critical").notNull().default(0),
    appHigh: integer("app_high").notNull().default(0),
    appFixable: integer("app_fixable").notNull().default(0),
    appKnownExploited: integer("app_known_exploited").notNull().default(0),
    /** Distinct packages with at least one finding - a fairer size signal than raw findings. */
    appAffectedPackages: integer("app_affected_packages").notNull().default(0),

    osFindings: integer("os_findings").notNull().default(0),
    osCritical: integer("os_critical").notNull().default(0),
    osHigh: integer("os_high").notNull().default(0),
    osAffectedPackages: integer("os_affected_packages").notNull().default(0),
    /*
     * Symmetric with the application side. "Is a rebuild going to fix this" is the
     * question a reader has the moment they select base image as a scope, and it cannot
     * be answered from the severity breakdown alone.
     */
    osFixable: integer("os_fixable").notNull().default(0),
    osKnownExploited: integer("os_known_exploited").notNull().default(0),

    /** Full severity breakdown for both groups, including negligible and unknown. */
    counts: jsonb("counts").$type<{ app: SeverityCounts; os: SeverityCounts }>(),

    /*
      The counts as they stood when a newer build replaced this one as the project's
      current state, copied from `counts` at that moment and never recomputed afterwards.
      `counts` above keeps moving with every database update; this is what the history shows
      beside it, so a build can be read both as "what we knew when it was replaced" and as
      "what we know about it today". Null for the current build, and for builds replaced before
      this column existed.
    */
    supersededAt: timestamp("superseded_at", { withTimezone: true }),
    supersededCounts: jsonb("superseded_counts").$type<{ app: SeverityCounts; os: SeverityCounts; exploited?: { app: number; os: number } }>(),
  },
  (t) => [
    index("scan_vuln_summary_instance_idx").on(t.instanceId, t.computedAt.desc()),
    /** The ranking index: "worst projects first" without a sort over the whole table. */
    index("scan_vuln_summary_rank_idx").on(t.appFindings.desc()),
  ],
);

/**
 * One row per project per day: the project's open findings at the end of that day.
 *
 * The history behind the management report's "open" figures and its project cohorts: a
 * project present on both ends of a period counts towards added and fixed, one that first
 * appears inside it is a new project, one that disappears is a removed project.
 *
 * Deliberately no foreign key to `project_instance`. Deleting a project must not rewrite the
 * past: its rows stay, so last month's totals read the same after it is gone. The name is
 * copied for the same reason.
 *
 * Counts follow `vuln_finding_span`: one finding is one advisory on one package in one
 * project, whatever number of versions of that package the build carries. Accepted risks
 * are left out, as they are everywhere else.
 */
export const vulnSnapshotDay = pgTable(
  "vuln_snapshot_day",
  {
    /** The local calendar day (report time zone) whose end this row describes. */
    snapshotOn: date("snapshot_on", { mode: "string" }).notNull(),
    environmentId: uuid("environment_id")
      .notNull()
      .references(() => environment.id, { onDelete: "cascade" }),
    instanceId: uuid("instance_id").notNull(),
    projectName: text("project_name").notNull(),
    status: text("status").$type<ProjectInstanceStatus>().notNull(),
    /** The build the counts came from. No foreign key, for the same reason as above. */
    scanId: uuid("scan_id"),
    lastScanAt: timestamp("last_scan_at", { withTimezone: true }),
    critical: integer("critical").notNull().default(0),
    high: integer("high").notNull().default(0),
    medium: integer("medium").notNull().default(0),
    low: integer("low").notNull().default(0),
    negligible: integer("negligible").notNull().default(0),
    unknown: integer("unknown").notNull().default(0),
    knownExploited: integer("known_exploited").notNull().default(0),
    /** Which database build the counts were taken with. */
    dbBuiltAt: timestamp("db_built_at", { withTimezone: true }),
    /**
     * Rebuilt afterwards from the build history, judged by a later database than the one
     * that was current on the day. Shown as such, never mixed up with a nightly record.
     */
    backfilled: boolean("backfilled").notNull().default(false),
    /** How the build's source was checked (`scan_source.method`). Null: it was not. */
    sourceMethod: text("source_method"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({ name: "vuln_snapshot_day_pkey", columns: [t.snapshotOn, t.instanceId] }),
    index("vuln_snapshot_day_env_idx").on(t.environmentId, t.snapshotOn),
    // Only days whose source was checked: "when was this project last checked".
    index("vuln_snapshot_day_source_idx").on(t.instanceId, t.snapshotOn).where(sql`${t.sourceMethod} IS NOT NULL`),
  ],
);

/**
 * When each finding appeared in a project and when it left, one row per stretch.
 *
 * Kept as spans rather than daily copies: a project carries thousands of findings and most
 * of them do not change from one day to the next, so a span is written when something
 * changes and nothing is written otherwise. "Added between two dates" and "fixed between two
 * dates" are then range queries on `opened_on` and `closed_on`.
 *
 * Keyed on the package name rather than the exact version, so upgrading to a version that
 * still has the advisory does not count as one fixed and one added. A finding that leaves
 * and later returns gets a second span.
 *
 * Why it closed matters, because only one reason is a fix:
 *   - `fixed`: the package left the build or moved to an unaffected version;
 *   - `accepted`: someone accepted the risk;
 *   - `withdrawn`: the package is still there but the advisory no longer matches it;
 *   - `project_removed`: the project was deleted or deactivated;
 *   - `not_checked`: it was in the project's lock file, and the build now current did not have its
 *     source checked (or another lock file was read), so nothing says whether it is still there.
 */
export const vulnFindingSpan = pgTable(
  "vuln_finding_span",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    environmentId: uuid("environment_id")
      .notNull()
      .references(() => environment.id, { onDelete: "cascade" }),
    /** No foreign keys below: the history outlives deleted projects, packages and advisories. */
    instanceId: uuid("instance_id").notNull(),
    vulnerabilityId: text("vulnerability_id").notNull(),
    packageEcosystem: text("package_ecosystem").notNull(),
    packageName: text("package_name").notNull(),
    /** The package version last seen with this finding, for display. */
    componentId: bigint("component_id", { mode: "number" }),
    packageVersion: text("package_version"),
    /** As last seen while open; a later severity change on an open finding updates it. */
    severity: text("severity").$type<VulnSeverity>().notNull(),
    knownExploited: boolean("known_exploited").notNull().default(false),
    openedOn: date("opened_on", { mode: "string" }).notNull(),
    /** The day it was first missing. Null while open. */
    closedOn: date("closed_on", { mode: "string" }),
    closedReason: text("closed_reason").$type<"fixed" | "accepted" | "withdrawn" | "project_removed" | "not_checked">(),
    backfilled: boolean("backfilled").notNull().default(false),
    /** The package was in the project's lock file when its source was last read. */
    inSource: boolean("in_source").notNull().default(false),
    /** The stretch starts because the source was read (for the first time, again, or another file), not because it was added. */
    cameIntoView: boolean("came_into_view").notNull().default(false),
    /** For a stretch closed as `not_checked`: the day a build whose source was read no longer had it. */
    fixedUnseenOn: date("fixed_unseen_on", { mode: "string" }),
  },
  (t) => [
    /** One open span per finding: the nightly job's merge key. */
    uniqueIndex("vuln_finding_span_open_uq")
      .on(t.instanceId, t.vulnerabilityId, t.packageEcosystem, t.packageName)
      .where(sql`${t.closedOn} is null`),
    index("vuln_finding_span_opened_idx").on(t.environmentId, t.openedOn),
    index("vuln_finding_span_closed_idx").on(t.environmentId, t.closedOn),
    index("vuln_finding_span_app_idx").on(t.instanceId),
  ],
);

/**
 * What the vulnerability database says about a version nobody ships yet.
 *
 * Fix recommendations name versions that are, by definition, not in the estate - the version a
 * project should move *to*. Whether that version is itself affected can only be answered by
 * asking the scanner about it, and that costs a scanner run, so the answer is kept here keyed on
 * the exact package URL.
 *
 * Deliberately not a `component` row. Components are what builds shipped; every count, search
 * and analytics figure reads them as such, and a version that exists only because a
 * recommendation asked about it would surface as inventory nobody has.
 *
 * Invalidated by `watermark`, the same marker the sweep uses: a row checked against an older
 * database, or under another provider, is stale and is asked again rather than trusted.
 */
export const fixCandidateCheck = pgTable("fix_candidate_check", {
  /** The package URL with the candidate version substituted in. */
  purl: text("purl").primaryKey(),
  provider: text("provider").notNull(),
  watermark: timestamp("watermark", { withTimezone: true }).notNull(),
  /** Advisories reported against this version: id, severity, fix state and fix versions. */
  findings: jsonb("findings")
    .$type<
      Array<{
        vulnerabilityId: string;
        severity: VulnSeverity;
        fixState: FixState;
        fixVersions: string[];
      }>
    >()
    .notNull()
    .default([]),
  /** `CANDIDATE_RULES` when it was asked. An answer under older rules is asked again, never used. */
  rules: integer("rules").notNull().default(0),
  /** The scanners that could judge this version. Empty in rows from before 0.14.1. */
  answeredBy: text("answered_by").array().notNull().default([]),
  checkedAt: timestamp("checked_at", { withTimezone: true }).notNull().defaultNow(),
});

/**
 * Accepted risk: a finding an administrator has assessed and chosen to exclude.
 *
 * Without this, a vulnerability dashboard only ever grows, and a list nobody can
 * drive to zero is a list people stop reading. Suppressed findings are excluded
 * from every count and ranking but remain visible in their own view, because
 * "hidden" and "deleted" must not be the same thing when someone asks six months
 * later why a known CVE was not being reported.
 *
 * Scope widens with nullability: both ids null suppresses the advisory estate-wide,
 * `componentId` limits it to one package version, `instanceId` to one
 * project.
 */
export const vulnerabilitySuppression = pgTable(
  "vulnerability_suppression",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    vulnerabilityId: text("vulnerability_id").notNull(),
    componentId: bigint("component_id", { mode: "number" }).references(() => component.id, {
      onDelete: "cascade",
    }),
    /** Null means every project. */
    projectId: uuid("project_id").references(() => project.id, { onDelete: "cascade" }),
    /** Required. A suppression with no stated reason is indistinguishable from a mistake. */
    reason: text("reason").notNull(),

    /**
     * What is actually being claimed, for VEX export. See the vex schema in shared.
     *
     * Nullable, and the null is load-bearing. Suppressions created before this column existed
     * carry no status, and nothing back-fills them: the free-text reason cannot be mapped to
     * an enum by machine, and a default would put a judgement nobody made into a document
     * whose whole purpose is to be trusted by people who cannot check it. Unclassified
     * suppressions are excluded from VEX and counted on screen so somebody can work through
     * them.
     *
     * Note this is deliberately not derivable from `reason`. Internally the distinction
     * between "the scanner was wrong" and "this is real and we accept it" only changes a
     * sentence on a page; in a VEX document it changes what a downstream consumer is told
     * about whether they are exposed.
     */
    vexStatus: text("vex_status").$type<VexStatus>(),
    /** Only meaningful when vexStatus is not_affected, which is the one state VEX asks to justify. */
    vexJustification: text("vex_justification").$type<VexJustification>(),
    /** Optional review date, so an accepted risk can be made to expire rather than persist forever. */
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    createdByUserId: uuid("created_by_user_id").references(() => user.id, { onDelete: "set null" }),
    createdByEmail: text("created_by_email"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("vulnerability_suppression_vuln_idx").on(t.vulnerabilityId),
    index("vulnerability_suppression_component_idx").on(t.componentId),
    index("vulnerability_suppression_project_idx").on(t.projectId),
  ],
);

/**
 * When a person last opened a project's action plan, for "new since your last visit".
 *
 * One row per person and project, replaced on each visit. Losing it costs nothing but the
 * "new" marks, so it holds no history and nothing else reads it.
 */
export const projectVisit = pgTable(
  "project_visit",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    visitedAt: timestamp("visited_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "project_visit_pkey", columns: [t.userId, t.projectId] })],
);

// ---------------------------------------------------------------------------
// Runtime settings
// ---------------------------------------------------------------------------

/**
 * Admin-editable runtime configuration.
 *
 * Distinct from `config.ts`, which reads the environment once at boot and is the
 * deployment operator's domain. This table is for the handful of values an
 * administrator changes from the UI while the service runs - whether vulnerability
 * scanning is on, and how often the database is checked.
 *
 * Deliberately not used for anything that decides what code runs or what the
 * server may execute. Paths and credentials stay in the environment, where
 * changing them requires access to the deployment rather than an admin session.
 */
export const setting = pgTable("setting", {
  key: text("key").primaryKey(),
  value: jsonb("value").notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  updatedByUserId: uuid("updated_by_user_id").references(() => user.id, { onDelete: "set null" }),
  updatedByEmail: text("updated_by_email"),
});

/**
 * One generated monthly (or ad-hoc) report: the analytics report for the period, filed.
 *
 * The payload is stored with the run rather than recomputed on demand, so what management was
 * sent can be re-read and re-rendered later exactly as it was - live data, and the vulnerability
 * database, will have moved on. The PDF is cached in the blob store so the emailed attachment
 * and a later download are the same bytes.
 *
 * Runs from before the current format have no payload; their stored PDF is the record, and
 * their headline totals were copied into `totals` when the old snapshot column was dropped.
 */
export const reportRun = pgTable(
  "report_run",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    environmentId: uuid("environment_id")
      .notNull()
      .references(() => environment.id, { onDelete: "cascade" }),
    /**
     * `monthly` is the scheduled series; `adhoc` is the button.
     *
     * Kept apart because ad-hoc runs must not move the monthly baseline. If a mid-month
     * click became the next month's comparison point, the monthly report would silently
     * cover a fortnight while still being labelled a month.
     */
    kind: text("kind").notNull(),
    periodStart: timestamp("period_start", { withTimezone: true }).notNull(),
    periodEnd: timestamp("period_end", { withTimezone: true }).notNull(),
    /**
     * `YYYY-MM` of the month covered, and the zone that decided it.
     *
     * Stored rather than derived from `period_start`, because deriving it needs a timezone
     * and the bounds are local midnights: July in UTC+4 starts at 20:00 on 30 June UTC, so
     * formatting the start in UTC labels a July report "June". Recomputing it on read would
     * also let an administrator relabel every historical report by changing one setting,
     * which is not something a record of what management was told should permit.
     */
    periodLabel: text("period_label").notNull(),
    timeZone: text("time_zone").notNull(),
    generatedAt: timestamp("generated_at", { withTimezone: true }).notNull().defaultNow(),
    /** Null for a scheduled run: nobody pressed anything. */
    generatedByUserId: uuid("generated_by_user_id").references(() => user.id, {
      onDelete: "set null",
    }),
    generatedByEmail: text("generated_by_email"),
    /**
     * Build date of the vulnerability database at generation time.
     *
     * The single most important field for honest attribution: if this moved between two
     * reports, some of the difference in findings is the database rather than the estate,
     * and the report has to say so instead of crediting the change to anyone.
     */
    vulnDbBuiltAt: timestamp("vuln_db_built_at", { withTimezone: true }),
    /** The analytics report the run was generated from. Null for runs in the earlier format. */
    report: jsonb("report"),
    /** Headline figures for the history list, so listing runs never loads a payload. */
    totals: jsonb("totals").notNull().default({}),
    /** Key in the blob store. Null while a run is still being rendered, or if rendering failed. */
    pdfBlobKey: text("pdf_blob_key"),
    /** Delivery is recorded separately from generation: a report can exist and not be sent. */
    sentAt: timestamp("sent_at", { withTimezone: true }),
    recipients: jsonb("recipients"),
    deliveryError: text("delivery_error"),
    /**
     * Whose projects the report covers. `all` is the whole environment, as before 0.14.1; anything
     * else is a hash of the projects one recipient could see when an automatic email was sent.
     */
    accessKey: text("access_key").notNull().default("all"),
  },
  (t) => [
    /*
      The guarantee that a restart cannot send twice, held in the database rather than in
      application logic. A scheduler that checks "have I run this month" and then inserts has
      a window between the two, and process restarts are exactly when that window is hit. A
      unique index makes the second insert fail instead.

      Scoped to the monthly series so ad-hoc runs stay unconstrained -- pressing the button
      twice in a month is a reasonable thing to do.
    */
    uniqueIndex("report_run_monthly_period_key")
      .on(t.environmentId, t.kind, t.periodStart, t.accessKey)
      .where(sql`kind = 'monthly'`),
    index("report_run_generated_at_idx").on(t.generatedAt),
  ],
);

/**
 * History of vulnerability database update attempts, successful or not.
 *
 * Every attempt is recorded, including the ones that failed because the server has
 * no route to the internet. That is the point: an air-gapped deployment needs to
 * show an administrator *why* the database is three weeks old, with the exact URL
 * that could not be reached, rather than leaving them to guess. A failure here is
 * never an error anywhere else in the platform.
 */
export const vulnDbUpdate = pgTable(
  "vuln_db_update",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    startedAt: timestamp("started_at", { withTimezone: true }).notNull().defaultNow(),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
    /** What asked for it: a button, the schedule, enabling the feature, or a file import. */
    trigger: text("trigger").$type<VulnDbUpdateTrigger>().notNull(),
    outcome: text("outcome").$type<VulnDbUpdateOutcome>(),
    /** Grype's own message on failure, including the URL it could not reach. */
    message: text("message"),
    dbBuiltBefore: timestamp("db_built_before", { withTimezone: true }),
    dbBuiltAfter: timestamp("db_built_after", { withTimezone: true }),
    schemaVersion: text("schema_version"),
    sourceUrl: text("source_url"),
    actorUserId: uuid("actor_user_id").references(() => user.id, { onDelete: "set null" }),
    actorEmail: text("actor_email"),
  },
  (t) => [index("vuln_db_update_started_idx").on(t.startedAt.desc())],
);

// ---------------------------------------------------------------------------
// Malicious packages
// ---------------------------------------------------------------------------

/**
 * Packages that exist to attack whoever installs them.
 *
 * A separate table from the vulnerability table, and separate for reasons that are not
 * tidiness:
 *
 *  1. There is no severity. Malware is not CVSS 9.1; it is binary. Filing these as
 *     `critical` would inflate every severity aggregate on the platform and quietly change
 *     what "2,847 findings" has always meant.
 *  2. The remediation is different in kind. A CVE is fixed by upgrading. This is fixed by
 *     removing the package AND rotating every credential that was readable from the machine
 *     that installed it, because the payload ran at install time -- in a postinstall or a
 *     setup.py -- long before anyone read a report.
 *  3. Suppression does not transfer. Suppressions exist so an admin can accept a risk;
 *     nobody should be able to accept a backdoor, which is why acknowledgements live in
 *     their own table with their own vocabulary.
 *
 * Sourced from the OpenSSF malicious-packages feed (Apache-2.0), which is the pooled output
 * of GitHub, Amazon Inspector, Checkmarx, Datadog and others in OSV format. Every row keeps
 * its upstream id, reporters and reference URL, because telling somebody they have malware
 * sets off an incident and they are entitled to check the claim before they start.
 */
export const maliciousPackage = pgTable(
  "malicious_package",
  {
    /**
     * The OSV id, e.g. MAL-2024-1677, Xray's XRAY-189057, or the advisory id a vulnerability
     * scanner reported malware under (GHSA-73qr-pfmq-6rp8). Upstream's, never minted here.
     */
    id: text("id").primaryKey(),
    /**
     * Where the report came from: `ossf` (the OpenSSF feed), `xray` (an Xray issue JFrog flags
     * as a malicious package) or `scanner` (an advisory Grype, Trivy or OSV reported, marked as
     * malware by a MAL- id or weakness CWE-506). Each source maintains only its own rows: the
     * feed matcher never matches, withdraws or counts another's report, and the others never
     * touch the feed's. The feed takes over a `scanner` row with the same MAL- id.
     */
    origin: text("origin").$type<MaliciousOrigin>().notNull().default("ossf"),
    /**
     * Normalised to the purl type the platform already stores on components, so PyPI
     * becomes pypi and crates.io becomes cargo.
     *
     * Translated on the way in rather than at match time: doing it per query would put a
     * function call on the join key and lose the index, and would spread the mapping across
     * every caller instead of keeping it in the one place that parses the feed.
     */
    ecosystem: text("ecosystem").notNull(),
    /** The package name as published, for display. */
    packageName: text("package_name").notNull(),
    /**
     * The name reduced to its ecosystem's canonical form, and the actual join key.
     *
     * PyPI treats Foo.Bar, foo-bar and foo_bar as one project (PEP 503); npm and RubyGems
     * are case-insensitive in practice; Maven and Go are not. Without this, a report filed
     * under one spelling silently fails to match an SBOM using another -- and a missed
     * malicious package is a failure nobody ever sees.
     */
    normalizedName: text("normalized_name").notNull(),
    summary: text("summary"),
    /** Upstream's write-up, usually describing exactly what the payload does. */
    details: text("details"),
    matchMode: text("match_mode").$type<MaliciousMatchMode>().notNull(),
    /**
     * Exact affected versions, for exact_versions.
     *
     * Empty for all_versions, where the package is malicious in its entirety and listing
     * versions would imply the others are safe.
     */
    affectedVersions: text("affected_versions").array().notNull().default([]),
    /**
     * Raw OSV range events, for version_range.
     *
     * Kept as JSON rather than parsed into columns because under one percent of reports use
     * ranges, and the shapes vary -- introduced alone, introduced with fixed, introduced
     * with last_affected. Normalising a rare case into columns would cost more than it saves.
     */
    versionRanges: jsonb("version_ranges").$type<MaliciousVersionRange[]>(),
    /** Other ids for the same report, typically a GHSA. */
    aliases: text("aliases").array().notNull().default([]),
    /** Which upstream reporters contributed, e.g. ghsa-malware, amazon-inspector. */
    sources: text("sources").array().notNull().default([]),
    referenceUrl: text("reference_url"),
    publishedAt: timestamp("published_at", { withTimezone: true }),
    modifiedAt: timestamp("modified_at", { withTimezone: true }),
    /**
     * Set when upstream retracted the report.
     *
     * Retained rather than deleted, and this is load-bearing. A withdrawn report must stop
     * producing findings, but somebody may already have acted on it -- torn down a service,
     * rotated a fleet of keys -- and deleting the row would leave their audit trail pointing
     * at nothing. Roughly 350 of the feed's reports are withdrawn at any time.
     */
    withdrawnAt: timestamp("withdrawn_at", { withTimezone: true }),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    /*
      The match path. Every sweep looks packages up by exactly this pair, and the table is a
      quarter of a million rows against an estate that may hold millions of components.
    */
    index("malicious_package_match_idx").on(t.ecosystem, t.normalizedName),
    /* Partial: withdrawn reports are a rounding error and are excluded from every match. */
    index("malicious_package_live_idx")
      .on(t.ecosystem, t.normalizedName)
      .where(sql`withdrawn_at IS NULL`),
    index("malicious_package_published_idx").on(t.publishedAt.desc()),
  ],
);

/** Where a malicious-package report came from. */
export type MaliciousOrigin = "ossf" | "xray" | "scanner";

/**
 * Xray issues and JFrog's verdict on them, fetched once per issue.
 *
 * The vulnerability sweep already asks Xray about every package, and a malicious package comes
 * back looking like any other issue. Only the full issue record (`GET /xray/api/v2/events/{id}`)
 * carries JFrog's documented `malicious_package` flag, so each issue id is looked up once and
 * kept here, then looked up again after a week because JFrog can re-classify an issue. The
 * flag is the only decision field: the undocumented `issue_kind` is kept for reference only.
 */
export const xrayIssue = pgTable(
  "xray_issue",
  {
    /** XRAY-189057. */
    id: text("id").primaryKey(),
    /** `malicious_package == "True"` in the issue record. */
    malicious: boolean("malicious").notNull().default(false),
    /** `ok`, or `not_found` when Xray no longer has the issue. */
    status: text("status").notNull().default("ok"),
    issueKind: integer("issue_kind"),
    summary: text("summary"),
    description: text("description"),
    severity: text("severity"),
    packageType: text("package_type"),
    /** The package names the issue is about (`components[].id`), to check a match by name. */
    packageNames: text("package_names").array().notNull().default([]),
    /** `vulnerable_versions` as Xray writes them, e.g. `[2.0.3,2.0.4]`, for display. */
    vulnerableVersions: text("vulnerable_versions").array().notNull().default([]),
    references: text("references").array().notNull().default([]),
    /** `sources[].source_id`, e.g. XUC-NPM-1113. */
    sourceIds: text("source_ids").array().notNull().default([]),
    createdAt: timestamp("created_at", { withTimezone: true }),
    modifiedAt: timestamp("modified_at", { withTimezone: true }),
    fetchedAt: timestamp("fetched_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("xray_issue_fetched_idx").on(t.fetchedAt),
    index("xray_issue_malicious_idx").on(t.id).where(sql`malicious`),
  ],
);

/** One OSV range: an introduced bound with an optional upper bound. */
export interface MaliciousVersionRange {
  type: string;
  introduced: string | null;
  fixed: string | null;
  lastAffected: string | null;
}

/**
 * The findings table: which package in the estate is which malicious report.
 *
 * Keyed on component_id for the same reason the vulnerability findings are, and the payoff
 * is larger here. Because a component row is shared by every scan that ever contained it,
 * one match answers "is this in our current build" AND "was this ever in any build we
 * shipped" -- and for malware the second question is the important one. The payload ran when
 * the package was installed, so a package that left the tree three months ago still means
 * the runner that built it was compromised that day. A tool reporting only current builds
 * would call that estate clean, which is the one answer this table must never produce.
 */
export const componentMalicious = pgTable(
  "component_malicious",
  {
    componentId: bigint("component_id", { mode: "number" })
      .notNull()
      .references(() => component.id, { onDelete: "cascade" }),
    maliciousPackageId: text("malicious_package_id")
      .notNull()
      .references(() => maliciousPackage.id, { onDelete: "cascade" }),
    /** Which of the report's three shapes produced this match, for explaining it on screen. */
    matchMode: text("match_mode").$type<MaliciousMatchMode>().notNull(),
    /** Which check produced it, the same values as `malicious_package.origin`; each clears only its own. */
    source: text("source").$type<MaliciousOrigin>().notNull().default("ossf"),
    /**
     * For `xray` and `scanner`: the advisories of the vulnerability findings (this component,
     * each advisory) the report came from; one package can be reported under two advisory ids
     * that name the same report. Those findings are malware, so every vulnerability list and
     * count leaves them out while this row exists; when the row goes, they are back without a
     * new sweep. Empty for the feed's matches.
     */
    vulnerabilityIds: text("vulnerability_ids").array().notNull().default(sql`'{}'::text[]`),
    matchedAt: timestamp("matched_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    /* Source is part of the key: the feed and a scanner can name the same MAL- report for one package. */
    primaryKey({ name: "component_malicious_pkey", columns: [t.componentId, t.maliciousPackageId, t.source] }),
    index("component_malicious_finding_idx").on(t.componentId).where(sql`cardinality(vulnerability_ids) > 0`),
    /* Serves "which components does this report hit", the blast-radius direction. */
    index("component_malicious_package_idx").on(t.maliciousPackageId),
  ],
);

/**
 * What somebody decided about a finding, and why.
 *
 * instance_id is nullable and the null means "everywhere": a false-positive report should
 * be dismissable once rather than once per affected project, while remediation is
 * genuinely per-project because the credentials to rotate belong to a particular pipeline.
 *
 * The note is mandatory. An acknowledgement with no reason is indistinguishable from someone
 * clearing a red banner to make it stop, and six months later nobody can tell which it was.
 */
export const maliciousAcknowledgement = pgTable(
  "malicious_acknowledgement",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    maliciousPackageId: text("malicious_package_id")
      .notNull()
      .references(() => maliciousPackage.id, { onDelete: "cascade" }),
    /** Null means the acknowledgement covers every project. */
    projectId: uuid("project_id").references(() => project.id, { onDelete: "cascade" }),
    state: text("state").$type<MaliciousAckState>().notNull(),
    note: text("note").notNull(),
    acknowledgedByUserId: uuid("acknowledged_by_user_id").references(() => user.id, {
      onDelete: "set null",
    }),
    /** Denormalised so the decision survives deletion of the account that made it. */
    acknowledgedByEmail: text("acknowledged_by_email"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    /*
      Two partial indexes rather than one over both columns, because Postgres treats NULLs as
      distinct in a unique index: a plain UNIQUE(package, project) would happily accept
      twenty estate-wide acknowledgements of the same report, and the UI would show whichever
      one the planner returned first.
    */
    uniqueIndex("malicious_ack_project_uniq")
      .on(t.maliciousPackageId, t.projectId)
      .where(sql`project_id IS NOT NULL`),
    uniqueIndex("malicious_ack_global_uniq")
      .on(t.maliciousPackageId)
      .where(sql`project_id IS NULL`),
    index("malicious_ack_project_idx").on(t.projectId),
  ],
);

/**
 * History of feed refreshes, successful or not.
 *
 * The same reasoning as the vulnerability database's update history: an air-gapped
 * deployment needs to show an administrator why its feed is three weeks old, with the URL
 * that could not be reached, rather than leaving them to infer it from an absence of findings.
 */
export const maliciousFeedUpdate = pgTable(
  "malicious_feed_update",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    startedAt: timestamp("started_at", { withTimezone: true }).notNull().defaultNow(),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
    trigger: text("trigger").$type<MaliciousFeedTrigger>().notNull(),
    outcome: text("outcome").$type<MaliciousFeedOutcome>(),
    message: text("message"),
    sourceUrl: text("source_url"),
    /** When the fetched snapshot was built, and the watermark components are matched against. */
    feedBuiltAt: timestamp("feed_built_at", { withTimezone: true }),
    /** Reports in the snapshot, and how many were new, changed or retracted. */
    reportsTotal: integer("reports_total"),
    reportsChanged: integer("reports_changed"),
    reportsWithdrawn: integer("reports_withdrawn"),
    actorUserId: uuid("actor_user_id").references(() => user.id, { onDelete: "set null" }),
    actorEmail: text("actor_email"),
  },
  (t) => [index("malicious_feed_update_started_idx").on(t.startedAt.desc())],
);

// ---------------------------------------------------------------------------
// Automatic emails
// ---------------------------------------------------------------------------

/**
 * What an automatic email says: a subject and an ordered list of blocks.
 *
 * The four built-in templates have a `builtin_key`; their null subject and blocks mean "the default
 * in code", so an improved default reaches everyone who never edited it.
 */
export const emailTemplate = pgTable(
  "email_template",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    builtinKey: text("builtin_key"),
    /** Template type in the registry: decides the schedule, the data and the blocks allowed. */
    type: text("type").notNull(),
    name: text("name").notNull(),
    /** What it can report on. Only `environment` (exactly one) exists. */
    scope: text("scope").notNull().default("environment"),
    subject: text("subject"),
    blocks: jsonb("blocks"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("email_template_builtin_uniq").on(t.builtinKey),
    uniqueIndex("email_template_name_lower_uniq").on(sql`lower(${t.name})`),
  ],
);

/** One automatic email: a template, exactly one environment, and who receives it. */
export const automaticEmail = pgTable(
  "automatic_email",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    name: text("name").notNull(),
    templateId: uuid("template_id")
      .notNull()
      .references(() => emailTemplate.id, { onDelete: "restrict" }),
    /** Null once the environment is deleted: the email is then paused, never moved to another. */
    environmentId: uuid("environment_id").references(() => environment.id, { onDelete: "set null" }),
    /** The environment's name when last saved, to say which one was deleted. */
    environmentName: text("environment_name").notNull(),
    enabled: boolean("enabled").notNull().default(false),
    usersMode: text("users_mode").$type<"none" | "all" | "selected">().notNull().default("none"),
    squadsMode: text("squads_mode").$type<"none" | "all" | "selected">().notNull().default("none"),
    tribesMode: text("tribes_mode").$type<"none" | "all" | "selected">().notNull().default("none"),
    /** `HH:MM` in the report time zone. Null for alerts, which follow a check. */
    sendTime: text("send_time"),
    weekdaysOnly: boolean("weekdays_only").notNull().default(false),
    skipEmpty: boolean("skip_empty").notNull().default(true),
    /** Alerts: whether problems that were there when it was switched on are sent too. */
    includeExisting: boolean("include_existing").notNull().default(true),
    /** When it was last switched on. Periods due before this are not sent. */
    enabledAt: timestamp("enabled_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("automatic_email_name_lower_uniq").on(sql`lower(${t.name})`),
    index("automatic_email_environment_idx").on(t.environmentId),
    index("automatic_email_template_idx").on(t.templateId),
  ],
);

/** The recipients picked one by one, and with "All" the exceptions. Exactly one target per row. */
export const automaticEmailRecipient = pgTable(
  "automatic_email_recipient",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    automaticEmailId: uuid("automatic_email_id")
      .notNull()
      .references(() => automaticEmail.id, { onDelete: "cascade" }),
    excluded: boolean("excluded").notNull().default(false),
    userId: uuid("user_id").references(() => user.id, { onDelete: "cascade" }),
    squadId: uuid("squad_id").references(() => squad.id, { onDelete: "cascade" }),
    tribeId: uuid("tribe_id").references(() => tribe.id, { onDelete: "cascade" }),
    address: text("address"),
  },
  (t) => [
    uniqueIndex("automatic_email_recipient_user_uniq").on(t.automaticEmailId, t.userId),
    uniqueIndex("automatic_email_recipient_squad_uniq").on(t.automaticEmailId, t.squadId),
    uniqueIndex("automatic_email_recipient_tribe_uniq").on(t.automaticEmailId, t.tribeId),
    uniqueIndex("automatic_email_recipient_address_uniq").on(t.automaticEmailId, t.address),
    check(
      "automatic_email_recipient_one_target",
      sql`num_nonnulls(${t.userId}, ${t.squadId}, ${t.tribeId}, ${t.address}) = 1`,
    ),
  ],
);

/**
 * One message to one recipient: the queue and the History tab.
 *
 * The unique index is the guarantee against duplicates: one row per email, recipient and period,
 * whatever restarts or overlapping runs do. Kept 180 days, without the text that was sent.
 */
export const automaticEmailMessage = pgTable(
  "automatic_email_message",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    automaticEmailId: uuid("automatic_email_id").references(() => automaticEmail.id, { onDelete: "set null" }),
    /** Names as they were, so history stays readable after a rename or deletion. */
    emailName: text("email_name").notNull(),
    templateName: text("template_name").notNull(),
    environmentId: uuid("environment_id"),
    environmentName: text("environment_name").notNull(),
    /** `user:<id>`, `squad:<id>`, `tribe:<id>` or `address:<address>`. */
    recipientKey: text("recipient_key").notNull(),
    recipientName: text("recipient_name").notNull(),
    address: text("address"),
    /** `2026-11`, `2026-12-21`, or `alert:<id>` for one round of alerts. */
    periodKey: text("period_key").notNull(),
    /** First and last day covered. Null for alerts. */
    periodFrom: date("period_from", { mode: "string" }),
    periodTo: date("period_to", { mode: "string" }),
    /**
     * `sending` left behind by a crash becomes `unsure`: it may have been sent, so it is not
     * repeated by itself.
     */
    status: text("status")
      .$type<"queued" | "sending" | "sent" | "skipped" | "failed" | "cancelled" | "unsure">()
      .notNull()
      .default("queued"),
    /** Why it was skipped, cancelled or failed. */
    reason: text("reason"),
    attempts: integer("attempts").notNull().default(0),
    nextAttemptAt: timestamp("next_attempt_at", { withTimezone: true }),
    /** Not tried again after this: a daily email is only useful on its day. */
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    /** Alerts: the finding and project pairs this message is about. */
    findings: jsonb("findings").$type<Array<{ finding: string; projectId: string }>>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    startedAt: timestamp("started_at", { withTimezone: true }),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
  },
  (t) => [
    uniqueIndex("automatic_email_message_period_uniq").on(t.automaticEmailId, t.recipientKey, t.periodKey),
    index("automatic_email_message_due_idx").on(t.nextAttemptAt).where(sql`${t.status} = 'queued'`),
    index("automatic_email_message_created_idx").on(t.createdAt.desc()),
  ],
);

/**
 * Problems each recipient was already told about, per project. Kept for good: a problem that is
 * fixed and comes back is not a second alert. The finding is an advisory or a malicious report id.
 */
export const automaticEmailAlertSent = pgTable(
  "automatic_email_alert_sent",
  {
    automaticEmailId: uuid("automatic_email_id")
      .notNull()
      .references(() => automaticEmail.id, { onDelete: "cascade" }),
    recipientKey: text("recipient_key").notNull(),
    finding: text("finding").notNull(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => project.id, { onDelete: "cascade" }),
    sentAt: timestamp("sent_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({
      name: "automatic_email_alert_sent_pkey",
      columns: [t.automaticEmailId, t.recipientKey, t.finding, t.projectId],
    }),
  ],
);

/**
 * No longer written: 0.14.1 copied it into `automatic_email_alert_sent`. Kept as a record.
 *
 * Findings already announced by email, so an alert is sent once rather than every sweep.
 *
 * A row per report and project rather than per report: a package spreading to a second
 * project is news even when the report itself is not, and suppressing that would mean
 * the alert for the wider blast radius never arrives.
 */
export const maliciousAlertSent = pgTable(
  "malicious_alert_sent",
  {
    maliciousPackageId: text("malicious_package_id")
      .notNull()
      .references(() => maliciousPackage.id, { onDelete: "cascade" }),
    instanceId: uuid("instance_id")
      .notNull()
      .references(() => projectInstance.id, { onDelete: "cascade" }),
    sentAt: timestamp("sent_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    primaryKey({
      name: "malicious_alert_sent_pkey",
      columns: [t.maliciousPackageId, t.instanceId],
    }),
  ],
);

// ---------------------------------------------------------------------------
// Access requests
// ---------------------------------------------------------------------------

/**
 * Somebody the directory authenticated who has no account here.
 *
 * Pre-provisioning is deliberate -- an identity the directory vouches for is still refused
 * until an administrator has created an account -- but the refusal used to be silent. The
 * person was told to ask an administrator and nothing recorded that they had tried. This is the
 * queue that makes the refusal visible, and it mirrors projects awaiting confirmation: an
 * event the platform cannot act on by itself becomes a row somebody drains.
 *
 * Every row here comes from a verified id token. `subject` and the two optional fields are
 * claims a provider signed, checked against its own signing keys, audience and nonce before
 * anything reached this table. Nothing an unauthenticated caller supplies is ever written here,
 * which is what keeps it from being an open write endpoint -- see the schema in `shared` for why
 * failed password logins deliberately record nothing.
 */
export const accessRequest = pgTable(
  "access_request",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /** Which kind of directory authenticated them, matching `user.auth_provider`. */
    provider: text("provider").$type<AuthProviderName>().notNull(),
    /**
     * The directory identity, from the same claim an account is matched on.
     *
     * This and not the email is the identity, for the reason set out on `user.auth_subject`:
     * an address is an attribute a directory renames, and the subject is not. It is also what
     * makes deduplication correct -- somebody whose address changed between two attempts is
     * still one person asking once.
     */
    subject: text("subject").notNull(),
    /** Lowercased on write. Nullable: a token need not carry an address at all. */
    email: text("email"),
    displayName: text("display_name"),
    reason: text("reason").notNull(),
    status: text("status").notNull().default("pending"),
    /**
     * Attempts folded into this row rather than a row each.
     *
     * Refused once, somebody tries again -- immediately, then after lunch, then the next
     * morning. A row per attempt would turn a queue of people into a log of events, and the
     * queue only works if its size is the number of colleagues waiting.
     */
    attempts: integer("attempts").notNull().default(1),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).notNull().defaultNow(),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull().defaultNow(),
    resolvedAt: timestamp("resolved_at", { withTimezone: true }),
    /**
     * The administrator who dealt with it, kept for the audit question "who let this person
     * in". Null while pending, and null when a successful sign-in resolved it with nobody
     * present. `set null` on delete, because a departed administrator must not take the
     * record of the decision with them.
     */
    resolvedByUserId: uuid("resolved_by_user_id").references(() => user.id, {
      onDelete: "set null",
    }),
    /** The account created for them, where one was. Same `set null` reasoning. */
    createdUserId: uuid("created_user_id").references(() => user.id, { onDelete: "set null" }),
  },
  (t) => [
    index("access_request_status_idx").on(t.status, t.lastSeenAt),
    /*
      One pending row per identity, enforced in the database via a partial unique index in the
      migration rather than here -- drizzle-kit cannot infer a partial index from the schema.

      The partiality is the point, not an optimisation. Unique across all rows would make a
      dismissal permanent: the same person trying again months later would collide with the
      dismissed row and vanish, which is the opposite of what a queue is for. Scoped to
      pending, a repeat attempt folds into the open row while a fresh attempt after a
      dismissal opens a new one, and resolved rows accumulate as history.
    */
  ],
);

/**
 * A personal API token: the API, as the person who minted it.
 *
 * The web app is a client of this same API, so nothing here grants reach the web UI does not
 * already have. What it adds is a way to authenticate without a browser -- and therefore a
 * credential that lives in shell history, CI logs and wiki pages rather than in an HttpOnly
 * cookie that expires.
 *
 * ## Permissions are not stored here
 *
 * Deliberately. The token names a user and nothing else; every request it authenticates then
 * runs through the same role, environment and group machinery a session does, resolved live.
 * Freezing a permission set into the row would create credentials that outlive the access they
 * describe -- narrowing somebody's estates, or deactivating them, has to take effect on their
 * tokens at once, and the only way that is true by construction is to not copy the answer.
 *
 * ## Why `scope` is here, when permissions are not
 *
 * `read` and `write` are not a second permission system; they are a ceiling on what this
 * particular string can do within whatever the account may already do. An administrator's
 * token is total control of the platform if it leaks, and the overwhelmingly common reason to
 * want one -- pulling inventory into a spreadsheet -- needs no write at all. Defaulting to
 * `read` makes the dangerous capability something chosen per token rather than inherent.
 */
export const apiToken = pgTable(
  "api_token",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /**
     * Whose token this is, and whose permissions it borrows.
     *
     * `cascade`, unlike the audit trail's `set null`: a token is a live credential, not a
     * record of something that happened, so deleting the account must delete the ability to
     * authenticate as it rather than leave an orphan row that resolves to nobody.
     */
    userId: uuid("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /** What it is for, chosen by its owner. Unique per account, not globally. */
    name: text("name").notNull(),
    /** SHA-256 of the plaintext. A dump of this table cannot be replayed. */
    tokenHash: text("token_hash").notNull(),
    /** Last four characters of the plaintext, so a list of tokens can be told apart. */
    tokenSuffix: text("token_suffix").notNull(),
    /** `read` or `write`. See the note above on why this is not a permission. */
    scope: text("scope").notNull().default("read"),
    /**
     * When it stops working. Null means never, which is a real choice and a liability.
     *
     * Enforced at authentication time rather than by a sweeper: a row that has lapsed must
     * stop working at the instant it lapses, not whenever a job next runs.
     */
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    /**
     * Last time it authenticated anything.
     *
     * The only way to answer "is this token still in use" before revoking it, which is the
     * question that otherwise stops anybody ever tidying up. Written on use, best-effort.
     */
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("api_token_hash_uniq").on(t.tokenHash),
    /*
      Names are unique per account, not across the platform. Two engineers both calling their
      token "laptop" is the expected case; making them negotiate over the word would be a
      shared namespace nobody asked for.
    */
    uniqueIndex("api_token_user_name_uniq").on(t.userId, sql`lower(${t.name})`),
    index("api_token_user_idx").on(t.userId),
  ],
);

// ---------------------------------------------------------------------------
// Inferred row types
// ---------------------------------------------------------------------------

export type UserRow = typeof user.$inferSelect;
export type NewUserRow = typeof user.$inferInsert;
export type SessionRow = typeof session.$inferSelect;
export type ProjectInstanceRow = typeof projectInstance.$inferSelect;
export type NewProjectInstanceRow = typeof projectInstance.$inferInsert;
export type ProjectAliasRow = typeof projectAlias.$inferSelect;
export type ProjectGroupRow = typeof projectGroup.$inferSelect;
export type ProjectGroupMemberRow = typeof projectGroupMember.$inferSelect;
export type AttributeDefinitionRow = typeof attributeDefinition.$inferSelect;
export type ScanRow = typeof scan.$inferSelect;
export type NewScanRow = typeof scan.$inferInsert;
export type ComponentRow = typeof component.$inferSelect;
export type NewComponentRow = typeof component.$inferInsert;
export type ScanComponentRow = typeof scanComponent.$inferSelect;
export type NewScanComponentRow = typeof scanComponent.$inferInsert;
export type PackageQueryRow = typeof packageQuery.$inferSelect;
export type IngestTokenRow = typeof ingestToken.$inferSelect;
export type AuditLogRow = typeof auditLog.$inferSelect;
export type VulnerabilityRow = typeof vulnerability.$inferSelect;
export type NewVulnerabilityRow = typeof vulnerability.$inferInsert;
export type ComponentVulnerabilityRow = typeof componentVulnerability.$inferSelect;
export type NewComponentVulnerabilityRow = typeof componentVulnerability.$inferInsert;
export type ScanVulnSummaryRow = typeof scanVulnSummary.$inferSelect;
export type VulnerabilitySuppressionRow = typeof vulnerabilitySuppression.$inferSelect;
export type SettingRow = typeof setting.$inferSelect;
export type VulnDbUpdateRow = typeof vulnDbUpdate.$inferSelect;
export type MaliciousPackageRow = typeof maliciousPackage.$inferSelect;
export type NewMaliciousPackageRow = typeof maliciousPackage.$inferInsert;
export type ComponentMaliciousRow = typeof componentMalicious.$inferSelect;
export type MaliciousAcknowledgementRow = typeof maliciousAcknowledgement.$inferSelect;
export type MaliciousFeedUpdateRow = typeof maliciousFeedUpdate.$inferSelect;
export type AccessRequestRow = typeof accessRequest.$inferSelect;
export type ApiTokenRow = typeof apiToken.$inferSelect;
export type SquadRow = typeof squad.$inferSelect;
export type TribeRow = typeof tribe.$inferSelect;
export type FixCandidateCheckRow = typeof fixCandidateCheck.$inferSelect;

// ---- packages of repositories no project checks (modules/repositories/packages) ------------------

/**
 * Packages that came into `component` through a repository's lock file and that no build has had yet.
 * They count in no figure about projects (`onlyInRepositories` in repositories/packages/only.ts). When
 * a build brings one, the row goes and the package is checked like a new one.
 */
export const repositoryComponent = pgTable("repository_component", {
  componentId: bigint("component_id", { mode: "number" })
    .primaryKey()
    .references(() => component.id, { onDelete: "cascade" }),
  addedAt: timestamp("added_at", { withTimezone: true }).notNull().defaultNow(),
});

/**
 * One repository whose packages are, were, or must not be read. Kept while reading is switched off.
 */
export const repositoryPackages = pgTable(
  "repository_packages",
  {
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    /** What a person said: read it, or do not. Null: nobody said anything. */
    choice: text("choice").$type<"read" | "stopped">(),
    /** Taken by "every repository with no sign of a check". */
    auto: boolean("auto").notNull().default(false),
    /** Null: not read yet. */
    state: text("state").$type<RepositoryPackagesState>(),
    /** Codes saying why it is incomplete. */
    reasons: text("reasons").array().notNull().default([]),
    reader: integer("reader"),
    branch: text("branch"),
    commitSha: text("commit_sha"),
    packageCount: integer("package_count").notNull().default(0),
    /** The last reading that gave a result. */
    readAt: timestamp("read_at", { withTimezone: true }),
    /** Reading was asked for by a person: also when nothing changed. */
    again: boolean("again").notNull().default(false),
    /** No longer read since then: linked to a project, or stopped. The result goes 30 days later. */
    endedAt: timestamp("ended_at", { withTimezone: true }),
    /** The reader that kept its build packages; null: those were not read. */
    buildReader: integer("build_reader"),
  },
  (t) => [primaryKey({ name: "repository_packages_pkey", columns: [t.serverId, t.repoId] })],
);

/** A lock file of such a repository, and what reading it gave. Never its text. */
export const repositoryLockFile = pgTable(
  "repository_lock_file",
  {
    serverId: uuid("server_id").notNull(),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    path: text("path").notNull(),
    manager: text("manager").notNull(),
    /** Null: it was read. */
    problem: text("problem"),
    packageCount: integer("package_count").notNull().default(0),
    mayIncludeDev: boolean("may_include_dev").notNull().default(false),
    leftOut: jsonb("left_out").$type<SourceLeftOut>(),
    /** Its packages for building only; null: not read, or the file does not say which they are. */
    buildListId: bigint("build_list_id", { mode: "number" }).references((): AnyPgColumn => buildList.id, { onDelete: "restrict" }),
  },
  (t) => [
    index("repository_lock_file_build_list_idx").on(t.buildListId),
    primaryKey({ name: "repository_lock_file_pkey", columns: [t.serverId, t.repoId, t.path] }),
    foreignKey({ name: "repository_lock_file_packages_fk", columns: [t.serverId, t.repoId], foreignColumns: [repositoryPackages.serverId, repositoryPackages.repoId] }).onDelete("cascade"),
  ],
);

/** The packages those lock files name. */
export const repositoryPackage = pgTable(
  "repository_package",
  {
    serverId: uuid("server_id").notNull(),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    componentId: bigint("component_id", { mode: "number" })
      .notNull()
      .references(() => component.id, { onDelete: "restrict" }),
    /** The lock files that name it. */
    paths: text("paths").array().notNull(),
  },
  (t) => [
    primaryKey({ name: "repository_package_pkey", columns: [t.serverId, t.repoId, t.componentId] }),
    foreignKey({ name: "repository_package_packages_fk", columns: [t.serverId, t.repoId], foreignColumns: [repositoryPackages.serverId, repositoryPackages.repoId] }).onDelete("cascade"),
    index("repository_package_component_idx").on(t.componentId),
  ],
);

/** A malicious package of a repository that an administrator has seen: it leaves "Needs You" and stays on the page. */
export const repositoryMaliciousSeen = pgTable(
  "repository_malicious_seen",
  {
    serverId: uuid("server_id").notNull(),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    componentId: bigint("component_id", { mode: "number" }).notNull(),
    seenAt: timestamp("seen_at", { withTimezone: true }).notNull().defaultNow(),
    seenBy: text("seen_by").notNull(),
    note: text("note"),
  },
  (t) => [
    primaryKey({ name: "repository_malicious_seen_pkey", columns: [t.serverId, t.repoId, t.componentId] }),
    foreignKey({ name: "repository_malicious_seen_package_fk", columns: [t.serverId, t.repoId, t.componentId], foreignColumns: [repositoryPackage.serverId, repositoryPackage.repoId, repositoryPackage.componentId] }).onDelete("cascade"),
  ],
);

// ---------------------------------------------------------------------------
// Build packages: used while developing and building, not in the product
// ---------------------------------------------------------------------------

/**
 * One package only lock files list for development. Not in `component`: everything there is checked for
 * vulnerabilities and counted. These are checked for one thing, whether they are malicious.
 */
export const buildPackage = pgTable(
  "build_package",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    ecosystem: text("ecosystem").notNull(),
    name: text("name").notNull(),
    version: text("version").notNull(),
    /** The feed it was last matched against; null: not checked yet. */
    malFeedBuiltAt: timestamp("mal_feed_built_at", { withTimezone: true }),
  },
  (t) => [
    uniqueIndex("build_package_name_idx").on(t.ecosystem, t.name, t.version),
    index("build_package_waiting_idx").on(t.id).where(sql`${t.malFeedBuiltAt} IS NULL`),
  ],
);

/** The live reports that name a build package. */
export const buildPackageMalicious = pgTable(
  "build_package_malicious",
  {
    packageId: bigint("package_id", { mode: "number" })
      .notNull()
      .references(() => buildPackage.id, { onDelete: "cascade" }),
    maliciousPackageId: text("malicious_package_id")
      .notNull()
      .references(() => maliciousPackage.id, { onDelete: "cascade" }),
    matchMode: text("match_mode").$type<MaliciousMatchMode>().notNull(),
    matchedAt: timestamp("matched_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "build_package_malicious_pkey", columns: [t.packageId, t.maliciousPackageId] }), index("build_package_malicious_report_idx").on(t.maliciousPackageId)],
);

/** The build packages of a lock file. Lock files that list the same ones share one list. */
export const buildList = pgTable("build_list", {
  id: bigserial("id", { mode: "number" }).primaryKey(),
  hash: text("hash").notNull().unique(),
  packageCount: integer("package_count").notNull(),
  usedAt: timestamp("used_at", { withTimezone: true }).notNull().defaultNow(),
});

export const buildListPackage = pgTable(
  "build_list_package",
  {
    listId: bigint("list_id", { mode: "number" })
      .notNull()
      .references(() => buildList.id, { onDelete: "cascade" }),
    packageId: bigint("package_id", { mode: "number" })
      .notNull()
      .references(() => buildPackage.id, { onDelete: "restrict" }),
  },
  (t) => [primaryKey({ name: "build_list_package_pkey", columns: [t.listId, t.packageId] }), index("build_list_package_package_idx").on(t.packageId)],
);

/** Lock files already read for their build packages: a file at a commit never changes. */
export const buildLockFile = pgTable(
  "build_lock_file",
  {
    serverId: uuid("server_id")
      .notNull()
      .references(() => repositoryServer.id, { onDelete: "cascade" }),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    commitSha: text("commit_sha").notNull(),
    path: text("path").notNull(),
    reader: integer("reader").notNull(),
    /** Null: the file does not say which packages are for building only. */
    listId: bigint("list_id", { mode: "number" }).references(() => buildList.id, { onDelete: "restrict" }),
    readAt: timestamp("read_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "build_lock_file_pkey", columns: [t.serverId, t.repoId, t.commitSha, t.path] }), index("build_lock_file_list_idx").on(t.listId)],
);

/** The build packages of a current build: the queue (`nextAttemptAt`) and the result (`state`). Apart from `scan_source`, so reading them never touches the build. */
export const scanBuildPackages = pgTable(
  "scan_build_packages",
  {
    scanId: uuid("scan_id")
      .primaryKey()
      .references(() => scan.id, { onDelete: "cascade" }),
    /** Null: not read yet. */
    state: text("state").$type<"read" | "failed">(),
    reason: text("reason").$type<SourceReason>(),
    detail: text("detail"),
    reader: integer("reader"),
    attempts: integer("attempts").notNull().default(0),
    nextAttemptAt: timestamp("next_attempt_at", { withTimezone: true }),
    /** Somebody asked to read it again: what was read before then does not count. */
    againAt: timestamp("again_at", { withTimezone: true }),
    readAt: timestamp("read_at", { withTimezone: true }),
  },
  (t) => [index("scan_build_packages_due_idx").on(t.nextAttemptAt).where(sql`${t.nextAttemptAt} IS NOT NULL`)],
);

export const scanBuildList = pgTable(
  "scan_build_list",
  {
    scanId: uuid("scan_id")
      .notNull()
      .references(() => scanBuildPackages.scanId, { onDelete: "cascade" }),
    path: text("path").notNull(),
    listId: bigint("list_id", { mode: "number" }).references(() => buildList.id, { onDelete: "restrict" }),
  },
  (t) => [primaryKey({ name: "scan_build_list_pkey", columns: [t.scanId, t.path] }), index("scan_build_list_list_idx").on(t.listId)],
);

/** A malicious build package a build had. Stays when the build is no longer the current one, as long as the build itself. */
export const scanBuildMalicious = pgTable(
  "scan_build_malicious",
  {
    scanId: uuid("scan_id")
      .notNull()
      .references(() => scan.id, { onDelete: "cascade" }),
    packageId: bigint("package_id", { mode: "number" })
      .notNull()
      .references(() => buildPackage.id, { onDelete: "restrict" }),
    /** The lock files that list it. */
    paths: text("paths").array().notNull(),
    foundAt: timestamp("found_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ name: "scan_build_malicious_pkey", columns: [t.scanId, t.packageId] }), index("scan_build_malicious_package_idx").on(t.packageId)],
);

/** A malicious build package of a repository that an administrator has seen. */
export const repositoryBuildMaliciousSeen = pgTable(
  "repository_build_malicious_seen",
  {
    serverId: uuid("server_id").notNull(),
    repoId: bigint("repo_id", { mode: "number" }).notNull(),
    packageId: bigint("package_id", { mode: "number" })
      .notNull()
      .references(() => buildPackage.id, { onDelete: "cascade" }),
    seenAt: timestamp("seen_at", { withTimezone: true }).notNull().defaultNow(),
    seenBy: text("seen_by").notNull(),
    note: text("note"),
  },
  (t) => [
    primaryKey({ name: "repository_build_malicious_seen_pkey", columns: [t.serverId, t.repoId, t.packageId] }),
    foreignKey({ name: "repository_build_malicious_seen_packages_fk", columns: [t.serverId, t.repoId], foreignColumns: [repositoryPackages.serverId, repositoryPackages.repoId] }).onDelete("cascade"),
  ],
);
