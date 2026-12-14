import { z } from "zod";
import { uuidSchema } from "./common.js";
import { USER_PROJECT_GRANT_LIMIT, USER_GROUP_GRANT_LIMIT } from "./project-access.js";
import type { ProjectRef } from "./project.js";

/**
 * Squads: teams of people, granted projects together.
 *
 * The problem they solve is bookkeeping, not policy. Every rule about what an account may read
 * already existed; what did not exist was a way to say it once for a team. Granting a squad a
 * group means each member reaches the group's projects, now and as the group changes, and
 * adding or removing a member is a single change rather than a review of every project the
 * team owns.
 *
 * ## How a squad grant composes with the account's own
 *
 * It adds. Whatever an account reaches through its own environment and project grants it
 * still reaches, and each squad it is on contributes its projects on top - including the
 * estates those projects live in, so an administrator does not have to remember to grant
 * production separately for a squad that owns a production service. The estate comes along for
 * the squad's projects only; it does not open the rest of that estate to the member.
 *
 * Administrators are unaffected either way: they reach everything by role.
 */

/**
 * Squad and tribe names follow group names: short, human, unique without regard to case.
 *
 * No commas: a project's "squad" and "tribe" attributes hold several names separated by
 * commas, so a name containing one would read back as two.
 */
export const teamNameSchema = z
  .string()
  .trim()
  .min(1, "required")
  .max(120)
  .regex(/^[^\p{C}]+$/u, "must not contain control characters")
  .regex(/^[^,]+$/, "must not contain a comma");

/**
 * The team's own address.
 *
 * Not a login identifier, unlike an account's: this one is meant to receive mail, so it is
 * checked as an address. Blank clears it.
 */
export const teamEmailSchema = z
  .string()
  .trim()
  .max(320)
  .transform((v) => (v === "" ? null : v.toLowerCase()))
  .pipe(z.string().email("must be an email address").nullable())
  .nullable();

export const teamDescriptionSchema = z
  .string()
  .trim()
  .max(2000)
  .transform((v) => (v === "" ? null : v))
  .nullable();

/** A squad can sit under several tribes; the cap is generous rather than a design limit. */
const tribeIdsSchema = z
  .array(uuidSchema)
  .max(50)
  .transform((v) => [...new Set(v)]);

export const createSquadSchema = z.object({
  name: teamNameSchema,
  email: teamEmailSchema.optional(),
  description: teamDescriptionSchema.optional(),
  /** Optional unless an administrator has made a tribe required for every squad. */
  tribeIds: tribeIdsSchema.optional(),
});
export type CreateSquad = z.infer<typeof createSquadSchema>;

export const updateSquadSchema = z
  .object({
    name: teamNameSchema.optional(),
    email: teamEmailSchema.optional(),
    description: teamDescriptionSchema.optional(),
    tribeIds: tribeIdsSchema.optional(),
  })
  .refine(
    (v) =>
      v.name !== undefined ||
      v.email !== undefined ||
      v.description !== undefined ||
      v.tribeIds !== undefined,
    { message: "nothing to change" },
  );
export type UpdateSquad = z.infer<typeof updateSquadSchema>;

/** A squad is people, and a few hundred is already a department rather than a team. */
export const SQUAD_MEMBER_LIMIT = 500;

/** The complete member list, not a delta - the screen edits a checklist. */
export const setSquadMembersSchema = z
  .object({ userIds: z.array(uuidSchema).max(SQUAD_MEMBER_LIMIT) })
  .transform((v) => ({ userIds: [...new Set(v.userIds)] }));
export type SetSquadMembers = z.infer<typeof setSquadMembersSchema>;

/** The complete grant set. Same caps as an account's, for the same reason. */
export const setSquadAccessSchema = z
  .object({
    groupIds: z.array(uuidSchema).max(USER_GROUP_GRANT_LIMIT).default([]),
    projectIds: z.array(uuidSchema).max(USER_PROJECT_GRANT_LIMIT).default([]),
  })
  .transform((v) => ({
    groupIds: [...new Set(v.groupIds)],
    projectIds: [...new Set(v.projectIds)],
  }));
export type SetSquadAccess = z.infer<typeof setSquadAccessSchema>;

/** Setting one account's memberships from the account's side. */
export const setUserSquadsSchema = z
  .object({ squadIds: z.array(uuidSchema).max(100) })
  .transform((v) => ({ squadIds: [...new Set(v.squadIds)] }));
export type SetUserSquads = z.infer<typeof setUserSquadsSchema>;

/** Squad-wide settings. */
export const squadSettingsSchema = z.object({
  /** When on, a squad cannot be created or saved without at least one tribe. Off by default. */
  requireTribe: z.boolean(),
});
export type SquadSettings = z.infer<typeof squadSettingsSchema>;

/** A squad or tribe by name, for the lists that show which ones something belongs to. */
export interface TeamRef {
  id: string;
  name: string;
}

export interface SquadSummary {
  id: string;
  name: string;
  email: string | null;
  description: string | null;
  /** The tribes this squad sits under, by name. */
  tribes: TeamRef[];
  memberCount: number;
  groupCount: number;
  /** Directly granted projects, not the projects reached through groups. */
  projectCount: number;
  /**
   * Distinct projects the squad reaches: through groups, directly, and through the
   * projects assigned to its tribes. Each covers every environment it is deployed to.
   *
   * The figure an administrator actually wants from the list. Groups overlap with each other
   * and with direct grants, so the two counts beside it do not add up to this.
   */
  reachableProjectCount: number;
  /**
   * The directory group this squad's members come from, or null when they are set by hand.
   * Linked, the member list is the directory's: changing it here is refused.
   */
  directoryLink: SquadDirectoryLink | null;
  createdAt: string;
  updatedAt: string;
}

export interface SquadMember {
  id: string;
  email: string;
  firstName: string | null;
  lastName: string | null;
  role: "admin" | "user";
  isActive: boolean;
  /** Team lead of this squad: may accept a risk on the squad's projects. */
  isLead: boolean;
  /** "directory": through the squad's directory group, kept by the sync. "manual": added by hand. */
  source: "directory" | "manual";
  /** Null: has never signed in. */
  lastLoginAt: string | null;
}

/**
 * Somebody in a linked squad's directory group who is not on the squad here: usually because they
 * have no account yet, and join when they first sign in.
 */
export interface SquadDirectoryOnlyMember {
  directoryId: string;
  email: string | null;
  name: string | null;
  login: string | null;
  /**
   * "no_account": joins at first sign-in. "pending": has an account; the next sync adds them.
   * "address_taken": the account with their email belongs to a different directory person, so
   * they are not matched to it (see the sync plan's conflicts).
   */
  reason: "no_account" | "pending" | "address_taken";
}

/** One tick box on a squad's member list. */
export const setSquadLeadSchema = z.object({ isLead: z.boolean() });
export type SetSquadLead = z.infer<typeof setSquadLeadSchema>;

/** A granted group, named. Groups are platform-wide, like the projects in them. */
export interface SquadGrant {
  id: string;
  name: string;
}

export interface SquadDetail extends SquadSummary {
  members: SquadMember[];
  /** In the squad's directory group (as the last sync read it) but not on the squad. Empty when not linked. */
  directoryOnly: SquadDirectoryOnlyMember[];
  groups: SquadGrant[];
  projects: ProjectRef[];
}

/** A squad's directory group, as last seen: `groupId` is followed, the name and DN are for show. */
export interface SquadDirectoryLink {
  groupId: string;
  /** The group's name in the directory now. The squad's own name may differ: it can be renamed. */
  groupName: string;
  groupDn: string;
  linkedAt: string;
  /** "rule": approved from the groups the rule found. "manual": linked by hand. */
  origin: "manual" | "rule";
  /** "gone": no longer in the directory. "unmatched": no longer matches the rule. Either way the squad is left as it is. */
  status: "ok" | "gone" | "unmatched";
  statusSince: string | null;
}

export const linkSquadToDirectorySchema = z.object({
  /** The group's permanent id, as GET /admin/directory/groups returns it. */
  groupId: z.string().trim().regex(/^[0-9a-fA-F-]{32,36}$/, "a directory group id"),
});
export type LinkSquadToDirectory = z.infer<typeof linkSquadToDirectorySchema>;
