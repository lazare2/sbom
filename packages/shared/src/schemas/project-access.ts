import { z } from "zod";
import { uuidSchema } from "./common.js";

/**
 * Which projects an account may see.
 *
 * Access is granted per project, and a project's grant covers every environment it is
 * deployed to - including one created later. There is no environment axis any more: every
 * account reaches every estate, and this decides what it sees inside them.
 *
 * ## Unrestricted is not "granted everything"
 *
 * `unrestricted: true` means the account sees every project, including ones created tomorrow.
 * An account enumerated today does not. Collapsing the two would silently narrow every existing
 * user the first time somebody ingested a new service.
 *
 * Restricted with nothing granted is a real state and means exactly nothing is visible. It is
 * reachable deliberately (an account created before anyone decided what it should reach) and
 * must never be confused with unrestricted, which is why the flag is stored rather than
 * inferred from whether any grant rows exist.
 *
 * ## Squads and tribes
 *
 * A squad grant is a union: being on a squad adds its projects and groups to whatever the
 * account already reaches. For an unrestricted account that adds nothing, so it stays
 * unrestricted.
 */
export type ProjectAccess =
  | { unrestricted: true; groupIds: []; projectIds: [] }
  | {
      unrestricted: false;
      groupIds: string[];
      projectIds: string[];
    };

/** For the paths that are not restricting anybody: an admin, a background job, a seed. */
export const UNRESTRICTED_PROJECTS: ProjectAccess = {
  unrestricted: true,
  groupIds: [],
  projectIds: [],
};

/**
 * Caps, and what they are actually for.
 *
 * Not about query cost - a hundred uuids in an `= ANY` is nothing. They exist because a
 * grant list that has grown past this stopped being a decision anybody made and became a
 * paste, and a per-project list that long is a sign the groups are wrong.
 */
export const USER_GROUP_GRANT_LIMIT = 200;
export const USER_PROJECT_GRANT_LIMIT = 500;

export const setUserProjectAccessSchema = z
  .object({
    /**
     * False clears the restriction; the grant lists are then irrelevant and are stored
     * anyway. Keeping them means switching an account back to restricted restores what it
     * had, rather than silently granting nothing and reading as a broken save.
     */
    restricted: z.boolean(),
    /** The complete set, not a delta - the screen edits a checklist, so it knows the whole. */
    groupIds: z.array(uuidSchema).max(USER_GROUP_GRANT_LIMIT).default([]),
    projectIds: z.array(uuidSchema).max(USER_PROJECT_GRANT_LIMIT).default([]),
  })
  .transform((value) => ({
    ...value,
    // The same id twice is one grant. Sent by a UI that let a group be ticked in two places.
    groupIds: [...new Set(value.groupIds)],
    projectIds: [...new Set(value.projectIds)],
  }));
export type SetUserProjectAccess = z.infer<typeof setUserProjectAccessSchema>;

/** What the admin screen reads back for one account. */
export interface UserProjectAccess {
  restricted: boolean;
  groupIds: string[];
  projectIds: string[];
  /**
   * How many projects the account can actually reach right now.
   *
   * Computed rather than derived from the two list lengths, because groups overlap and a
   * project granted directly may also sit in a granted group. An admin setting this up
   * needs the answer to "and how much is that", and two counts they have to reconcile
   * themselves is how somebody concludes a save did not work.
   *
   * Null when the account is unrestricted - the answer is "everything",
   * and rendering a number there would invite comparing it against a restricted account's.
   */
  visibleProjectCount: number | null;
}

/**
 * A candidate grant set, scored before anybody saves it.
 *
 * The figure in `UserProjectAccess` answers "what does this account reach now". This
 * answers "what would it reach if I pressed save", which is the question an administrator is
 * actually asking while ticking boxes.
 */
export const previewUserProjectAccessSchema = z.object({
  restricted: z.boolean(),
  groupIds: z.array(uuidSchema).max(USER_GROUP_GRANT_LIMIT).default([]),
  projectIds: z.array(uuidSchema).max(USER_PROJECT_GRANT_LIMIT).default([]),
  /**
   * The squads to score as members of, or null for the account's stored memberships.
   *
   * Null rather than empty: an untouched list must not be scored as "on no squads", or adding
   * a person to their team would read as taking access away.
   */
  squadIds: z.array(uuidSchema).max(100).nullable().default(null),
});
export type PreviewUserProjectAccess = z.infer<typeof previewUserProjectAccessSchema>;

/**
 * One project a candidate grant set actually reaches, and why.
 *
 * Carries the reason, not just the fact: removing a direct grant on a project the account also
 * reaches through a group changes nothing, and removing it from the group takes it away from
 * everyone else too.
 */
export interface ReachableProject {
  id: string;
  name: string;
  /** Every estate the project is deployed to. The grant covers all of them. */
  environmentNames: string[];
  /** Named directly by the project grants. */
  direct: boolean;
  /** Granted groups that contain it. Empty for a direct-only grant. */
  viaGroups: string[];
  /** Squads the account is on that reach it. A squad grant goes away by leaving the squad. */
  viaSquads: string[];
  /** Tribes, above the account's squads, that the project is assigned to directly. */
  viaTribes: string[];
}

/**
 * How many reachable projects are listed before the list is truncated. The count stays
 * authoritative and the list is capped, so the screen can say "showing 500 of 1,687".
 */
export const REACHABLE_PROJECT_LIST_CAP = 5000;

/** A granted group that contains nothing, and so grants nothing. */
export interface ProjectAccessEmptyGroup {
  groupId: string;
  name: string;
}

/** What a candidate grant set would actually reach. */
export interface ProjectAccessPreview {
  reachableProjectCount: number;
  /** Up to `REACHABLE_PROJECT_LIST_CAP`, ordered by name. */
  reachable: ReachableProject[];
  emptyGroups: ProjectAccessEmptyGroup[];
}
