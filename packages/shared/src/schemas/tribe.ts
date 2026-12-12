import { z } from "zod";
import { uuidSchema } from "./common.js";
import { USER_PROJECT_GRANT_LIMIT } from "./project-access.js";
import type { ProjectRef } from "./project.js";
import { teamDescriptionSchema, teamEmailSchema, teamNameSchema, type TeamRef } from "./squad.js";

/**
 * Tribes: the level above squads.
 *
 * Tribe -> squad -> user. A tribe has no members of its own; its people are the members of its
 * squads, and a squad can sit under more than one tribe. What a tribe adds is a home for
 * projects that belong to the tribe as a whole: every member of every squad in the tribe can
 * see a project assigned to it, in addition to whatever their squads reach.
 *
 * A project's "tribe" attribute lists the tribes it is assigned to directly, and editing the
 * attribute assigns and unassigns, the same way the "squad" attribute works for squads.
 */

export const createTribeSchema = z.object({
  name: teamNameSchema,
  email: teamEmailSchema.optional(),
  description: teamDescriptionSchema.optional(),
});
export type CreateTribe = z.infer<typeof createTribeSchema>;

export const updateTribeSchema = z
  .object({
    name: teamNameSchema.optional(),
    email: teamEmailSchema.optional(),
    description: teamDescriptionSchema.optional(),
  })
  .refine((v) => v.name !== undefined || v.email !== undefined || v.description !== undefined, {
    message: "nothing to change",
  });
export type UpdateTribe = z.infer<typeof updateTribeSchema>;

/** The complete list of squads under a tribe, not a delta. */
export const setTribeSquadsSchema = z
  .object({ squadIds: z.array(uuidSchema).max(500) })
  .transform((v) => ({ squadIds: [...new Set(v.squadIds)] }));
export type SetTribeSquads = z.infer<typeof setTribeSquadsSchema>;

/** The complete list of projects assigned to a tribe directly. */
export const setTribeProjectsSchema = z
  .object({ projectIds: z.array(uuidSchema).max(USER_PROJECT_GRANT_LIMIT) })
  .transform((v) => ({ projectIds: [...new Set(v.projectIds)] }));
export type SetTribeProjects = z.infer<typeof setTribeProjectsSchema>;

export interface TribeSummary {
  id: string;
  name: string;
  email: string | null;
  description: string | null;
  squadCount: number;
  /** Projects assigned to the tribe directly. */
  projectCount: number;
  /** Distinct people across all of the tribe's squads. */
  memberCount: number;
  /** The people managing this tribe (Tribe manager). */
  managers: Array<{ id: string; email: string; name: string | null }>;
  createdAt: string;
  updatedAt: string;
}

/** A squad under a tribe, with its size, for the tribe's detail view. */
export interface TribeSquad extends TeamRef {
  memberCount: number;
}

export interface TribeDetail extends TribeSummary {
  squads: TribeSquad[];
  projects: ProjectRef[];
}
