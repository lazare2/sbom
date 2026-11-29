import { z } from "zod";
import { uuidSchema } from "./common.js";

/**
 * The four roles a person can hold.
 *
 *   admin          - the account's role: everything, everywhere.
 *   tribe_manager  - of one or more tribes: leads every squad in them.
 *   squad_lead     - of one or more squads: My teams and accepting risks for those squads.
 *   member         - on squads: sees and works on their projects.
 *
 * Only the names and descriptions can be changed (Admin → Roles); what each role may do is
 * fixed, so a renamed role never grants more than it did.
 */
export const ROLE_KEYS = ["admin", "tribe_manager", "squad_lead", "member"] as const;
export type RoleKey = (typeof ROLE_KEYS)[number];

export interface RoleLabel {
  key: RoleKey;
  name: string;
  description: string;
}

export const DEFAULT_ROLE_LABELS: Record<RoleKey, { name: string; description: string }> = {
  admin: { name: "Administrator", description: "Runs the platform: every application, every setting, every person." },
  tribe_manager: {
    name: "Tribe manager",
    description: "Oversees whole tribes: sees all their projects and can accept risks on any of them.",
  },
  squad_lead: {
    name: "Squad lead",
    description: "Leads squads: tracks their projects on My teams and can accept risks on them.",
  },
  member: { name: "Member", description: "Works on the projects of the squads they are on." },
};

/** What each role may do, in words. Fixed: shown beside the editable name so it cannot drift. */
export const ROLE_PERMISSIONS: Record<RoleKey, string[]> = {
  admin: [
    "Sees every application in every environment",
    "Changes every setting, user and team",
    "Accepts risks on any project",
  ],
  tribe_manager: [
    "Sees every project of the tribes they manage",
    "My teams for every squad in those tribes",
    "Accepts risks on those projects",
  ],
  squad_lead: ["Sees the projects of the squads they lead", "My teams for those squads", "Accepts risks on those projects"],
  member: ["Sees the projects of the squads they are on", "My projects, with each project's action plan"],
};

const roleNameSchema = z.string().trim().min(1, "required").max(40);
const roleDescriptionSchema = z.string().trim().max(240);

export const updateRoleLabelsSchema = z.object({
  roles: z
    .array(z.object({ key: z.enum(ROLE_KEYS), name: roleNameSchema, description: roleDescriptionSchema }))
    .max(ROLE_KEYS.length),
});
export type UpdateRoleLabels = z.infer<typeof updateRoleLabelsSchema>;

export interface RoleOverview extends RoleLabel {
  permissions: string[];
  /** People holding the role (active accounts). */
  holders: number;
}

export interface RoleLabelsResponse {
  roles: RoleLabel[];
}

export interface RolesOverviewResponse {
  roles: RoleOverview[];
}

/** One person's roles, as the person panel edits them. */
export interface UserRoles {
  userId: string;
  role: "admin" | "user";
  squads: Array<{ id: string; name: string; isLead: boolean; directoryLinked: boolean }>;
  managedTribes: Array<{ id: string; name: string }>;
}

export const setUserRolesSchema = z.object({
  role: z.enum(["admin", "user"]),
  squads: z.array(z.object({ id: uuidSchema, isLead: z.boolean() })).max(100),
  managedTribeIds: z.array(uuidSchema).max(100),
});
export type SetUserRoles = z.infer<typeof setUserRolesSchema>;

export const setTribeManagersSchema = z
  .object({ userIds: z.array(uuidSchema).max(200) })
  .transform((v) => ({ userIds: [...new Set(v.userIds)] }));
export type SetTribeManagers = z.infer<typeof setTribeManagersSchema>;
