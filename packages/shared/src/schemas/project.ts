/**
 * Projects: one service across every environment it is deployed to.
 *
 * Its presence in one estate is a project instance. Access, groups, accepted risks and
 * malicious-package acknowledgements attach to the project, so they cover every estate at once.
 * The same name in two environments is the same project, case-insensitively.
 */

/** A project as offered by a grant picker or listed on a squad, tribe or group. */
export interface ProjectRef {
  id: string;
  name: string;
  /** Every estate it is deployed to, in stage order. */
  environmentNames: string[];
}

/**
 * A project as the platform-wide admin addresses (`/admin/projects/:id`) answer: what is the
 * same in every environment. Builds and findings are not here; they belong to one environment.
 */
export interface PlatformProject extends ProjectRef {
  status: "active" | "inactive" | "pending_confirmation";
  attributes: Record<string, string | number | boolean | null>;
  aliases: string[];
}
