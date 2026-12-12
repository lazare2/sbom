import { currentEnvironment } from "./api.ts";

/**
 * Where a project is, in the app and in the API: `/projects/:id/environments/:environment`.
 * The two use the same shape, so these are the only places that spell it.
 */

/** A response row that names a project in one environment. */
export interface ProjectRow {
  instanceId: string;
  projectId?: string;
  environmentId?: string;
}

/**
 * The page of the project a row is about, in that row's own environment, which need not be the
 * one selected at the top. Opening it selects that environment.
 *
 * A row about a project that has since been deleted has no project id; its old address says so.
 */
export function projectHref(row: ProjectRow, suffix = ""): string {
  return row.projectId && row.environmentId
    ? projectPath(row.projectId, row.environmentId, suffix)
    : `/project-instances/${row.instanceId}${suffix}`;
}

/** A project in one environment, as a page address and as an API path. */
export function projectPath(projectId: string, environmentId: string, suffix = ""): string {
  return `/projects/${projectId}/environments/${environmentId}${suffix}`;
}

/** The API path of a project in the environment selected at the top. */
export function projectApi(projectId: string, suffix = ""): string {
  return projectPath(projectId, currentEnvironment(), suffix);
}

/** The API path of everything deployed to the environment selected at the top. */
export function environmentApi(suffix: string): string {
  return `/environments/${currentEnvironment()}${suffix}`;
}
