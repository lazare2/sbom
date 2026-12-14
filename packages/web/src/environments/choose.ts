import type { Environment } from "@sbom/shared";

/** Which environment to show: plain rules, kept apart from React so they can be tested. */

/**
 * With nothing chosen yet: the production environment if it has projects, else the first (by
 * stage) that has any, else the first. An empty environment (a test one, say) is never where a
 * newcomer lands just because it sorts first.
 */
export function defaultEnvironment(environments: readonly Environment[]): Environment | null {
  const withProjects = environments.filter((e) => e.projectCount > 0);
  return withProjects.find((e) => e.isProduction) ?? withProjects[0] ?? environments[0] ?? null;
}

/** The environment a link names, by id or by name (any case). */
export function environmentFromLink(environments: readonly Environment[], value: string | null): Environment | null {
  if (!value) return null;
  const v = value.trim().toLowerCase();
  return environments.find((e) => e.id === value || e.name.toLowerCase() === v) ?? null;
}
