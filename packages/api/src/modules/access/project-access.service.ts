import { sql, type SQL } from "drizzle-orm";
import {
  REACHABLE_PROJECT_LIST_CAP,
  UNRESTRICTED_PROJECTS,
  type ProjectAccess,
  type ProjectAccessEmptyGroup,
  type ProjectAccessPreview,
  type PreviewUserProjectAccess,
  type ReachableProject,
  type SetUserProjectAccess,
  type UserProjectAccess,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { UserRow } from "../../db/schema.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { MANAGED_TRIBE_PROJECTS, SQUAD_PROJECTS, SQUAD_PEOPLE } from "../squads/reach.js";

/**
 * Which projects a read-only account may see.
 *
 * Every account reaches every environment; this decides what it sees inside them. A project
 * granted, directly or through a group, a squad or a tribe, is visible in every estate it is
 * deployed to - so a squad given `payments-api` sees it in test, preprod and prod at once.
 *
 * Nothing here restricts an administrator. That is not a shortcut: it is what keeps every
 * admin write path - merges, suppressions, tokens, report delivery - completely outside this
 * feature's blast radius. A narrowing that only ever applies to reads by non-admins cannot
 * corrupt data by being wrong; it can only hide something, which is recoverable.
 */

/**
 * SQL restricting a query to the projects this caller may see.
 *
 * `alias` is the project table's alias at the call site, written as a literal - never
 * user input. The predicate is deliberately a single expression that is valid in every
 * position, including `TRUE`, so a call site interpolates it unconditionally.
 *
 * Matches on the project's project, so a grant reaches the project's instance in every
 * environment.
 */
export function visibleInstances(access: ProjectAccess, alias: string): SQL {
  if (access.unrestricted) return sql`TRUE`;
  const a = sql.raw(alias);
  /*
    `sql.param` on both arrays, not a bare `${array}`: Drizzle flattens a bare array into one
    placeholder per element, and `= ANY($3::uuid[])` then receives a single uuid. An empty
    array is correct and means no match.
  */
  return sql`(
    ${a}.project_id = ANY(${sql.param(access.projectIds)}::uuid[])
    OR EXISTS (
      SELECT 1 FROM project_group_member gm
      WHERE gm.project_id = ${a}.project_id
        AND gm.group_id = ANY(${sql.param(access.groupIds)}::uuid[])
    )
  )`;
}

/**
 * SQL restricting a query over `project` to the projects this caller may see. Same rule as
 * `visibleInstances`, for the views that list projects rather than instances.
 */
export function visibleProjects(access: ProjectAccess, alias: string): SQL {
  if (access.unrestricted) return sql`TRUE`;
  const p = sql.raw(alias);
  return sql`(
    ${p}.id = ANY(${sql.param(access.projectIds)}::uuid[])
    OR EXISTS (
      SELECT 1 FROM project_group_member gm
      WHERE gm.project_id = ${p}.id
        AND gm.group_id = ANY(${sql.param(access.groupIds)}::uuid[])
    )
  )`;
}

/**
 * SQL restricting a query over `project_group` to the groups this caller may see.
 *
 * Groups reached only through a direct project grant are deliberately NOT included. The
 * account can see that project, not the group - a group whose other members are invisible
 * would report member counts and advisory totals that do not match what the account can open.
 */
export function visibleGroups(access: ProjectAccess, alias: string): SQL {
  if (access.unrestricted) return sql`TRUE`;
  const g = sql.raw(alias);
  return sql`${g}.id = ANY(${sql.param(access.groupIds)}::uuid[])`;
}

/** What a set of squads grants, as two id lists. */
export interface SquadGrants {
  groupIds: string[];
  projectIds: string[];
}

const NO_SQUAD_GRANTS: SquadGrants = { groupIds: [], projectIds: [] };

/**
 * Combines an account's own grants with its squads' into the value every read applies.
 *
 * Pure, and exported for the tests. An unrestricted account sees every project, so a squad
 * adds nothing to it. A restricted account sees the union of its own grants and its squads'.
 */
export function combineAccess(input: {
  restricted: boolean;
  ownGroupIds: readonly string[];
  ownProjectIds: readonly string[];
  squad: SquadGrants;
}): ProjectAccess {
  if (!input.restricted) return UNRESTRICTED_PROJECTS;
  return {
    unrestricted: false,
    groupIds: [...new Set([...input.ownGroupIds, ...input.squad.groupIds])],
    projectIds: [...new Set([...input.ownProjectIds, ...input.squad.projectIds])],
  };
}

export class ProjectAccessService {
  constructor(private readonly deps: { db: Database }) {}

  /**
   * What this user may see.
   *
   * Administrators are unrestricted by role rather than by stored rows, so a project or group
   * created after their account was set up is reachable without anybody re-granting it.
   */
  async accessFor(user: UserRow): Promise<ProjectAccess> {
    if (user.role === "admin") return UNRESTRICTED_PROJECTS;
    if (!user.projectAccessRestricted) return UNRESTRICTED_PROJECTS;

    // One round trip for everything, so a restricted account pays one query per request.
    const result = await this.deps.db.execute<Row<{ kind: string; id: string }>>(sql`
      SELECT 'group' AS kind, ug.group_id AS id
        FROM user_group ug
       WHERE ug.user_id = ${user.id}::uuid
      UNION ALL
      SELECT 'project' AS kind, up.project_id AS id
        FROM user_project up
       WHERE up.user_id = ${user.id}::uuid
      UNION ALL
      SELECT 'squad_group' AS kind, sg.group_id AS id
        FROM ${SQUAD_PEOPLE} sm JOIN squad_group sg ON sg.squad_id = sm.squad_id
       WHERE sm.user_id = ${user.id}::uuid
      UNION ALL
      SELECT 'squad_project' AS kind, sp.project_id AS id
        FROM ${SQUAD_PEOPLE} sm JOIN ${SQUAD_PROJECTS} sp ON sp.squad_id = sm.squad_id
       WHERE sm.user_id = ${user.id}::uuid
      UNION ALL
      SELECT 'squad_project' AS kind, mt.project_id AS id
        FROM ${MANAGED_TRIBE_PROJECTS} mt
       WHERE mt.user_id = ${user.id}::uuid
    `);

    const rows = rowsOf(result);
    const of = (kind: string) => rows.filter((r) => r.kind === kind).map((r) => r.id);
    return combineAccess({
      restricted: true,
      ownGroupIds: of("group"),
      ownProjectIds: of("project"),
      squad: { groupIds: of("squad_group"), projectIds: of("squad_project") },
    });
  }

  /** The squads an account is on, by id. */
  async squadIdsForUser(userId: string): Promise<string[]> {
    const result = await this.deps.db.execute<Row<{ squad_id: string }>>(
      sql`SELECT DISTINCT squad_id FROM ${SQUAD_PEOPLE} sm WHERE sm.user_id = ${userId}::uuid`,
    );
    return rowsOf(result).map((r) => r.squad_id);
  }

  /** What these squads grant between them. */
  async squadGrants(squadIds: readonly string[]): Promise<SquadGrants> {
    if (squadIds.length === 0) return NO_SQUAD_GRANTS;
    const result = await this.deps.db.execute<Row<{ kind: string; id: string }>>(sql`
      SELECT 'group' AS kind, group_id AS id FROM squad_group
       WHERE squad_id = ANY(${sql.param([...squadIds])}::uuid[])
      UNION
      SELECT 'project' AS kind, sp.project_id AS id FROM ${SQUAD_PROJECTS} sp
       WHERE sp.squad_id = ANY(${sql.param([...squadIds])}::uuid[])
    `);
    const rows = rowsOf(result);
    return {
      groupIds: rows.filter((r) => r.kind === "group").map((r) => r.id),
      projectIds: rows.filter((r) => r.kind === "project").map((r) => r.id),
    };
  }

  /** The grants stored for one account, whether or not they are currently in force. */
  async forUser(userId: string): Promise<UserProjectAccess> {
    const flag = await this.deps.db.execute<Row<{ restricted: boolean }>>(
      sql`SELECT project_access_restricted AS restricted FROM "user" WHERE id = ${userId}::uuid`,
    );
    const restricted = rowsOf(flag)[0]?.restricted ?? false;

    const result = await this.deps.db.execute<Row<{ kind: string; id: string }>>(sql`
      SELECT 'group' AS kind, group_id AS id FROM user_group WHERE user_id = ${userId}::uuid
      UNION ALL
      SELECT 'project' AS kind, project_id AS id FROM user_project WHERE user_id = ${userId}::uuid
    `);
    const rows = rowsOf(result);
    const groupIds = rows.filter((r) => r.kind === "group").map((r) => r.id);
    const projectIds = rows.filter((r) => r.kind === "project").map((r) => r.id);
    const squad = await this.squadGrants(await this.squadIdsForUser(userId));

    return {
      restricted,
      groupIds,
      projectIds,
      visibleProjectCount: restricted
        ? await this.countVisible({ unrestricted: false, groupIds, projectIds }, squad)
        : null,
    };
  }

  /** The one expression for "this candidate reaches that project". */
  private reaches(alias: string, own: ProjectAccess, squad: SquadGrants): SQL {
    const viaOwn = visibleProjects(own, alias);
    if (squad.groupIds.length === 0 && squad.projectIds.length === 0) return viaOwn;
    const viaSquad = visibleProjects({ unrestricted: false, ...squad }, alias);
    return sql`(${viaOwn} OR ${viaSquad})`;
  }

  /**
   * How many projects a grant set actually reaches. Counted rather than added up from the two
   * lists, because groups overlap with each other and with direct grants.
   */
  private async countVisible(
    access: ProjectAccess,
    squad: SquadGrants = NO_SQUAD_GRANTS,
  ): Promise<number> {
    const result = await this.deps.db.execute<Row<{ n: number | string }>>(
      sql`SELECT count(*)::int AS n FROM project p WHERE ${this.reaches("p", access, squad)}`,
    );
    return Number(rowsOf(result)[0]?.n ?? 0);
  }

  /**
   * Scores a candidate grant set without storing it. Nothing here writes: the route is a POST
   * only because the candidate does not fit in a query string.
   */
  async preview(
    input: Pick<PreviewUserProjectAccess, "restricted" | "groupIds" | "projectIds">,
    squadIds: readonly string[] = [],
  ): Promise<ProjectAccessPreview> {
    const access: ProjectAccess = input.restricted
      ? {
          unrestricted: false,
          groupIds: [...new Set(input.groupIds)],
          projectIds: [...new Set(input.projectIds)],
        }
      : UNRESTRICTED_PROJECTS;
    const squad = await this.squadGrants(squadIds);

    const [reachableProjectCount, reachable, emptyGroups] = await Promise.all([
      this.countVisible(access, squad),
      this.listVisible(access, input.groupIds, input.projectIds, squad, squadIds),
      input.restricted
        ? this.emptyGroups(input.groupIds)
        : Promise.resolve<ProjectAccessEmptyGroup[]>([]),
    ]);

    return { reachableProjectCount, reachable, emptyGroups };
  }

  /**
   * The projects a grant set reaches, named, with the reason each one is reachable. Capped;
   * `countVisible` stays the authoritative total.
   */
  private async listVisible(
    access: ProjectAccess,
    groupIds: readonly string[],
    projectIds: readonly string[],
    squad: SquadGrants,
    squadIds: readonly string[],
  ): Promise<ReachableProject[]> {
    const result = await this.deps.db.execute<
      Row<{
        id: string;
        name: string;
        environment_names: string[] | null;
        direct: boolean;
        via_groups: string[] | null;
        via_squads: string[] | null;
        via_tribes: string[] | null;
      }>
    >(sql`
      SELECT p.id,
             p.name,
             COALESCE((
               SELECT array_agg(e.name ORDER BY e.stage_order, e.name)
                 FROM project_instance a JOIN environment e ON e.id = a.environment_id
                WHERE a.project_id = p.id
             ), '{}') AS environment_names,
             (p.id = ANY(${sql.param([...projectIds])}::uuid[])) AS direct,
             COALESCE((
               SELECT array_agg(DISTINCT g.name)
                 FROM project_group_member gm
                 JOIN project_group g ON g.id = gm.group_id
                WHERE gm.project_id = p.id
                  AND gm.group_id = ANY(${sql.param([...groupIds])}::uuid[])
             ), '{}') AS via_groups,
             COALESCE((
               SELECT array_agg(DISTINCT s.name ORDER BY s.name)
                 FROM squad s
                WHERE s.id = ANY(${sql.param([...squadIds])}::uuid[])
                  AND (
                    EXISTS (SELECT 1 FROM ${SQUAD_PROJECTS} sp
                             WHERE sp.squad_id = s.id AND sp.project_id = p.id)
                    OR EXISTS (SELECT 1 FROM squad_group sg
                                 JOIN project_group_member sgm ON sgm.group_id = sg.group_id
                                WHERE sg.squad_id = s.id AND sgm.project_id = p.id)
                  )
             ), '{}') AS via_squads,
             COALESCE((
               SELECT array_agg(DISTINCT t.name ORDER BY t.name)
                 FROM tribe t
                 JOIN squad_tribe st ON st.tribe_id = t.id
                 JOIN tribe_project tp ON tp.tribe_id = t.id
                WHERE st.squad_id = ANY(${sql.param([...squadIds])}::uuid[])
                  AND tp.project_id = p.id
             ), '{}') AS via_tribes
        FROM project p
       WHERE ${this.reaches("p", access, squad)}
       ORDER BY p.name ASC
       LIMIT ${sql.raw(String(REACHABLE_PROJECT_LIST_CAP))}
    `);

    return rowsOf(result).map((row) => ({
      id: row.id,
      name: row.name,
      environmentNames: row.environment_names ?? [],
      direct: row.direct === true,
      viaGroups: row.via_groups ?? [],
      viaSquads: row.via_squads ?? [],
      viaTribes: row.via_tribes ?? [],
    }));
  }

  /**
   * Granted groups that contain nothing. The grant looks identical to a working one on the
   * screen, so without this an administrator investigates permissions when the fix is group
   * membership.
   */
  private async emptyGroups(groupIds: readonly string[]): Promise<ProjectAccessEmptyGroup[]> {
    if (groupIds.length === 0) return [];
    const result = await this.deps.db.execute<Row<{ group_id: string; name: string }>>(
      sql`SELECT g.id AS group_id, g.name
            FROM project_group g
           WHERE g.id = ANY(${sql.param([...groupIds])}::uuid[])
             AND NOT EXISTS (
               SELECT 1 FROM project_group_member m WHERE m.group_id = g.id
             )
           ORDER BY g.name ASC`,
    );
    return rowsOf(result).map((row) => ({ groupId: row.group_id, name: row.name }));
  }

  /**
   * How many of these ids name something that exists. Returned as counts rather than as the
   * missing ids, so the answer cannot be used to probe for ids by elimination.
   */
  async countKnown(
    groupIds: string[],
    projectIds: string[],
  ): Promise<{ groups: number; projects: number }> {
    const result = await this.deps.db.execute<Row<{ groups: number; projects: number }>>(sql`
      SELECT
        (SELECT count(*) FROM project_group
          WHERE id = ANY(${sql.param(groupIds)}::uuid[]))::int AS groups,
        (SELECT count(*) FROM project
          WHERE id = ANY(${sql.param(projectIds)}::uuid[]))::int AS projects
    `);
    const row = rowsOf(result)[0];
    return { groups: Number(row?.groups ?? 0), projects: Number(row?.projects ?? 0) };
  }

  /**
   * Replaces an account's grants with exactly this set, in one transaction: the two lists and
   * the flag are one decision, and a partial apply is an account that can see nothing.
   */
  async setForUser(userId: string, input: SetUserProjectAccess): Promise<void> {
    await this.deps.db.transaction(async (tx) => {
      await tx.execute(
        sql`UPDATE "user" SET project_access_restricted = ${input.restricted},
              updated_at = now()
            WHERE id = ${userId}::uuid`,
      );

      await tx.execute(sql`DELETE FROM user_group WHERE user_id = ${userId}::uuid`);
      for (const groupId of input.groupIds) {
        await tx.execute(sql`
          INSERT INTO user_group (user_id, group_id)
          VALUES (${userId}::uuid, ${groupId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }

      await tx.execute(sql`DELETE FROM user_project WHERE user_id = ${userId}::uuid`);
      for (const projectId of input.projectIds) {
        await tx.execute(sql`
          INSERT INTO user_project (user_id, project_id)
          VALUES (${userId}::uuid, ${projectId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });
  }
}
