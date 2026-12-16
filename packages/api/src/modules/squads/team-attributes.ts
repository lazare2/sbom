import { sql } from "drizzle-orm";
import type { Attributes } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { AttributeDefinitionRow } from "../../db/schema.js";
import { ValidationError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";

/** The two kinds of team a project attribute can mirror. */
export type TeamKind = "squad" | "tribe";

/** The attribute key each kind is stored under. Fixed: a linked attribute cannot be renamed. */
export const TEAM_ATTRIBUTE_KEY: Record<TeamKind, string> = { squad: "squad", tribe: "tribe" };

/**
 * What a write asks for: the full set of squads and tribes the project is assigned to
 * directly. `undefined` for a kind the write did not mention, which leaves it as it is.
 */
export interface TeamAssignments {
  squad?: string[];
  tribe?: string[];
}

/**
 * Reads "payments, storefront" as two names. Blank entries are dropped and repeats collapse
 * without regard to case, so "Payments, payments" is one.
 */
export function parseTeamNames(value: unknown): string[] {
  if (value === null || value === undefined) return [];
  const seen = new Set<string>();
  const names: string[] = [];
  for (const part of String(value).split(",")) {
    const name = part.trim();
    if (name === "" || seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    names.push(name);
  }
  return names;
}

/**
 * Keeps a project's "squad" and "tribe" attributes and its direct squad and tribe
 * assignments saying the same thing.
 *
 * The assignment tables are the source of truth; the attribute is their projection, rewritten
 * from them after every change, from either side. Writing the attribute is translated into
 * assignments first (`resolve`, then `assign`), so a value can never name a squad that does not
 * exist, and a squad granted a project from the squad's own screen shows up in the
 * attribute without anybody typing it.
 *
 * Assignments are per project, and the attribute is written on every instance of the project,
 * so a project assigned to a squad reads the same in test as in production.
 *
 * Only direct assignments are mirrored. A squad that reaches a project through a group
 * grant is not listed in its attribute: the attribute means "the teams this project is
 * assigned to", not "everyone who can see it".
 */
export class TeamAttributes {
  constructor(private readonly deps: { db: Database }) {}

  /**
   * Splits linked keys out of a validated attribute patch and turns their names into ids.
   *
   * Unknown names are refused, all of them at once, so a script setting fifty values learns
   * about every typo in one round trip rather than one per run.
   */
  async resolve(
    definitions: readonly AttributeDefinitionRow[],
    validated: Attributes,
  ): Promise<{ plain: Attributes; assignments: TeamAssignments }> {
    const plain: Attributes = { ...validated };
    const assignments: TeamAssignments = {};
    const errors: Record<string, string[]> = {};

    for (const def of definitions) {
      const kind = def.linkedTo;
      if (!kind || !(def.key in validated)) continue;
      delete plain[def.key];

      const names = parseTeamNames(validated[def.key]);
      const { ids, unknown } = await this.idsByName(kind, names);
      if (unknown.length > 0) {
        errors[def.key] = unknown.map(
          (name) =>
            `No ${kind} named "${name}". Create it under Admin → People & access → ${kind === "squad" ? "Squads" : "Tribes"} first.`,
        );
        continue;
      }
      assignments[kind] = ids;
    }

    if (Object.keys(errors).length > 0) {
      throw new ValidationError("Some squad or tribe names do not exist", errors);
    }
    return { plain, assignments };
  }

  /**
   * Replaces the direct assignments of each kind the write mentioned, on the project this
   * project is an instance of - so the assignment covers every environment.
   */
  async assign(instanceId: string, assignments: TeamAssignments, executor?: Database): Promise<void> {
    const db = executor ?? this.deps.db;
    const project = sql`(SELECT project_id FROM project_instance WHERE id = ${instanceId}::uuid)`;
    if (assignments.squad) {
      await db.execute(sql`
        DELETE FROM squad_project
         WHERE project_id = ${project}
           AND NOT (squad_id = ANY(${sql.param(assignments.squad)}::uuid[]))
      `);
      for (const squadId of assignments.squad) {
        await db.execute(sql`
          INSERT INTO squad_project (squad_id, project_id)
          SELECT ${squadId}::uuid, ${project}
          ON CONFLICT DO NOTHING
        `);
      }
    }
    if (assignments.tribe) {
      await db.execute(sql`
        DELETE FROM tribe_project
         WHERE project_id = ${project}
           AND NOT (tribe_id = ANY(${sql.param(assignments.tribe)}::uuid[]))
      `);
      for (const tribeId of assignments.tribe) {
        await db.execute(sql`
          INSERT INTO tribe_project (tribe_id, project_id)
          SELECT ${tribeId}::uuid, ${project}
          ON CONFLICT DO NOTHING
        `);
      }
    }
  }

  /**
   * Rewrites both attributes from the assignment tables for these projects, and for every
   * other instance of their projects.
   *
   * Called after anything that changes an assignment or a team's name. Cheap enough to run on
   * every such change: it touches only the projects named, and the comparison in the WHERE
   * clause skips rows whose attributes would not change, so an untouched project is not
   * rewritten.
   */
  async refresh(instanceIds: readonly string[], executor?: Database): Promise<void> {
    if (instanceIds.length === 0) return;
    const db = executor ?? this.deps.db;
    await db.execute(sql`
      WITH projected AS (
        SELECT a.id,
               (a.attributes - 'squad' - 'tribe')
                 || COALESCE((
                      SELECT jsonb_build_object('squad', string_agg(s.name, ', ' ORDER BY lower(s.name)))
                        FROM squad_project sp JOIN squad s ON s.id = sp.squad_id
                       WHERE sp.project_id = a.project_id
                      HAVING count(*) > 0), '{}'::jsonb)
                 || COALESCE((
                      SELECT jsonb_build_object('tribe', string_agg(t.name, ', ' ORDER BY lower(t.name)))
                        FROM tribe_project tp JOIN tribe t ON t.id = tp.tribe_id
                       WHERE tp.project_id = a.project_id
                      HAVING count(*) > 0), '{}'::jsonb) AS attributes
          FROM project_instance a
         WHERE a.project_id IN (
           SELECT project_id FROM project_instance
            WHERE id = ANY(${sql.param([...new Set(instanceIds)])}::uuid[])
         )
      )
      , changed AS (
        UPDATE project_instance a
           SET attributes = p.attributes
          FROM projected p
         WHERE a.id = p.id AND a.attributes IS DISTINCT FROM p.attributes
        RETURNING a.project_id
      )
      UPDATE project SET attributes_updated_at = now()
       WHERE id IN (SELECT project_id FROM changed)
    `);
  }

  /**
   * The projects a squad or tribe is assigned to directly, in every environment: whose
   * attribute names it.
   */
  async projectsOf(kind: TeamKind, teamId: string, executor?: Database): Promise<string[]> {
    const db = executor ?? this.deps.db;
    const rows = await db.execute<Row<{ instance_id: string }>>(
      kind === "squad"
        ? sql`SELECT a.id AS instance_id FROM squad_project sp
                JOIN project_instance a ON a.project_id = sp.project_id
               WHERE sp.squad_id = ${teamId}::uuid`
        : sql`SELECT a.id AS instance_id FROM tribe_project tp
                JOIN project_instance a ON a.project_id = tp.project_id
               WHERE tp.tribe_id = ${teamId}::uuid`,
    );
    return rowsOf(rows).map((r) => r.instance_id);
  }

  /** Every instance of these projects, for refreshing their attributes after a project grant. */
  async projectsOfProjects(projectIds: readonly string[], executor?: Database): Promise<string[]> {
    if (projectIds.length === 0) return [];
    const db = executor ?? this.deps.db;
    const rows = await db.execute<Row<{ id: string }>>(
      sql`SELECT id FROM project_instance WHERE project_id = ANY(${sql.param([...projectIds])}::uuid[])`,
    );
    return rowsOf(rows).map((r) => r.id);
  }

  private async idsByName(
    kind: TeamKind,
    names: readonly string[],
  ): Promise<{ ids: string[]; unknown: string[] }> {
    if (names.length === 0) return { ids: [], unknown: [] };
    const lowered = names.map((n) => n.toLowerCase());
    const rows = await this.deps.db.execute<Row<{ id: string; lname: string }>>(
      kind === "squad"
        ? sql`SELECT id, lower(name) AS lname FROM squad WHERE lower(name) = ANY(${sql.param(lowered)}::text[])`
        : sql`SELECT id, lower(name) AS lname FROM tribe WHERE lower(name) = ANY(${sql.param(lowered)}::text[])`,
    );
    const byName = new Map(rowsOf(rows).map((r) => [r.lname, r.id]));
    return {
      ids: lowered.map((n) => byName.get(n)).filter((id): id is string => id !== undefined),
      unknown: names.filter((n) => !byName.has(n.toLowerCase())),
    };
  }
}
