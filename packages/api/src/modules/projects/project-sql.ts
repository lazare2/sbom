import { sql, type SQL } from "drizzle-orm";
import type { ProjectRef } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";

/**
 * The estates a project is deployed to, as a text[] in stage order.
 *
 * `alias` is the project table's alias at the call site, written as a literal.
 */
export function projectEnvironmentNames(alias: string): SQL {
  return sql`COALESCE((
    SELECT array_agg(e.name ORDER BY e.stage_order, e.name)
      FROM project_instance pa JOIN environment e ON e.id = pa.environment_id
     WHERE pa.project_id = ${sql.raw(alias)}.id
  ), '{}')`;
}

export interface ProjectRefRow {
  id: string;
  name: string;
  environment_names: string[] | null;
}

export function toProjectRef(row: ProjectRefRow): ProjectRef {
  return { id: row.id, name: row.name, environmentNames: row.environment_names ?? [] };
}

/** Anything that can run a statement: the pool or an open transaction. */
type Executor = Pick<Database, "execute">;

/**
 * The project for this name, created if this is the first time any estate has seen it.
 *
 * Safe under concurrency: two first uploads of a new service, in two estates at once, both
 * insert with DO NOTHING (which never aborts the surrounding transaction) and then read the
 * one row that won. Names match case-insensitively, as everywhere else on the platform.
 */
export async function ensureProject(db: Executor, name: string): Promise<string> {
  await db.execute(sql`INSERT INTO project (name) VALUES (${name}) ON CONFLICT DO NOTHING`);
  const result = await db.execute<Row<{ id: string }>>(
    sql`SELECT id FROM project WHERE lower(name) = lower(${name})`,
  );
  const id = rowsOf(result)[0]?.id;
  if (!id) throw new Error(`could not resolve or create project "${name}"`);
  return id;
}

/**
 * Puts a project in every environment it is missing from, and returns how many were added.
 *
 * Projects are platform-wide: a project exists in every environment, with one status and one set
 * of attributes. Only scans and findings belong to an environment. A new environment row copies
 * its status and attributes from the project's other environments, which always agree; `initial`
 * is used only when the project has none yet.
 */
export async function ensureEverywhere(
  db: Executor,
  projectId: string,
  initial: {
    name: string;
    status: string;
    attributes?: Record<string, unknown>;
    createdByUserId?: string | null;
    createdByLabel?: string | null;
  },
): Promise<number> {
  const result = await db.execute(sql`
    WITH current AS (
      SELECT status, attributes FROM project_instance
       WHERE project_id = ${projectId}::uuid
       ORDER BY created_at LIMIT 1
    )
    INSERT INTO project_instance
      (environment_id, project_id, name, status, attributes, created_by_user_id, created_by_label)
    SELECT e.id, ${projectId}::uuid, ${initial.name},
           coalesce((SELECT status FROM current), ${initial.status}),
           coalesce((SELECT attributes FROM current), ${JSON.stringify(initial.attributes ?? {})}::jsonb),
           ${initial.createdByUserId ?? null}::uuid, ${initial.createdByLabel ?? null}
      FROM environment e
     WHERE NOT EXISTS (
       SELECT 1 FROM project_instance i WHERE i.project_id = ${projectId}::uuid AND i.environment_id = e.id
     )
    ON CONFLICT DO NOTHING
  `);
  // Every alias the project has elsewhere leads to it here too.
  await db.execute(sql`
    INSERT INTO project_alias (environment_id, alias_name, instance_id, created_by_user_id, created_at)
    SELECT DISTINCT ON (i.environment_id, lower(a.alias_name))
           i.environment_id, a.alias_name, i.id, a.created_by_user_id, a.created_at
      FROM project_alias a
      JOIN project_instance src ON src.id = a.instance_id AND src.project_id = ${projectId}::uuid
      JOIN project_instance i ON i.project_id = src.project_id
     ORDER BY i.environment_id, lower(a.alias_name), a.created_at
    ON CONFLICT DO NOTHING
  `);
  return result.rowCount ?? 0;
}

/** Every environment row of a project. */
export async function instancesOf(db: Executor, projectId: string): Promise<Array<{ id: string; environmentId: string }>> {
  const rows = await db.execute<Row<{ id: string; environment_id: string }>>(sql`
    SELECT id, environment_id FROM project_instance WHERE project_id = ${projectId}::uuid
  `);
  return rowsOf(rows).map((r) => ({ id: r.id, environmentId: r.environment_id }));
}

/** The id of a different project already carrying this name, or null. */
export async function otherProjectNamed(db: Executor, name: string, projectId: string): Promise<string | null> {
  const rows = await db.execute<Row<{ id: string }>>(
    sql`SELECT id FROM project WHERE lower(name) = lower(${name}) AND id <> ${projectId}::uuid`,
  );
  return rowsOf(rows)[0]?.id ?? null;
}

/**
 * Renames a project and each of its instances together: it carries one name in every
 * environment, which is how an upload finds it.
 */
export async function renameProject(db: Executor, projectId: string, name: string): Promise<void> {
  await db.execute(sql`UPDATE project SET name = ${name}, updated_at = now() WHERE id = ${projectId}::uuid`);
  await db.execute(sql`UPDATE project_instance SET name = ${name}, updated_at = now() WHERE project_id = ${projectId}::uuid`);
}

/**
 * Removes a project once its last project is gone.
 *
 * With `mergeInto`, whatever was decided about the project first moves to that one: grants,
 * group membership, accepted risks, acknowledgements and visits. A merge says the two were
 * always the same service, so what people were given on one they keep on the other.
 */
export async function dropProjectIfEmpty(
  db: Executor,
  projectId: string,
  mergeInto: string | null = null,
): Promise<boolean> {
  const left = await db.execute<Row<{ n: number }>>(
    sql`SELECT count(*)::int AS n FROM project_instance WHERE project_id = ${projectId}::uuid`,
  );
  if ((rowsOf(left)[0]?.n ?? 0) > 0) return false;
  if (mergeInto && mergeInto !== projectId) {
    const to = sql`${mergeInto}::uuid`;
    const from = sql`${projectId}::uuid`;
    await db.execute(sql`INSERT INTO user_project (user_id, project_id)
      SELECT user_id, ${to} FROM user_project WHERE project_id = ${from} ON CONFLICT DO NOTHING`);
    await db.execute(sql`INSERT INTO squad_project (squad_id, project_id)
      SELECT squad_id, ${to} FROM squad_project WHERE project_id = ${from} ON CONFLICT DO NOTHING`);
    await db.execute(sql`INSERT INTO tribe_project (tribe_id, project_id)
      SELECT tribe_id, ${to} FROM tribe_project WHERE project_id = ${from} ON CONFLICT DO NOTHING`);
    await db.execute(sql`INSERT INTO project_group_member (group_id, project_id)
      SELECT group_id, ${to} FROM project_group_member WHERE project_id = ${from} ON CONFLICT DO NOTHING`);
    await db.execute(sql`UPDATE vulnerability_suppression SET project_id = ${to} WHERE project_id = ${from}`);
    await db.execute(sql`INSERT INTO source_choice (project_id, server_id, repo_id, paths, image_only, chosen_by_user_id, chosen_by_email, chosen_at)
      SELECT ${to}, server_id, repo_id, paths, image_only, chosen_by_user_id, chosen_by_email, chosen_at
        FROM source_choice WHERE project_id = ${from} ON CONFLICT DO NOTHING`);
    await db.execute(sql`INSERT INTO source_project (project_id, added_at)
      SELECT ${to}, added_at FROM source_project WHERE project_id = ${from} ON CONFLICT DO NOTHING`);
    // The target's own acknowledgement of a report wins over the one being folded in.
    await db.execute(sql`UPDATE malicious_acknowledgement ack SET project_id = ${to}
      WHERE ack.project_id = ${from} AND NOT EXISTS (
        SELECT 1 FROM malicious_acknowledgement t
         WHERE t.project_id = ${to} AND t.malicious_package_id = ack.malicious_package_id)`);
    await db.execute(sql`INSERT INTO project_visit (user_id, project_id, visited_at)
      SELECT user_id, ${to}, visited_at FROM project_visit WHERE project_id = ${from}
      ON CONFLICT (user_id, project_id) DO UPDATE SET visited_at = greatest(project_visit.visited_at, excluded.visited_at)`);
  }
  await db.execute(sql`DELETE FROM project WHERE id = ${projectId}::uuid`);
  return true;
}
