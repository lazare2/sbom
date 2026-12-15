import { eq, sql } from "drizzle-orm";
import type {
  CreateTribe,
  TribeDetail,
  TribeSquad,
  TribeSummary,
  UpdateTribe,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { tribe } from "../../db/schema.js";
import { ConflictError, isPgError, NotFoundError, PG_UNIQUE_VIOLATION } from "../../lib/errors.js";
import { projectEnvironmentNames, toProjectRef, type ProjectRefRow } from "../projects/project-sql.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import type { TeamAttributes } from "./team-attributes.js";

/**
 * Tribes: groups of squads, and projects assigned to the tribe as a whole.
 *
 * Admin-only and audited throughout, like squads, because assigning a project to a tribe is
 * an access decision: every member of every squad under the tribe can see it. What that means for
 * a request is decided where squad grants are (see `SQUAD_PROJECTS`); this service only keeps
 * the rows, and keeps each project's "tribe" attribute in step with them.
 */
export class TribesService {
  constructor(private readonly deps: { db: Database; audit: AuditService; teams: TeamAttributes }) {}

  async list(): Promise<TribeSummary[]> {
    const rows = await this.deps.db.execute<Row<TribeQueryRow>>(sql`
      SELECT ${SUMMARY_COLUMNS} FROM tribe t ORDER BY lower(t.name) ASC, t.id
    `);
    return rowsOf(rows).map(toSummary);
  }

  async get(id: string): Promise<TribeDetail> {
    const rows = await this.deps.db.execute<Row<TribeQueryRow>>(sql`
      SELECT ${SUMMARY_COLUMNS} FROM tribe t WHERE t.id = ${id}::uuid
    `);
    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("Tribe");

    const [squads, projects] = await Promise.all([
      this.deps.db.execute<Row<{ id: string; name: string; member_count: number | string }>>(sql`
        SELECT s.id, s.name,
               (SELECT count(*) FROM squad_member sm WHERE sm.squad_id = s.id)::int AS member_count
          FROM squad_tribe st JOIN squad s ON s.id = st.squad_id
         WHERE st.tribe_id = ${id}::uuid
         ORDER BY lower(s.name)
      `),
      this.deps.db.execute<Row<ProjectRefRow>>(sql`
        SELECT p.id, p.name, ${projectEnvironmentNames("p")} AS environment_names
          FROM tribe_project tp
          JOIN project p ON p.id = tp.project_id
         WHERE tp.tribe_id = ${id}::uuid
         ORDER BY lower(p.name)
      `),
    ]);

    return {
      ...toSummary(row),
      squads: rowsOf(squads).map(
        (s): TribeSquad => ({ id: s.id, name: s.name, memberCount: Number(s.member_count) }),
      ),
      projects: rowsOf(projects).map(toProjectRef),
    };
  }

  async create(input: CreateTribe, actor: Actor): Promise<TribeDetail> {
    let created;
    try {
      [created] = await this.deps.db
        .insert(tribe)
        .values({ name: input.name, email: input.email ?? null, description: input.description ?? null })
        .returning();
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`A tribe named "${input.name}" already exists.`);
      }
      throw err;
    }
    if (!created) throw new Error("insert returned no row");

    await this.deps.audit.record({
      actor,
      action: "tribe.create",
      targetType: "tribe",
      targetId: created.id,
      metadata: { name: created.name, email: created.email },
    });
    return this.get(created.id);
  }

  async update(id: string, input: UpdateTribe, actor: Actor): Promise<TribeDetail> {
    const existing = await this.require(id);
    const patch: Partial<typeof tribe.$inferInsert> = { updatedAt: new Date() };
    if (input.name !== undefined) patch.name = input.name;
    if (input.email !== undefined) patch.email = input.email;
    if (input.description !== undefined) patch.description = input.description;

    let updated;
    try {
      [updated] = await this.deps.db.update(tribe).set(patch).where(eq(tribe.id, id)).returning();
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`A tribe named "${input.name}" already exists.`);
      }
      throw err;
    }
    if (!updated) throw new NotFoundError("Tribe");

    if (updated.name !== existing.name) {
      await this.deps.teams.refresh(await this.deps.teams.projectsOf("tribe", id));
    }

    await this.deps.audit.record({
      actor,
      action: "tribe.update",
      targetType: "tribe",
      targetId: id,
      metadata: {
        from: { name: existing.name, email: existing.email },
        to: { name: updated.name, email: updated.email },
      },
    });
    return this.get(id);
  }

  /** Deletes the tribe. Its squads stay; their members lose only the tribe's own projects. */
  async remove(id: string, actor: Actor): Promise<void> {
    const existing = await this.get(id);
    await this.deps.audit.record({
      actor,
      action: "tribe.delete",
      targetType: "tribe",
      targetId: id,
      metadata: {
        name: existing.name,
        squadIds: existing.squads.map((s) => s.id),
        projectIds: existing.projects.map((p) => p.id),
      },
    });
    const assigned = await this.deps.teams.projectsOfProjects(existing.projects.map((p) => p.id));
    await this.deps.db.delete(tribe).where(eq(tribe.id, id));
    await this.deps.teams.refresh(assigned);
  }

  /** Replaces the tribe's squads with exactly this set. */
  async setSquads(id: string, squadIds: string[], actor: Actor): Promise<TribeDetail> {
    const existing = await this.get(id);
    await this.assertKnown("squad", squadIds);
    const added = squadIds.filter((s) => !existing.squads.some((x) => x.id === s));

    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`
        DELETE FROM squad_tribe
         WHERE tribe_id = ${id}::uuid
           AND NOT (squad_id = ANY(${sql.param(squadIds)}::uuid[]))
      `);
      /*
        A squad belongs to one tribe: one added here leaves the tribe it was in. Squads already
        in this tribe keep any other tribes they had from before, until an admin picks one.
      */
      if (added.length > 0) {
        await tx.execute(sql`
          DELETE FROM squad_tribe
           WHERE squad_id = ANY(${sql.param(added)}::uuid[])
             AND tribe_id <> ${id}::uuid
        `);
      }
      for (const squadId of squadIds) {
        await tx.execute(sql`
          INSERT INTO squad_tribe (squad_id, tribe_id) VALUES (${squadId}::uuid, ${id}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });

    const before = existing.squads.map((s) => s.id);
    await this.deps.audit.record({
      actor,
      action: "tribe.squads_set",
      targetType: "tribe",
      targetId: id,
      metadata: {
        added,
        removed: before.filter((s) => !squadIds.includes(s)),
      },
    });
    return this.get(id);
  }

  /**
   * Replaces the projects assigned to the tribe directly, and the "tribe" attribute on every
   * instance of them. Each project covers every environment it is deployed to.
   */
  async setProjects(id: string, projectIds: string[], actor: Actor): Promise<TribeDetail> {
    const existing = await this.get(id);
    await this.assertKnown("project", projectIds);

    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`
        DELETE FROM tribe_project
         WHERE tribe_id = ${id}::uuid
           AND NOT (project_id = ANY(${sql.param(projectIds)}::uuid[]))
      `);
      for (const projectId of projectIds) {
        await tx.execute(sql`
          INSERT INTO tribe_project (tribe_id, project_id)
          VALUES (${id}::uuid, ${projectId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });

    const before = existing.projects.map((p) => p.id);
    await this.deps.teams.refresh(
      await this.deps.teams.projectsOfProjects([...before, ...projectIds]),
    );

    await this.deps.audit.record({
      actor,
      action: "tribe.projects_set",
      targetType: "tribe",
      targetId: id,
      metadata: {
        added: projectIds.filter((p) => !before.includes(p)),
        removed: before.filter((p) => !projectIds.includes(p)),
      },
    });
    return this.get(id);
  }

  // -------------------------------------------------------------------------

  private async require(id: string) {
    const [row] = await this.deps.db.select().from(tribe).where(eq(tribe.id, id)).limit(1);
    if (!row) throw new NotFoundError("Tribe");
    return row;
  }

  /** Replaces the tribe's managers with exactly these people. */
  async setManagers(id: string, userIds: string[], actor: Actor): Promise<TribeDetail> {
    const before = (await this.get(id)).managers.map((m) => m.id);
    if (userIds.length > 0) {
      const rows = await this.deps.db.execute<Row<{ n: number | string }>>(sql`
        SELECT count(*)::int AS n FROM "user" WHERE id = ANY(${sql.param(userIds)}::uuid[])
      `);
      if (Number(rowsOf(rows)[0]?.n ?? 0) !== userIds.length) throw new NotFoundError("User");
    }
    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`
        DELETE FROM tribe_manager
         WHERE tribe_id = ${id}::uuid AND NOT (user_id = ANY(${sql.param(userIds)}::uuid[]))
      `);
      for (const userId of userIds) {
        await tx.execute(sql`
          INSERT INTO tribe_manager (tribe_id, user_id) VALUES (${id}::uuid, ${userId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });
    const added = userIds.filter((u) => !before.includes(u));
    const removed = before.filter((u) => !userIds.includes(u));
    if (added.length > 0 || removed.length > 0) {
      await this.deps.audit.record({
        actor,
        action: "tribe.managers_set",
        targetType: "tribe",
        targetId: id,
        metadata: { added, removed },
      });
    }
    return this.get(id);
  }

  /** Refuses a list naming anything that does not exist, for the reason squads do. */
  private async assertKnown(table: "squad" | "project", ids: readonly string[]): Promise<void> {
    if (ids.length === 0) return;
    const rows = await this.deps.db.execute<Row<{ n: number | string }>>(sql`
      SELECT count(*)::int AS n FROM ${sql.identifier(table)}
       WHERE id = ANY(${sql.param([...ids])}::uuid[])
    `);
    if (Number(rowsOf(rows)[0]?.n ?? 0) !== ids.length) {
      throw new NotFoundError(table === "squad" ? "Squad" : "Project");
    }
  }
}

// ---------------------------------------------------------------------------

const SUMMARY_COLUMNS = sql`
  t.id, t.name, t.email, t.description, t.created_at, t.updated_at,
  (SELECT count(*) FROM squad_tribe st WHERE st.tribe_id = t.id)::int AS squad_count,
  (SELECT count(*) FROM tribe_project tp WHERE tp.tribe_id = t.id)::int AS project_count,
  (
    SELECT count(DISTINCT sm.user_id)
      FROM squad_tribe st JOIN squad_member sm ON sm.squad_id = st.squad_id
     WHERE st.tribe_id = t.id
  )::int AS member_count,
  COALESCE((
    SELECT json_agg(json_build_object(
             'id', u.id, 'email', u.email,
             'name', NULLIF(trim(concat_ws(' ', u.first_name, u.last_name)), '')
           ) ORDER BY lower(u.email))
      FROM tribe_manager tm JOIN "user" u ON u.id = tm.user_id
     WHERE tm.tribe_id = t.id
  ), '[]'::json) AS managers`;

interface TribeQueryRow {
  id: string;
  name: string;
  email: string | null;
  description: string | null;
  created_at: Date | string;
  updated_at: Date | string;
  squad_count: number | string;
  project_count: number | string;
  member_count: number | string;
  managers: Array<{ id: string; email: string; name: string | null }> | null;
}

function toSummary(row: TribeQueryRow): TribeSummary {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    description: row.description,
    squadCount: Number(row.squad_count),
    projectCount: Number(row.project_count),
    memberCount: Number(row.member_count),
    managers: row.managers ?? [],
    createdAt: toIso(row.created_at)!,
    updatedAt: toIso(row.updated_at)!,
  };
}
