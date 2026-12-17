import { and, asc, eq, sql } from "drizzle-orm";
import type {
  ProjectInstanceDetail,
  Attributes,
  ConfirmProjectRequest,
  CreateProjectRequest,
  MergeProjectResponse,
  PlatformProject,
  ProjectRef,
  UpdateProjectInstanceRequest,
  UpdateProjectRequest,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { UNRESTRICTED_READ, type ReadScope } from "../environments/environment.service.js";
import { projectInstance, attributeDefinition, project } from "../../db/schema.js";
import {
  BadRequestError,
  ConflictError,
  isPgError,
  NotFoundError,
  PG_UNIQUE_VIOLATION,
} from "../../lib/errors.js";
import type { ProjectInstancesService } from "../projects/project-instances.service.js";
import {
  TEAM_ATTRIBUTE_KEY,
  type TeamAssignments,
  type TeamAttributes,
} from "../squads/team-attributes.js";
import type { AttributeDefinitionRow } from "../../db/schema.js";
import { assertRequiredPresent, mergeAttributes, sameAttributes, validateAttributes } from "./attributes.js";
import type { Actor, AuditService } from "./audit.service.js";
import {
  dropProjectIfEmpty,
  ensureEverywhere,
  ensureProject,
  instancesOf,
  otherProjectNamed,
  projectEnvironmentNames,
  renameProject,
  toProjectRef,
  type ProjectRefRow,
} from "../projects/project-sql.js";
import { rowsOf, type Row } from "../../lib/rows.js";

/**
 * Admin write operations on projects.
 *
 * Kept separate from `ProjectsService` (which is read-only and used by every
 * authenticated user) so the boundary between "anyone can read this" and "only
 * an admin can do this" is a file boundary, not a per-method annotation someone
 * can forget.
 */
export class AdminProjectInstancesService {
  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      projects: ProjectInstancesService;
      teams: TeamAttributes;
    },
  ) {}

  /**
   * Pre-register a project before its first scan arrives.
   *
   * Worth doing for projects that matter: the app exists with its squad and
   * owner filled in from day one, and the first CI upload lands on an `active`
   * record instead of creating a `pending_confirmation` one somebody has to
   * triage.
   */
  async create(
    input: CreateProjectRequest,
    actor: Actor,
    /** Which environment's instance to answer with; null for any (the platform-wide address). */
    scope: ReadScope | null,
  ): Promise<ProjectInstanceDetail> {
    const { definitions, plain, assignments } = await this.prepare(input.attributes);
    assertRequiredPresent(definitions, finalView({}, plain, assignments));
    const attributes = mergeAttributes({}, plain);

    let created;
    try {
      created = await this.deps.db.transaction(async (tx) => {
        const projectId = await ensureProject(tx, input.name);
        // A name already in use, in any environment, is an existing project.
        if ((await instancesOf(tx, projectId)).length > 0) throw nameTakenOnCreate(input.name);
        // Projects are platform-wide: registered in every environment at once.
        await ensureEverywhere(tx, projectId, {
          name: input.name,
          status: input.status,
          attributes,
          createdByUserId: actor.id,
          createdByLabel: actor.email,
        });
        const [row] = await tx
          .select()
          .from(projectInstance)
          .where(
            scope
              ? and(eq(projectInstance.projectId, projectId), eq(projectInstance.environmentId, scope.id))
              : eq(projectInstance.projectId, projectId),
          )
          .limit(1);
        if (!row) throw new Error("insert returned no row");
        await this.deps.teams.assign(row.id, assignments, tx);
        await this.deps.teams.refresh([row.id], tx);
        return row;
      });
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(
          `A project named "${input.name}" already exists. Names are matched case-insensitively.`,
        );
      }
      throw err;
    }

    await this.deps.audit.record({
      actor,
      action: "project_instance.create",
      targetType: "project_instance",
      targetId: created.id,
      metadata: { name: created.name, status: created.status, attributes, teams: assignments, everyEnvironment: true },
    });

    // Behind requireAdmin, so every estate is already readable by this caller.
    return this.deps.projects.getById(created.id, UNRESTRICTED_READ);
  }

  async update(id: string, input: UpdateProjectInstanceRequest, actor: Actor): Promise<ProjectInstanceDetail> {
    const existing = await this.requireInstance(id);

    const patch: Partial<typeof projectInstance.$inferInsert> = { updatedAt: new Date() };
    let assignments: TeamAssignments = {};

    if (input.attributes !== undefined) {
      const prepared = await this.prepare(input.attributes);
      assertRequiredPresent(
        prepared.definitions,
        finalView(existing.attributes ?? {}, prepared.plain, prepared.assignments),
        Object.keys(input.attributes),
      );
      assignments = prepared.assignments;
      patch.attributes = mergeAttributes(existing.attributes ?? {}, prepared.plain);
    }
    if (input.name !== undefined) patch.name = input.name;
    if (input.status !== undefined) {
      if (existing.status === "pending_confirmation") {
        // Confirming has its own endpoint because it means something different:
        // it is an assertion that this auto-created record is a real
        // project, and it is recorded as such on the audit trail.
        throw new BadRequestError(
          "This project is awaiting confirmation. Use confirm, merge, or delete to resolve it.",
        );
      }
      patch.status = input.status;
    }

    const renamed = input.name !== undefined && input.name !== existing.name;
    try {
      await this.deps.db.transaction(async (tx) => {
        // Status and attributes are the project's: written to every environment together.
        await tx.update(projectInstance).set(patch).where(eq(projectInstance.projectId, existing.projectId));
        if (patch.attributes !== undefined && !sameAttributes(existing.attributes ?? {}, patch.attributes)) {
          await tx.update(project).set({ attributesUpdatedAt: new Date() }).where(eq(project.id, existing.projectId));
        }
        if (renamed) {
          if (await otherProjectNamed(tx, input.name!, existing.projectId)) throw nameTaken(input.name!);
          await renameProject(tx, existing.projectId, input.name!);
        }
        await this.deps.teams.assign(id, assignments, tx);
        await this.deps.teams.refresh([id], tx);
      });
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`A project named "${input.name}" already exists.`);
      }
      throw err;
    }
    const saved = await this.requireInstance(id);

    await this.deps.audit.record({
      actor,
      action: "project_instance.update",
      targetType: "project_instance",
      targetId: id,
      metadata: {
        name: patch.name ?? existing.name,
        before: { name: existing.name, status: existing.status, attributes: existing.attributes },
        after: {
          name: patch.name ?? existing.name,
          status: patch.status ?? existing.status,
          attributes: saved.attributes,
        },
        // A rename frees the old name. The next CI build posting under it will
        // auto-create a fresh pending project rather than landing here,
        // unless an alias is added - surfaced in the UI as a warning.
        renamed,
      },
    });

    return this.deps.projects.getById(id, UNRESTRICTED_READ);
  }

  /**
   * One of the project's instances, for the platform-wide addresses: every change they make
   * applies to all instances alike, so which one carries it does not matter.
   */
  async anyInstanceId(projectId: string): Promise<string> {
    const [row] = await this.deps.db
      .select({ id: projectInstance.id })
      .from(projectInstance)
      .where(eq(projectInstance.projectId, projectId))
      .orderBy(asc(projectInstance.id))
      .limit(1);
    if (!row) throw new NotFoundError("Project");
    return row.id;
  }

  /** What is the same in every environment, as the platform-wide addresses answer. */
  async platformView(projectId: string): Promise<PlatformProject> {
    const rows = await this.deps.db.execute<Row<ProjectRefRow & { status: PlatformProject["status"]; attributes: PlatformProject["attributes"] | null; aliases: string[] | null }>>(sql`
      SELECT p.id, p.name, ${projectEnvironmentNames("p")} AS environment_names,
             i.status, i.attributes,
             (SELECT array_agg(DISTINCT a.alias_name ORDER BY a.alias_name)
                FROM project_alias a JOIN project_instance ai ON ai.id = a.instance_id
               WHERE ai.project_id = p.id) AS aliases
        FROM project p
        JOIN LATERAL (
          SELECT status, attributes FROM project_instance WHERE project_id = p.id ORDER BY id LIMIT 1
        ) i ON TRUE
       WHERE p.id = ${projectId}::uuid
    `);
    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("Project");
    return { ...toProjectRef(row), status: row.status, attributes: row.attributes ?? {}, aliases: row.aliases ?? [] };
  }

  /**
   * Change what belongs to the project as a whole: its name, and the squads and tribes it is
   * assigned to. All of it applies in every environment.
   */
  async updateProject(projectId: string, input: UpdateProjectRequest, actor: Actor): Promise<ProjectRef> {
    const [existing] = await this.deps.db.select().from(project).where(eq(project.id, projectId)).limit(1);
    // Any instance will do: team assignments are per project and read the same on each.
    const [instance] = await this.deps.db
      .select()
      .from(projectInstance)
      .where(eq(projectInstance.projectId, projectId))
      .limit(1);
    if (!existing || !instance) throw new NotFoundError("Project");

    const teams: Attributes = {
      ...(input.squads ? { [TEAM_ATTRIBUTE_KEY.squad]: input.squads.join(", ") || null } : {}),
      ...(input.tribes ? { [TEAM_ATTRIBUTE_KEY.tribe]: input.tribes.join(", ") || null } : {}),
    };
    const { definitions, plain, assignments } = await this.prepare(teams);
    assertRequiredPresent(definitions, finalView(instance.attributes ?? {}, plain, assignments), Object.keys(teams));

    const renamed = input.name !== undefined && input.name !== existing.name;
    await this.deps.db.transaction(async (tx) => {
      if (renamed) {
        if (await otherProjectNamed(tx, input.name!, projectId)) throw nameTaken(input.name!);
        await renameProject(tx, projectId, input.name!);
      }
      await this.deps.teams.assign(instance.id, assignments, tx);
      await this.deps.teams.refresh([instance.id], tx);

      const [after] = await tx.select().from(projectInstance).where(eq(projectInstance.id, instance.id)).limit(1);
      const view = (name: string, attributes: Attributes) => ({
        name,
        squad: attributes[TEAM_ATTRIBUTE_KEY.squad] ?? null,
        tribe: attributes[TEAM_ATTRIBUTE_KEY.tribe] ?? null,
      });
      await this.deps.audit.record(
        {
          actor,
          action: "project.update",
          targetType: "project",
          targetId: projectId,
          metadata: {
            name: input.name ?? existing.name,
            before: view(existing.name, instance.attributes ?? {}),
            after: view(input.name ?? existing.name, after?.attributes ?? {}),
            renamed,
          },
        },
        tx,
      );
    });

    const rows = await this.deps.db.execute<Row<ProjectRefRow>>(sql`
      SELECT p.id, p.name, ${projectEnvironmentNames("p")} AS environment_names
        FROM project p WHERE p.id = ${projectId}::uuid
    `);
    return toProjectRef(rowsOf(rows)[0]!);
  }

  /**
   * Delete a project and its entire scan history.
   *
   * The only operation in the system that destroys retained SBOM data, so it is
   * deliberately blunt: no soft delete, no undo. `inactive` exists precisely so
   * that "we don't build this any more" does not require deleting the history
   * that answers "did we ever ship log4j".
   *
   * Cascades to `scan` and `scan_component`. Deliberately does NOT touch
   * `component`: those rows are shared across the whole estate, and the FK from
   * `scan_component` is ON DELETE RESTRICT so an accidental cascade there would
   * fail loudly rather than delete another project's package identities.
   */
  async remove(id: string, actor: Actor): Promise<{ scansDeleted: number }> {
    const existing = await this.requireInstance(id);
    // Projects are platform-wide, so deleting one deletes it in every environment.
    const all = await this.deps.db
      .select({ scanCount: projectInstance.scanCount })
      .from(projectInstance)
      .where(eq(projectInstance.projectId, existing.projectId));
    const scansDeleted = all.reduce((n, r) => n + r.scanCount, 0);

    await this.deps.audit.record({
      actor,
      action: "project.delete",
      targetType: "project",
      targetId: existing.projectId,
      metadata: {
        name: existing.name,
        status: existing.status,
        environments: all.length,
        scanCount: scansDeleted,
        attributes: existing.attributes,
      },
    });

    await this.deps.db.transaction(async (tx) => {
      await tx.delete(projectInstance).where(eq(projectInstance.projectId, existing.projectId));
      // Its grants, group memberships and accepted risks go with it.
      await dropProjectIfEmpty(tx, existing.projectId);
    });
    return { scansDeleted };
  }

  // -------------------------------------------------------------------------
  // Pending-confirmation resolution
  // -------------------------------------------------------------------------

  /** Confirm: this auto-created record is a real project. Fills attributes and activates. */
  async confirm(id: string, input: ConfirmProjectRequest, actor: Actor): Promise<ProjectInstanceDetail> {
    const existing = await this.requirePending(id);
    const { definitions, plain, assignments } = await this.prepare(input.attributes);
    assertRequiredPresent(definitions, finalView(existing.attributes ?? {}, plain, assignments));

    const patch: Partial<typeof projectInstance.$inferInsert> = {
      status: "active",
      attributes: mergeAttributes(existing.attributes ?? {}, plain),
      updatedAt: new Date(),
    };
    const renamed = input.name !== undefined && input.name !== existing.name;
    if (renamed) patch.name = input.name!;

    try {
      await this.deps.db.transaction(async (tx) => {
        if (renamed) {
          // The name decides the project. One another project already has means this is that
          // service: merging into it is how its scans move over, not a rename.
          if (await otherProjectNamed(tx, input.name!, existing.projectId)) throw nameTaken(input.name!);
          await renameProject(tx, existing.projectId, input.name!);
          delete patch.name;
        }
        // Confirming confirms the project, in every environment.
        await tx.update(projectInstance).set(patch).where(eq(projectInstance.projectId, existing.projectId));
        if (patch.attributes !== undefined && !sameAttributes(existing.attributes ?? {}, patch.attributes)) {
          await tx.update(project).set({ attributesUpdatedAt: new Date() }).where(eq(project.id, existing.projectId));
        }
        await this.deps.teams.assign(id, assignments, tx);
        await this.deps.teams.refresh([id], tx);
      });
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`A project named "${input.name}" already exists.`);
      }
      throw err;
    }

    await this.deps.audit.record({
      actor,
      action: "project_instance.confirm",
      targetType: "project_instance",
      targetId: id,
      metadata: { name: patch.name ?? existing.name, previousName: existing.name },
    });

    return this.deps.projects.getById(id, UNRESTRICTED_READ);
  }

  /**
   * Merge a pending project into an existing one.
   *
   * `always: false` moves the scans and deletes the pending record. A future
   * build under the same unmatched name creates a new pending project.
   *
   * `always: true` additionally records an alias, so ingest redirects that
   * `app_name` automatically from then on. That is the difference between
   * fixing this occurrence and fixing the cause - a CI job whose name will keep
   * arriving every single build wants the alias.
   *
   * The whole thing runs in one transaction. A half-applied merge would leave
   * scans pointing at a deleted project, or a project whose
   * `latest_scan_id` is someone else's scan.
   */
  async merge(id: string, input: { targetInstanceId: string; always: boolean }, actor: Actor): Promise<Omit<MergeProjectResponse, "targetProjectId">> {
    const source = await this.requirePending(id);

    const [target] = await this.deps.db
      .select()
      .from(projectInstance)
      .where(eq(projectInstance.id, input.targetInstanceId))
      .limit(1);
    if (!target) throw new NotFoundError("Target project");

    if (target.projectId === source.projectId) {
      throw new BadRequestError("A project cannot be merged into itself.");
    }
    if (target.status === "pending_confirmation") {
      throw new BadRequestError(
        `"${target.name}" is itself awaiting confirmation. Confirm it first, then merge into it.`,
      );
    }

    /*
      Projects are platform-wide, so a merge is too: in every environment, the source's scans
      move to the target there, and the source project is removed everywhere. The whole thing
      runs in one transaction - a half-applied merge would leave scans pointing at a deleted
      project, or a project whose latest_scan_id is someone else's scan.
    */
    const result = await this.deps.db.transaction(async (tx) => {
      // The target is in every environment the source is (both are everywhere; this repairs
      // one that is not, rather than dropping scans on the floor).
      await ensureEverywhere(tx, target.projectId, { name: target.name, status: target.status });

      // scan_component.instance_id is denormalised from scan for the global-search index, so
      // it has to move in step or package search would keep naming a project that is gone.
      const moved = await tx.execute(sql`
        WITH pairs AS (
          SELECT s.id AS from_id, t.id AS to_id
            FROM project_instance s
            JOIN project_instance t ON t.environment_id = s.environment_id AND t.project_id = ${target.projectId}::uuid
           WHERE s.project_id = ${source.projectId}::uuid
        )
        UPDATE scan SET instance_id = pairs.to_id FROM pairs WHERE scan.instance_id = pairs.from_id
      `);
      await tx.execute(sql`
        WITH pairs AS (
          SELECT s.id AS from_id, t.id AS to_id
            FROM project_instance s
            JOIN project_instance t ON t.environment_id = s.environment_id AND t.project_id = ${target.projectId}::uuid
           WHERE s.project_id = ${source.projectId}::uuid
        )
        UPDATE scan_component SET instance_id = pairs.to_id FROM pairs WHERE scan_component.instance_id = pairs.from_id
      `);

      // Full recompute rather than an increment: the merged scans may interleave with the
      // target's own history, so the newest scan - the current state - can come from either side.
      await tx.execute(sql`
        UPDATE project_instance a SET
          scan_count = (SELECT count(*) FROM scan s WHERE s.instance_id = a.id),
          last_scan_at = (SELECT max(s.created_at) FROM scan s WHERE s.instance_id = a.id),
          latest_scan_id = (
            SELECT s.id FROM scan s WHERE s.instance_id = a.id
            ORDER BY s.created_at DESC, s.id DESC LIMIT 1
          ),
          updated_at = now()
        WHERE a.project_id = ${target.projectId}::uuid
      `);

      // Safe only because the scans were reassigned above: scan.instance_id is ON DELETE
      // CASCADE, so deleting first would destroy the history this operation exists to keep.
      await tx.delete(projectInstance).where(eq(projectInstance.projectId, source.projectId));
      await dropProjectIfEmpty(tx, source.projectId, target.projectId);

      let aliasCreated: string | null = null;
      if (input.always) {
        // In every environment, so a pipeline still sending the old name lands on the target
        // wherever it uploads.
        const taken = await tx.execute<Row<{ n: number }>>(sql`
          SELECT count(*)::int AS n FROM project_alias a
            JOIN project_instance i ON i.id = a.instance_id
           WHERE lower(a.alias_name) = lower(${source.name}) AND i.project_id <> ${target.projectId}::uuid
        `);
        if (Number(rowsOf(taken)[0]?.n ?? 0) > 0) {
          throw new ConflictError(
            `An alias for "${source.name}" already exists and points somewhere else. ` +
              "Remove it first, or merge without creating a permanent alias.",
          );
        }
        await tx.execute(sql`
          INSERT INTO project_alias (environment_id, alias_name, instance_id, created_by_user_id)
          SELECT i.environment_id, ${source.name}, i.id, ${actor.id}::uuid
            FROM project_instance i WHERE i.project_id = ${target.projectId}::uuid
          ON CONFLICT DO NOTHING
        `);
        aliasCreated = source.name;
      }

      await this.deps.audit.record(
        {
          actor,
          action: input.always ? "project.merge_always" : "project.merge_once",
          targetType: "project",
          targetId: target.projectId,
          metadata: {
            sourceProjectId: source.projectId,
            sourceName: source.name,
            targetName: target.name,
            scansMoved: moved.rowCount ?? 0,
            aliasCreated,
          },
        },
        tx,
      );

      return { scansMoved: moved.rowCount ?? 0, aliasCreated };
    });

    return result;
  }

  // -------------------------------------------------------------------------
  // Aliases
  // -------------------------------------------------------------------------

  /** Adds an alias to the project, in every environment: aliases are platform-wide. */
  async addAlias(instanceId: string, aliasName: string, actor: Actor): Promise<void> {
    const app = await this.requireInstance(instanceId);

    // An alias that shadows a real project name is unreachable: ingest matches names before
    // aliases, so the scan would never get here. Names are platform-wide, so any project counts.
    const [clash] = await this.deps.db
      .select({ id: project.id, name: project.name })
      .from(project)
      .where(sql`lower(${project.name}) = lower(${aliasName})`)
      .limit(1);
    if (clash) {
      throw new ConflictError(
        `"${clash.name}" is already a project name. Ingest matches names before aliases, so this alias would never be used.`,
      );
    }

    await this.deps.db.transaction(async (tx) => {
      const taken = await tx.execute<Row<{ n: number }>>(sql`
        SELECT count(*)::int AS n FROM project_alias WHERE lower(alias_name) = lower(${aliasName})
      `);
      if (Number(rowsOf(taken)[0]?.n ?? 0) > 0) {
        throw new ConflictError(`An alias named "${aliasName}" already exists.`);
      }
      await tx.execute(sql`
        INSERT INTO project_alias (environment_id, alias_name, instance_id, created_by_user_id)
        SELECT i.environment_id, ${aliasName}, i.id, ${actor.id}::uuid
          FROM project_instance i WHERE i.project_id = ${app.projectId}::uuid
      `);
    });

    await this.deps.audit.record({
      actor,
      action: "project.alias_add",
      targetType: "project",
      targetId: app.projectId,
      metadata: { name: app.name, aliasName },
    });
  }

  /** Removes an alias from the project, in every environment. */
  async removeAlias(instanceId: string, aliasName: string, actor: Actor): Promise<void> {
    const app = await this.requireInstance(instanceId);
    const deleted = await this.deps.db.execute(sql`
      DELETE FROM project_alias a
       USING project_instance i
       WHERE i.id = a.instance_id AND i.project_id = ${app.projectId}::uuid
         AND lower(a.alias_name) = lower(${aliasName})
    `);

    if ((deleted.rowCount ?? 0) === 0) throw new NotFoundError("Alias");

    await this.deps.audit.record({
      actor,
      action: "project.alias_remove",
      targetType: "project",
      targetId: app.projectId,
      metadata: { name: app.name, aliasName },
    });
  }

  // -------------------------------------------------------------------------

  /**
   * Validates an attribute patch and splits it: plain attributes to store as they are, and squad
   * and tribe names turned into the assignments their attributes are rebuilt from.
   */
  private async prepare(attributes: Attributes): Promise<{
    definitions: AttributeDefinitionRow[];
    plain: Attributes;
    assignments: TeamAssignments;
  }> {
    const definitions = await this.deps.db
      .select()
      .from(attributeDefinition)
      .where(eq(attributeDefinition.isActive, true))
      .orderBy(asc(attributeDefinition.sortOrder));
    const validated = validateAttributes(definitions, attributes);
    const { plain, assignments } = await this.deps.teams.resolve(definitions, validated);
    return { definitions, plain, assignments };
  }

  private async requireInstance(id: string) {
    const [row] = await this.deps.db.select().from(projectInstance).where(eq(projectInstance.id, id)).limit(1);
    if (!row) throw new NotFoundError("Project");
    return row;
  }

  private async requirePending(id: string) {
    const row = await this.requireInstance(id);
    if (row.status !== "pending_confirmation") {
      throw new BadRequestError(
        `"${row.name}" is not awaiting confirmation (status: ${row.status}).`,
      );
    }
    return row;
  }
}

/** Registering a name that is already a project. */
function nameTakenOnCreate(name: string): ConflictError {
  return new ConflictError(`A project named "${name}" already exists. Names are matched case-insensitively.`);
}

/** A rename onto a name another project uses: joining the two is what merge is for. */
function nameTaken(name: string): ConflictError {
  return new ConflictError(`A project named "${name}" already exists. Merge into it instead of renaming.`);
}

/**
 * What the project's attributes will read after a save, for the required-attribute check.
 *
 * Squad and tribe come from the assignments the save will make, since their stored value is
 * rewritten from those; a kind the save did not mention keeps the value it has now.
 */
function finalView(
  existing: Attributes,
  plain: Attributes,
  assignments: TeamAssignments,
): Attributes {
  const view = mergeAttributes(existing, plain);
  for (const kind of ["squad", "tribe"] as const) {
    const ids = assignments[kind];
    if (ids === undefined) continue;
    if (ids.length > 0) view[TEAM_ATTRIBUTE_KEY[kind]] = ids.join(",");
    else delete view[TEAM_ATTRIBUTE_KEY[kind]];
  }
  return view;
}
