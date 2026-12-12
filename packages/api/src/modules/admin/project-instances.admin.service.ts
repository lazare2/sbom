import { asc, eq, sql } from "drizzle-orm";
import type {
  ProjectInstanceDetail,
  Attributes,
  ConfirmProjectRequest,
  CreateProjectRequest,
  MergeProjectResponse,
  ProjectRef,
  UpdateProjectInstanceRequest,
  UpdateProjectRequest,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { UNRESTRICTED_READ, type ReadScope } from "../environments/environment.service.js";
import { projectInstance, projectAlias, attributeDefinition, project } from "../../db/schema.js";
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
import { assertRequiredPresent, mergeAttributes, validateAttributes } from "./attributes.js";
import type { Actor, AuditService } from "./audit.service.js";
import {
  dropProjectIfEmpty,
  ensureProject,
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
    scope: ReadScope,
  ): Promise<ProjectInstanceDetail> {
    const { definitions, plain, assignments } = await this.prepare(input.attributes);
    assertRequiredPresent(definitions, finalView({}, plain, assignments));
    const attributes = mergeAttributes({}, plain);

    let created;
    try {
      created = await this.deps.db.transaction(async (tx) => {
        const [row] = await tx
          .insert(projectInstance)
          .values({
            environmentId: scope.id,
            projectId: await ensureProject(tx, input.name),
            name: input.name,
            status: input.status,
            attributes,
            createdByUserId: actor.id,
            createdByLabel: actor.email,
          })
          .returning();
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
      metadata: { name: created.name, status: created.status, attributes, teams: assignments },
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
        await tx.update(projectInstance).set(patch).where(eq(projectInstance.id, id));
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

    await this.deps.audit.record({
      actor,
      action: "project_instance.delete",
      targetType: "project_instance",
      targetId: id,
      metadata: {
        name: existing.name,
        status: existing.status,
        scanCount: existing.scanCount,
        attributes: existing.attributes,
      },
    });

    await this.deps.db.transaction(async (tx) => {
      await tx.delete(projectInstance).where(eq(projectInstance.id, id));
      // The project goes too once no environment has it; its grants go with it.
      await dropProjectIfEmpty(tx, existing.projectId);
    });
    return { scansDeleted: existing.scanCount };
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
          /*
            The name decides the project. One already used in another environment means this is
            that service, so it joins that project; a new one renames this record's project.
            The same name in this environment is a duplicate, refused by the unique index below.
          */
          const joined = await otherProjectNamed(tx, input.name!, existing.projectId);
          if (joined) patch.projectId = joined;
          else await renameProject(tx, existing.projectId, input.name!);
        }
        await tx.update(projectInstance).set(patch).where(eq(projectInstance.id, id));
        if (patch.projectId) await dropProjectIfEmpty(tx, existing.projectId, patch.projectId);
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

    if (source.id === input.targetInstanceId) {
      throw new BadRequestError("A project cannot be merged into itself.");
    }

    const [target] = await this.deps.db
      .select()
      .from(projectInstance)
      .where(eq(projectInstance.id, input.targetInstanceId))
      .limit(1);
    if (!target) throw new NotFoundError("Target project");

    if (target.environmentId !== source.environmentId) {
      throw new BadRequestError("A project can only be merged into one in the same environment.");
    }
    if (target.status === "pending_confirmation") {
      throw new BadRequestError(
        `"${target.name}" is itself awaiting confirmation. Confirm it first, then merge into it.`,
      );
    }

    const result = await this.deps.db.transaction(async (tx) => {
      // Move the history. `scan_component.instance_id` is denormalised from
      // `scan` for the global-search index, so it has to move in step or
      // cross-project package search would keep attributing these packages
      // to a project that no longer exists.
      const moved = await tx.execute(sql`
        UPDATE scan SET instance_id = ${target.id}::uuid
        WHERE instance_id = ${source.id}::uuid
      `);
      await tx.execute(sql`
        UPDATE scan_component SET instance_id = ${target.id}::uuid
        WHERE instance_id = ${source.id}::uuid
      `);

      // Full recompute rather than an increment: the merged scans may interleave
      // with the target's own history, so the newest scan overall - and
      // therefore the current state - can come from either side.
      await tx.execute(sql`
        UPDATE project_instance a SET
          scan_count = (SELECT count(*) FROM scan s WHERE s.instance_id = a.id),
          last_scan_at = (SELECT max(s.created_at) FROM scan s WHERE s.instance_id = a.id),
          latest_scan_id = (
            SELECT s.id FROM scan s WHERE s.instance_id = a.id
            ORDER BY s.created_at DESC, s.id DESC LIMIT 1
          ),
          updated_at = now()
        WHERE a.id = ${target.id}::uuid
      `);

      let aliasCreated: string | null = null;
      if (input.always) {
        try {
          await tx
            .insert(projectAlias)
            .values({
              // The target's estate, not a passed-in one: an alias that resolved in a
              // different environment from the project it points at would send a
              // pipeline's build across the boundary.
              environmentId: target.environmentId,
              aliasName: source.name,
              instanceId: target.id,
              createdByUserId: actor.id,
            });
          aliasCreated = source.name;
        } catch (err) {
          if (isPgError(err, PG_UNIQUE_VIOLATION)) {
            throw new ConflictError(
              `An alias for "${source.name}" already exists and points somewhere else. ` +
                "Remove it first, or merge without creating a permanent alias.",
            );
          }
          throw err;
        }
      }

      // Safe only because the scans were reassigned above: `scan.instance_id`
      // is ON DELETE CASCADE, so deleting first would destroy the history this
      // operation exists to preserve.
      await tx.delete(projectInstance).where(eq(projectInstance.id, source.id));
      await dropProjectIfEmpty(tx, source.projectId, target.projectId);

      await this.deps.audit.record(
        {
          actor,
          action: input.always ? "project_instance.merge_always" : "project_instance.merge_once",
          targetType: "project_instance",
          targetId: target.id,
          metadata: {
            sourceInstanceId: source.id,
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

  async addAlias(instanceId: string, aliasName: string, actor: Actor): Promise<void> {
    const app = await this.requireInstance(instanceId);

    // An alias that shadows a real project name is unreachable: ingest
    // matches names before aliases, so the scan would never get here. Rejecting
    // is better than storing a rule that silently never fires.
    const [clash] = await this.deps.db
      .select({ id: projectInstance.id, name: projectInstance.name })
      .from(projectInstance)
      /*
        Scoped to the project's own estate. The same name in another environment is a
        different project entirely, and refusing the alias because of it would block a
        legitimate rename in test on the grounds that production has a service by that name.
      */
      .where(
        sql`lower(${projectInstance.name}) = lower(${aliasName}) AND ${projectInstance.environmentId} = ${app.environmentId}::uuid`,
      )
      .limit(1);
    if (clash) {
      throw new ConflictError(
        `"${clash.name}" is already a project name. Ingest matches names before aliases, so this alias would never be used.`,
      );
    }

    try {
      await this.deps.db.insert(projectAlias).values({
        environmentId: app.environmentId,
        aliasName,
        instanceId,
        createdByUserId: actor.id,
      });
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`An alias named "${aliasName}" already exists.`);
      }
      throw err;
    }

    await this.deps.audit.record({
      actor,
      action: "project_instance.alias_add",
      targetType: "project_instance",
      targetId: instanceId,
      metadata: { aliasName },
    });
  }

  async removeAlias(instanceId: string, aliasName: string, actor: Actor): Promise<void> {
    const deleted = await this.deps.db
      .delete(projectAlias)
      .where(
        sql`${projectAlias.instanceId} = ${instanceId}::uuid AND lower(${projectAlias.aliasName}) = lower(${aliasName})`,
      )
      .returning({ id: projectAlias.id });

    if (deleted.length === 0) throw new NotFoundError("Alias");

    await this.deps.audit.record({
      actor,
      action: "project_instance.alias_remove",
      targetType: "project_instance",
      targetId: instanceId,
      metadata: { aliasName },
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
