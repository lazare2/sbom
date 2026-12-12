import { eq, sql } from "drizzle-orm";
import type {
  ProjectGroupDetail,
  CreateGroupRequest,
  SetGroupMembersRequest,
  UpdateGroupRequest,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { UNRESTRICTED_READ, type ReadScope } from "../environments/environment.service.js";
import { projectGroup, projectGroupMember } from "../../db/schema.js";
import {
  BadRequestError,
  ConflictError,
  isPgError,
  NotFoundError,
  PG_UNIQUE_VIOLATION,
} from "../../lib/errors.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import type { GroupsService } from "./groups.service.js";

/**
 * Admin writes for project groups.
 *
 * Separate from `GroupsService` for the same reason the projects module splits its two:
 * reads are open to every authenticated user, writes are admin-only and audited. Keeping them
 * in one class would make it a per-method decision to record an audit entry, and the entry
 * that gets forgotten is always the one someone later needs.
 *
 * Membership is set here and nowhere else - ingest never touches these tables. See the note
 * on `projectGroupMember` in the schema for why a pipeline is not allowed to declare its
 * own groups.
 */
export class GroupsAdminService {
  constructor(
    private readonly deps: { db: Database; audit: AuditService; groups: GroupsService },
  ) {}

  async create(
    input: CreateGroupRequest,
    actor: Actor,
    _scope: ReadScope,
  ): Promise<ProjectGroupDetail> {
    const projectIds = input.projectIds ?? [];
    // Verified before the insert so a bad id fails the whole request rather than leaving a
    // created group with silently missing members.
    if (projectIds.length > 0) await this.assertProjectsExist(projectIds);

    const created = await this.deps.db.transaction(async (tx) => {
      let group;
      try {
        [group] = await tx
          .insert(projectGroup)
          .values({
            name: input.name,
            description: input.description ?? null,
          })
          .returning();
      } catch (err) {
        if (isPgError(err, PG_UNIQUE_VIOLATION)) {
          throw new ConflictError(`A group named "${input.name}" already exists.`);
        }
        throw err;
      }
      if (!group) throw new Error("insert returned no row");

      if (projectIds.length > 0) {
        await tx
          .insert(projectGroupMember)
          .values(projectIds.map((id) => ({ groupId: group!.id, projectId: id })))
          // Duplicates within one request are a client mistake, not a conflict worth a 409.
          .onConflictDoNothing();
      }

      await this.deps.audit.record(
        {
          actor,
          action: "group.create",
          targetType: "project_group",
          targetId: group.id,
          metadata: { name: group.name, memberCount: projectIds.length },
        },
        tx,
      );

      return group;
    });

    // Behind requireAdmin, so every estate is already readable by this caller.
    return this.deps.groups.getById(created.id, UNRESTRICTED_READ);
  }

  async update(
    id: string,
    input: UpdateGroupRequest,
    actor: Actor,
  ): Promise<ProjectGroupDetail> {
    const existing = await this.require(id);

    const patch: Record<string, unknown> = { updatedAt: new Date() };
    if (input.name !== undefined) patch.name = input.name;
    // Null clears the description, undefined leaves it. Collapsing the two would make it
    // impossible to remove a description once set.
    if (input.description !== undefined) patch.description = input.description || null;

    try {
      await this.deps.db.update(projectGroup).set(patch).where(eq(projectGroup.id, id));
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`A group named "${input.name}" already exists.`);
      }
      throw err;
    }

    await this.deps.audit.record({
      actor,
      action: "group.update",
      targetType: "project_group",
      targetId: id,
      metadata: { from: { name: existing.name }, to: { name: input.name ?? existing.name } },
    });

    return this.deps.groups.getById(id, UNRESTRICTED_READ);
  }

  /**
   * Replaces the whole membership.
   *
   * The request carries the complete set rather than add/remove deltas, because the admin
   * screen edits a checklist and the whole set is what it knows. Deltas would also make two
   * admins editing at once apply their changes to a list the other had already altered.
   *
   * Delete-then-insert inside one transaction: a project present before and after keeps
   * its row's `created_at` only if it is not touched, so the delete is scoped to ids that are
   * actually leaving.
   */
  async setMembers(
    id: string,
    input: SetGroupMembersRequest,
    actor: Actor,
  ): Promise<ProjectGroupDetail> {
    await this.require(id);
    const wanted = [...new Set(input.projectIds)];
    if (wanted.length > 0) await this.assertProjectsExist(wanted);

    await this.deps.db.transaction(async (tx) => {
      const before = await tx
        .select({ projectId: projectGroupMember.projectId })
        .from(projectGroupMember)
        .where(eq(projectGroupMember.groupId, id));
      const had = new Set(before.map((r) => r.projectId));

      const added = wanted.filter((appId) => !had.has(appId));
      const removed = [...had].filter((appId) => !wanted.includes(appId));

      if (removed.length > 0) {
        await tx.execute(sql`
          DELETE FROM project_group_member
          WHERE group_id = ${id}::uuid AND project_id = ANY(${sql.param(removed)}::uuid[])
        `);
      }
      if (added.length > 0) {
        await tx
          .insert(projectGroupMember)
          .values(added.map((projectId) => ({ groupId: id, projectId })))
          .onConflictDoNothing();
      }

      /*
        Recorded even when nothing moved. "An admin opened this and saved it unchanged" is a
        real answer to "who last confirmed this membership", and suppressing the entry would
        make an unchanged save indistinguishable from one that never happened.
      */
      await this.deps.audit.record(
        {
          actor,
          action: "group.members_set",
          targetType: "project_group",
          targetId: id,
          metadata: { added: added.length, removed: removed.length, total: wanted.length },
        },
        tx,
      );

    });

    return this.deps.groups.getById(id, UNRESTRICTED_READ);
  }

  /**
   * Deletes the group. Never touches the projects in it.
   *
   * The membership rows go with it through `ON DELETE CASCADE`, which is the whole extent of
   * the damage: a group is a view over projects, not a container for them.
   */
  async remove(id: string, actor: Actor): Promise<{ deleted: true; memberCount: number }> {
    const existing = await this.require(id);

    const memberCount = await this.deps.db
      .select({ n: sql<number>`count(*)::int` })
      .from(projectGroupMember)
      .where(eq(projectGroupMember.groupId, id))
      .then((r) => r[0]?.n ?? 0);

    await this.deps.db.delete(projectGroup).where(eq(projectGroup.id, id));

    await this.deps.audit.record({
      actor,
      action: "group.delete",
      targetType: "project_group",
      targetId: id,
      metadata: { name: existing.name, memberCount },
    });

    return { deleted: true, memberCount };
  }

  private async require(id: string): Promise<{ id: string; name: string }> {
    const rows = await this.deps.db
      .select({ id: projectGroup.id, name: projectGroup.name })
      .from(projectGroup)
      .where(eq(projectGroup.id, id));
    const row = rows[0];
    if (!row) throw new NotFoundError("Group");
    return row;
  }

  /**
   * Rejects the whole request when any id is not a project.
   *
   * A foreign key would catch this too, but as a 500-shaped database error naming a
   * constraint. Naming the count of missing ids is what lets the UI say which selection was
   * stale - usually a project deleted while the dialog was open.
   */
  private async assertProjectsExist(ids: string[]): Promise<void> {
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      SELECT id FROM project WHERE id = ANY(${sql.param(ids)}::uuid[])
    `);
    const found = new Set(rowsOf(rows).map((r) => r.id));
    const missing = ids.filter((id) => !found.has(id));
    if (missing.length > 0) {
      throw new BadRequestError(
        `${missing.length} of ${ids.length} selected projects no longer exist.`,
        { missing },
      );
    }
  }
}
