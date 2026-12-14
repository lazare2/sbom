import { eq, sql } from "drizzle-orm";
import type {
  CreateSquad,
  SetSquadAccess,
  SquadDetail,
  SquadGrant,
  SquadMember,
  SquadSettings,
  SquadSummary,
  TeamRef,
  UpdateSquad,
  SquadDirectoryLink,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { squad } from "../../db/schema.js";
import {
  ConflictError,
  isPgError,
  NotFoundError,
  PG_UNIQUE_VIOLATION,
  ValidationError,
} from "../../lib/errors.js";
import { projectEnvironmentNames, toProjectRef, type ProjectRefRow } from "../projects/project-sql.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { SQUAD_PROJECTS } from "./reach.js";
import type { TeamAttributes } from "./team-attributes.js";

/**
 * Squads: who is on which team, and what each team is granted.
 *
 * Admin-only throughout, and every write audited, for the reason the access screens are: a
 * squad's membership is an access decision now, not an organisational note. Adding somebody to
 * a squad grants them every project it reaches, so "who added this person, and when" has to
 * be answerable from the trail.
 *
 * What a squad grant *means* for a request is decided in `ProjectAccessService` and
 * `EnvironmentService.accessFor`, not here. This service only keeps the rows.
 */
export class SquadsService {
  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      teams: TeamAttributes;
      settings: {
        getSquadSettings(): Promise<SquadSettings>;
        updateSquadSettings(next: SquadSettings): Promise<SquadSettings>;
      };
    },
  ) {}

  async list(): Promise<SquadSummary[]> {
    const rows = await this.deps.db.execute<Row<SquadRowQuery>>(sql`
      SELECT ${SUMMARY_COLUMNS}
        FROM squad s
       ORDER BY lower(s.name) ASC, s.id
    `);
    return rowsOf(rows).map(toSummary);
  }

  async get(id: string): Promise<SquadDetail> {
    const rows = await this.deps.db.execute<Row<SquadRowQuery>>(sql`
      SELECT ${SUMMARY_COLUMNS} FROM squad s WHERE s.id = ${id}::uuid
    `);
    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("Squad");

    // The sync's matching: by directory id, else by an email whose account no other directory person holds.
    const matches = sql`(u.directory_id = d.directory_id OR (d.email IS NOT NULL AND lower(u.email) = lower(d.email) AND u.directory_id IS NULL))`;
    const [members, groups, projects, directoryOnly] = await Promise.all([
      this.deps.db.execute<
        Row<{
          id: string;
          email: string;
          first_name: string | null;
          last_name: string | null;
          role: "admin" | "user";
          is_active: boolean;
          is_lead: boolean;
          source: "directory" | "manual";
          last_login_at: string | Date | null;
        }>
      >(sql`
        SELECT u.id, u.email, u.first_name, u.last_name, u.role, u.is_active, sm.is_lead, sm.source, u.last_login_at
          FROM squad_member sm JOIN "user" u ON u.id = sm.user_id
         WHERE sm.squad_id = ${id}::uuid
         ORDER BY lower(coalesce(u.last_name, '')), lower(coalesce(u.first_name, '')), lower(u.email)
      `),
      this.deps.db.execute<Row<GrantRow>>(sql`
        SELECT g.id, g.name
          FROM squad_group sg
          JOIN project_group g ON g.id = sg.group_id
         WHERE sg.squad_id = ${id}::uuid
         ORDER BY lower(g.name)
      `),
      this.deps.db.execute<Row<ProjectRefRow>>(sql`
        SELECT p.id, p.name, ${projectEnvironmentNames("p")} AS environment_names
          FROM squad_project sp
          JOIN project p ON p.id = sp.project_id
         WHERE sp.squad_id = ${id}::uuid
         ORDER BY lower(p.name)
      `),
      // In the linked group as last read, enabled, and not on the squad: no account yet, or one
      // the next sync will add.
      this.deps.db.execute<
        Row<{
          directory_id: string;
          email: string | null;
          name: string | null;
          login: string | null;
          has_account: boolean;
          address_taken: boolean;
        }>
      >(sql`
        SELECT d.directory_id, d.email, d.name, d.login,
               EXISTS (SELECT 1 FROM "user" u WHERE ${matches}) AS has_account,
               EXISTS (SELECT 1 FROM "user" u
                        WHERE d.email IS NOT NULL AND lower(u.email) = lower(d.email)
                          AND u.directory_id IS NOT NULL AND u.directory_id <> d.directory_id) AS address_taken
          FROM squad_directory_member d
         WHERE d.squad_id = ${id}::uuid AND d.enabled
           AND NOT EXISTS (
             SELECT 1 FROM squad_member sm JOIN "user" u ON u.id = sm.user_id
              WHERE sm.squad_id = d.squad_id AND ${matches})
         ORDER BY lower(coalesce(d.name, d.email, d.login, ''))
      `),
    ]);

    return {
      ...toSummary(row),
      members: rowsOf(members).map(
        (m): SquadMember => ({
          id: m.id,
          email: m.email,
          firstName: m.first_name,
          lastName: m.last_name,
          role: m.role,
          isActive: m.is_active,
          isLead: m.is_lead === true,
          source: m.source === "directory" ? "directory" : "manual",
          lastLoginAt: toIso(m.last_login_at),
        }),
      ),
      directoryOnly: rowsOf(directoryOnly).map((d) => ({
        directoryId: d.directory_id,
        email: d.email,
        name: d.name,
        login: d.login,
        reason: d.has_account ? "pending" : d.address_taken ? "address_taken" : "no_account",
      })),
      groups: rowsOf(groups).map(toGrant),
      projects: rowsOf(projects).map(toProjectRef),
    };
  }

  async create(input: CreateSquad, actor: Actor): Promise<SquadDetail> {
    const tribeIds = input.tribeIds ?? [];
    await this.assertTribeRule(tribeIds);
    await this.assertKnown("tribe", tribeIds);

    let created;
    try {
      created = await this.deps.db.transaction(async (tx) => {
        const [row] = await tx
          .insert(squad)
          .values({
            name: input.name,
            email: input.email ?? null,
            description: input.description ?? null,
          })
          .returning();
        if (!row) throw new Error("insert returned no row");
        for (const tribeId of tribeIds) {
          await tx.execute(sql`
            INSERT INTO squad_tribe (squad_id, tribe_id) VALUES (${row.id}::uuid, ${tribeId}::uuid)
            ON CONFLICT DO NOTHING
          `);
        }
        return row;
      });
    } catch (err) {
      // The case-insensitive index is the authority, so two admins racing get one squad and
      // one readable 409 rather than a 500.
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`A squad named "${input.name}" already exists.`);
      }
      throw err;
    }
    await this.deps.audit.record({
      actor,
      action: "squad.create",
      targetType: "squad",
      targetId: created.id,
      metadata: { name: created.name, email: created.email, tribeIds },
    });

    return this.get(created.id);
  }

  async update(id: string, input: UpdateSquad, actor: Actor): Promise<SquadDetail> {
    const existing = await this.require(id);
    const tribesBefore = (await this.tribesOf(id)).map((t) => t.id);
    if (input.tribeIds !== undefined) {
      await this.assertTribeRule(input.tribeIds);
      await this.assertKnown("tribe", input.tribeIds);
    }

    const patch: Partial<typeof squad.$inferInsert> = { updatedAt: new Date() };
    if (input.name !== undefined) patch.name = input.name;
    // Null clears; undefined leaves alone. The schema already folded blank to null.
    if (input.email !== undefined) patch.email = input.email;
    if (input.description !== undefined) patch.description = input.description;

    let updated;
    try {
      updated = await this.deps.db.transaction(async (tx) => {
        const [row] = await tx.update(squad).set(patch).where(eq(squad.id, id)).returning();
        if (!row) throw new NotFoundError("Squad");
        if (input.tribeIds !== undefined) {
          await tx.execute(sql`
            DELETE FROM squad_tribe
             WHERE squad_id = ${id}::uuid
               AND NOT (tribe_id = ANY(${sql.param(input.tribeIds)}::uuid[]))
          `);
          for (const tribeId of input.tribeIds) {
            await tx.execute(sql`
              INSERT INTO squad_tribe (squad_id, tribe_id) VALUES (${id}::uuid, ${tribeId}::uuid)
              ON CONFLICT DO NOTHING
            `);
          }
        }
        return row;
      });
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`A squad named "${input.name}" already exists.`);
      }
      throw err;
    }

    // A rename changes the name every assigned project's "squad" attribute shows.
    if (updated.name !== existing.name) {
      await this.deps.teams.refresh(await this.deps.teams.projectsOf("squad", id));
    }

    await this.deps.audit.record({
      actor,
      action: "squad.update",
      targetType: "squad",
      targetId: id,
      metadata: {
        from: { name: existing.name, email: existing.email, tribeIds: tribesBefore },
        to: {
          name: updated.name,
          email: updated.email,
          tribeIds: input.tribeIds ?? tribesBefore,
        },
      },
    });

    return this.get(id);
  }

  /**
   * Deletes the squad. Members keep their accounts and their own grants; they lose only what
   * the squad gave them, at once.
   */
  async remove(id: string, actor: Actor): Promise<{ members: number }> {
    const existing = await this.get(id);

    await this.deps.audit.record({
      actor,
      action: "squad.delete",
      targetType: "squad",
      targetId: id,
      // The member list is the part that is gone for good, so it is what the trail keeps.
      metadata: {
        name: existing.name,
        memberIds: existing.members.map((m) => m.id),
        groupIds: existing.groups.map((g) => g.id),
        projectIds: existing.projects.map((p) => p.id),
      },
    });

    const assigned = await this.deps.teams.projectsOf("squad", id);
    await this.deps.db.delete(squad).where(eq(squad.id, id));
    // The cascade removed the assignments; the attributes that named this squad follow.
    await this.deps.teams.refresh(assigned);
    return { members: existing.members.length };
  }

  /**
   * Replaces the member list with exactly this set.
   *
   * Every id must name an account. Silently dropping an unknown one would bring the checklist
   * back with a person missing and nothing to say why -- which reads as the save having failed.
   */
  async setMembers(id: string, userIds: string[], actor: Actor): Promise<SquadDetail> {
    await this.require(id);
    await this.assertKnown("user", userIds);
    const before = await this.memberIds(id);
    await this.assertKeepsDirectoryMembers(before.filter((u) => !userIds.includes(u)).map((userId) => ({ squadId: id, userId })));

    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`
        DELETE FROM squad_member
         WHERE squad_id = ${id}::uuid
           AND NOT (user_id = ANY(${sql.param(userIds)}::uuid[]))
      `);
      for (const userId of userIds) {
        await tx.execute(sql`
          INSERT INTO squad_member (squad_id, user_id) VALUES (${id}::uuid, ${userId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });

    await this.deps.audit.record({
      actor,
      action: "squad.members_set",
      targetType: "squad",
      targetId: id,
      metadata: {
        added: userIds.filter((u) => !before.includes(u)),
        removed: before.filter((u) => !userIds.includes(u)),
        count: { from: before.length, to: userIds.length },
      },
    });

    return this.get(id);
  }

  /**
   * Marks a member as team lead of this squad, or not. Only an existing member: leading a squad
   * one is not on would mean nothing, and silently adding them would be a second decision.
   */
  async setLead(id: string, userId: string, isLead: boolean, actor: Actor): Promise<SquadDetail> {
    await this.require(id);
    const result = await this.deps.db.execute<Row<{ was: boolean }>>(sql`
      UPDATE squad_member sm SET is_lead = ${isLead}
        FROM (SELECT is_lead AS was FROM squad_member
               WHERE squad_id = ${id}::uuid AND user_id = ${userId}::uuid FOR UPDATE) old
       WHERE sm.squad_id = ${id}::uuid AND sm.user_id = ${userId}::uuid
      RETURNING old.was
    `);
    const row = rowsOf(result)[0];
    if (!row) throw new NotFoundError("Squad member");
    if (row.was !== isLead) {
      await this.deps.audit.record({
        actor,
        action: "squad.lead_set",
        targetType: "squad",
        targetId: id,
        metadata: { userId, isLead: { from: row.was, to: isLead } },
      });
    }
    return this.get(id);
  }

  /** Replaces what the squad is granted with exactly this set. Same rules as members. */
  async setAccess(id: string, input: SetSquadAccess, actor: Actor): Promise<SquadDetail> {
    const existing = await this.get(id);
    await this.assertKnown("project_group", input.groupIds);
    await this.assertKnown("project", input.projectIds);

    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`DELETE FROM squad_group WHERE squad_id = ${id}::uuid`);
      for (const groupId of input.groupIds) {
        await tx.execute(sql`
          INSERT INTO squad_group (squad_id, group_id) VALUES (${id}::uuid, ${groupId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
      await tx.execute(sql`DELETE FROM squad_project WHERE squad_id = ${id}::uuid`);
      for (const projectId of input.projectIds) {
        await tx.execute(sql`
          INSERT INTO squad_project (squad_id, project_id)
          VALUES (${id}::uuid, ${projectId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });

    // Direct grants are what a project's "squad" attribute lists, so every instance of a
    // project that gained or lost one is rewritten.
    await this.deps.teams.refresh(
      await this.deps.teams.projectsOfProjects([
        ...existing.projects.map((p) => p.id),
        ...input.projectIds,
      ]),
    );

    const after = await this.get(id);
    await this.deps.audit.record({
      actor,
      action: "squad.access_set",
      targetType: "squad",
      targetId: id,
      // Ids, not names -- a group can be renamed and the trail must still say which one.
      metadata: {
        groupIds: { from: existing.groups.map((g) => g.id), to: input.groupIds },
        projectIds: {
          from: existing.projects.map((p) => p.id),
          to: input.projectIds,
        },
        reachable: {
          from: existing.reachableProjectCount,
          to: after.reachableProjectCount,
        },
      },
    });

    return after;
  }

  /** The squads one account is on. */
  async forUser(userId: string): Promise<Array<{ id: string; name: string; isLead: boolean }>> {
    const rows = await this.deps.db.execute<Row<{ id: string; name: string; is_lead: boolean }>>(sql`
      SELECT s.id, s.name, sm.is_lead FROM squad_member sm JOIN squad s ON s.id = sm.squad_id
       WHERE sm.user_id = ${userId}::uuid
       ORDER BY lower(s.name)
    `);
    return rowsOf(rows).map((r) => ({ id: r.id, name: r.name, isLead: r.is_lead === true }));
  }

  /** Sets one account's memberships from the account's side, as one decision. */
  async setForUser(userId: string, squadIds: string[], actor: Actor): Promise<void> {
    await this.assertKnown("squad", squadIds);
    const before = (await this.forUser(userId)).map((s) => s.id);
    await this.assertKeepsDirectoryMembers(before.filter((s) => !squadIds.includes(s)).map((squadId) => ({ squadId, userId })));

    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`
        DELETE FROM squad_member
         WHERE user_id = ${userId}::uuid
           AND NOT (squad_id = ANY(${sql.param(squadIds)}::uuid[]))
      `);
      for (const squadId of squadIds) {
        await tx.execute(sql`
          INSERT INTO squad_member (squad_id, user_id) VALUES (${squadId}::uuid, ${userId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });

    await this.deps.audit.record({
      actor,
      action: "user.squads_set",
      targetType: "user",
      targetId: userId,
      metadata: {
        added: squadIds.filter((s) => !before.includes(s)),
        removed: before.filter((s) => !squadIds.includes(s)),
      },
    });
  }

  async getSettings(): Promise<SquadSettings> {
    return this.deps.settings.getSquadSettings();
  }

  async updateSettings(next: SquadSettings, actor: Actor): Promise<SquadSettings> {
    const before = await this.deps.settings.getSquadSettings();
    const saved = await this.deps.settings.updateSquadSettings(next);
    await this.deps.audit.record({
      actor,
      action: "squad.settings_update",
      targetType: "setting",
      targetId: null,
      metadata: { from: before, to: saved },
    });
    return saved;
  }

  // -------------------------------------------------------------------------

  /**
   * Refuses a squad with no tribe while an administrator requires one. Checked on create, and
   * on any save that changes the squad's tribes; squads that predate the rule are left alone
   * until somebody edits their tribes.
   */
  private async assertTribeRule(tribeIds: readonly string[]): Promise<void> {
    if (tribeIds.length > 0) return;
    if (!(await this.deps.settings.getSquadSettings()).requireTribe) return;
    throw new ValidationError("Every squad must belong to a tribe", {
      tribeIds: ["Choose at least one tribe. This is required under Admin → People & access → Squads."],
    });
  }

  private async tribesOf(id: string): Promise<TeamRef[]> {
    const rows = await this.deps.db.execute<Row<{ id: string; name: string }>>(sql`
      SELECT t.id, t.name FROM squad_tribe st JOIN tribe t ON t.id = st.tribe_id
       WHERE st.squad_id = ${id}::uuid
       ORDER BY lower(t.name)
    `);
    return rowsOf(rows);
  }

  /**
   * Refuses to remove by hand somebody who is on a linked squad through its directory group: the
   * next sync would put them back, and nobody would know why the change vanished. People added
   * by hand, also to a linked squad, can be removed freely.
   */
  private async assertKeepsDirectoryMembers(removals: ReadonlyArray<{ squadId: string; userId: string }>): Promise<void> {
    if (removals.length === 0) return;
    const rows = await this.deps.db.execute<Row<{ name: string; group_name: string; email: string }>>(sql`
      SELECT s.name, l.group_name, u.email
        FROM squad_member sm
        JOIN squad_directory_link l ON l.squad_id = sm.squad_id
        JOIN squad s ON s.id = sm.squad_id
        JOIN "user" u ON u.id = sm.user_id
       WHERE sm.source = 'directory'
         AND (sm.squad_id, sm.user_id) IN (
           SELECT * FROM unnest(${sql.param(removals.map((r) => r.squadId))}::uuid[], ${sql.param(removals.map((r) => r.userId))}::uuid[])
         )
       ORDER BY lower(s.name), lower(u.email)
    `);
    const blocked = rowsOf(rows);
    if (blocked.length > 0) {
      throw new ConflictError(
        blocked.map((r) => `${r.email} is on "${r.name}" through the directory group "${r.group_name}"`).join("; ") +
          ". Remove them from the group in the directory, or unlink the squad under Administration > Directory.",
      );
    }
  }

  private async require(id: string) {
    const [row] = await this.deps.db.select().from(squad).where(eq(squad.id, id)).limit(1);
    if (!row) throw new NotFoundError("Squad");
    return row;
  }

  private async memberIds(id: string): Promise<string[]> {
    const rows = await this.deps.db.execute<Row<{ user_id: string }>>(
      sql`SELECT user_id FROM squad_member WHERE squad_id = ${id}::uuid`,
    );
    return rowsOf(rows).map((r) => r.user_id);
  }

  /**
   * Refuses a list naming anything that does not exist, without saying which.
   *
   * Echoing back the unknown ids would confirm the existence of everything else by elimination,
   * which is the same reason the account-access routes only count.
   */
  private async assertKnown(
    table: "user" | "squad" | "tribe" | "project" | "project_group",
    ids: readonly string[],
  ): Promise<void> {
    if (ids.length === 0) return;
    const rows = await this.deps.db.execute<Row<{ n: number | string }>>(sql`
      SELECT count(*)::int AS n FROM ${sql.identifier(table)}
       WHERE id = ANY(${sql.param([...ids])}::uuid[])
    `);
    if (Number(rowsOf(rows)[0]?.n ?? 0) !== ids.length) {
      throw new NotFoundError(
        table === "user"
          ? "User"
          : table === "squad"
            ? "Squad"
            : table === "tribe"
              ? "Tribe"
              : table === "project"
              ? "Project"
              : "Group",
      );
    }
  }
}

// ---------------------------------------------------------------------------

/**
 * The summary columns, reachable count included.
 *
 * Reachable is counted rather than summed: a squad granted a group and, directly, a project
 * already in it reaches one project, not two. Projects assigned to the squad's tribes count too,
 * since every member sees them.
 */
const SUMMARY_COLUMNS = sql`
  s.id, s.name, s.email, s.description, s.created_at, s.updated_at,
  COALESCE((
    SELECT json_agg(json_build_object('id', t.id, 'name', t.name) ORDER BY lower(t.name))
      FROM squad_tribe st JOIN tribe t ON t.id = st.tribe_id
     WHERE st.squad_id = s.id
  ), '[]'::json) AS tribes,
  (SELECT count(*) FROM squad_member sm WHERE sm.squad_id = s.id)::int AS member_count,
  (SELECT count(*) FROM squad_group sg WHERE sg.squad_id = s.id)::int AS group_count,
  (SELECT count(*) FROM squad_project sp WHERE sp.squad_id = s.id)::int AS project_count,
  (
    SELECT count(DISTINCT x.project_id) FROM (
      SELECT sp.project_id FROM ${SQUAD_PROJECTS} sp WHERE sp.squad_id = s.id
      UNION
      SELECT gm.project_id
        FROM squad_group sg JOIN project_group_member gm ON gm.group_id = sg.group_id
       WHERE sg.squad_id = s.id
    ) x
  )::int AS reachable_project_count,
  (
    SELECT json_build_object('groupId', l.group_id, 'groupName', l.group_name, 'groupDn', l.group_dn,
                             'linkedAt', l.linked_at, 'origin', l.origin, 'status', l.status,
                             'statusSince', l.status_since)
      FROM squad_directory_link l WHERE l.squad_id = s.id
  ) AS directory_link`;

interface SquadRowQuery {
  id: string;
  name: string;
  email: string | null;
  description: string | null;
  tribes: TeamRef[] | null;
  created_at: Date | string;
  updated_at: Date | string;
  member_count: number | string;
  group_count: number | string;
  project_count: number | string;
  reachable_project_count: number | string;
  directory_link: SquadDirectoryLink | null;
}

interface GrantRow {
  id: string;
  name: string;
}

function toSummary(row: SquadRowQuery): SquadSummary {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    description: row.description,
    tribes: row.tribes ?? [],
    memberCount: Number(row.member_count),
    groupCount: Number(row.group_count),
    projectCount: Number(row.project_count),
    reachableProjectCount: Number(row.reachable_project_count),
    directoryLink: row.directory_link
      ? {
          ...row.directory_link,
          linkedAt: toIso(row.directory_link.linkedAt)!,
          statusSince: toIso(row.directory_link.statusSince ?? null),
        }
      : null,
    createdAt: toIso(row.created_at)!,
    updatedAt: toIso(row.updated_at)!,
  };
}

function toGrant(row: GrantRow): SquadGrant {
  return { id: row.id, name: row.name };
}
