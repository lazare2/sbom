import { sql } from "drizzle-orm";
import {
  DEFAULT_ROLE_LABELS,
  ROLE_KEYS,
  ROLE_PERMISSIONS,
  type RoleKey,
  type RoleLabel,
  type RoleOverview,
  type SetUserRoles,
  type UpdateRoleLabels,
  type UserRoles,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { setting } from "../../db/schema.js";
import { NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import type { AdminUsersService } from "../admin/users.service.js";
import type { SquadsService } from "./squads.service.js";

const LABELS_KEY = "access.role_labels";

/**
 * The four roles: their names and descriptions (editable), and one person's roles as a whole.
 *
 * A role is not a column. Administrator is the account's role; Tribe manager and Squad lead are
 * marks on a tribe (tribe_manager) and on a squad membership (squad_member.is_lead); Member is
 * being on a squad. This service reads and writes those together, so the person panel saves
 * one decision rather than four requests that can half succeed.
 */
export class RolesService {
  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      adminUsers: AdminUsersService;
      squads: SquadsService;
    },
  ) {}

  async labels(): Promise<RoleLabel[]> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${LABELS_KEY}
    `);
    const stored = (rowsOf(rows)[0]?.value ?? {}) as Partial<Record<RoleKey, { name?: unknown; description?: unknown }>>;
    return ROLE_KEYS.map((key) => {
      const s = stored[key];
      return {
        key,
        name: typeof s?.name === "string" && s.name.trim() ? s.name : DEFAULT_ROLE_LABELS[key].name,
        description: typeof s?.description === "string" ? s.description : DEFAULT_ROLE_LABELS[key].description,
      };
    });
  }

  async overview(): Promise<RoleOverview[]> {
    const rows = await this.deps.db.execute<
      Row<{ admin: number | string; tribe_manager: number | string; squad_lead: number | string; member: number | string }>
    >(sql`
      SELECT
        (SELECT count(*) FROM "user" WHERE is_active AND role = 'admin')::int AS admin,
        (SELECT count(DISTINCT tm.user_id) FROM tribe_manager tm JOIN "user" u ON u.id = tm.user_id WHERE u.is_active)::int AS tribe_manager,
        (SELECT count(DISTINCT sm.user_id) FROM squad_member sm JOIN "user" u ON u.id = sm.user_id
          WHERE sm.is_lead AND u.is_active)::int AS squad_lead,
        (SELECT count(DISTINCT sm.user_id) FROM squad_member sm JOIN "user" u ON u.id = sm.user_id
          WHERE u.is_active)::int AS member
    `);
    const counts = rowsOf(rows)[0]!;
    return (await this.labels()).map((label) => ({
      ...label,
      permissions: ROLE_PERMISSIONS[label.key],
      holders: Number(counts[label.key]),
    }));
  }

  async setLabels(input: UpdateRoleLabels, actor: Actor): Promise<RoleOverview[]> {
    const before = await this.labels();
    const next = Object.fromEntries(before.map((l) => [l.key, { name: l.name, description: l.description }]));
    for (const r of input.roles) next[r.key] = { name: r.name, description: r.description };
    await this.deps.db
      .insert(setting)
      .values({ key: LABELS_KEY, value: next, updatedByUserId: actor.id, updatedByEmail: actor.email })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value: next, updatedAt: new Date(), updatedByUserId: actor.id, updatedByEmail: actor.email },
      });
    const changed = before.filter((l) => next[l.key]!.name !== l.name || next[l.key]!.description !== l.description);
    if (changed.length > 0) {
      await this.deps.audit.record({
        actor,
        action: "roles.labels_set",
        targetType: "setting",
        targetId: LABELS_KEY,
        metadata: Object.fromEntries(changed.map((l) => [l.key, { from: l.name, to: next[l.key]!.name }])),
      });
    }
    return this.overview();
  }

  async forUser(userId: string): Promise<UserRoles> {
    const user = await this.deps.adminUsers.getById(userId);
    const [squads, tribes] = await Promise.all([
      this.deps.db.execute<Row<{ id: string; name: string; is_lead: boolean; linked: boolean }>>(sql`
        SELECT s.id, s.name, sm.is_lead,
               EXISTS (SELECT 1 FROM squad_directory_link l WHERE l.squad_id = s.id) AS linked
          FROM squad_member sm JOIN squad s ON s.id = sm.squad_id
         WHERE sm.user_id = ${userId}::uuid
         ORDER BY lower(s.name)
      `),
      this.deps.db.execute<Row<{ id: string; name: string }>>(sql`
        SELECT t.id, t.name FROM tribe_manager tm JOIN tribe t ON t.id = tm.tribe_id
         WHERE tm.user_id = ${userId}::uuid
         ORDER BY lower(t.name)
      `),
    ]);
    return {
      userId,
      role: user.role,
      squads: rowsOf(squads).map((s) => ({ id: s.id, name: s.name, isLead: s.is_lead === true, directoryLinked: s.linked === true })),
      managedTribes: rowsOf(tribes),
    };
  }

  async setForUser(userId: string, input: SetUserRoles, actor: Actor): Promise<UserRoles> {
    const before = await this.forUser(userId);

    if (input.managedTribeIds.length > 0) {
      const rows = await this.deps.db.execute<Row<{ n: number | string }>>(sql`
        SELECT count(*)::int AS n FROM tribe WHERE id = ANY(${sql.param(input.managedTribeIds)}::uuid[])
      `);
      if (Number(rowsOf(rows)[0]?.n ?? 0) !== new Set(input.managedTribeIds).size) throw new NotFoundError("Tribe");
    }

    // The account's role first: it carries the checks (the last administrator, your own role).
    if (input.role !== before.role) {
      await this.deps.adminUsers.update(userId, { role: input.role }, actor);
    }

    // Memberships through the squads service: it refuses squads that take members from the directory.
    const squadIds = [...new Set(input.squads.map((s) => s.id))];
    const sameSquads =
      squadIds.length === before.squads.length && squadIds.every((id) => before.squads.some((s) => s.id === id));
    if (!sameSquads) await this.deps.squads.setForUser(userId, squadIds, actor);

    const leadIds = input.squads.filter((s) => s.isLead).map((s) => s.id);
    const tribeIds = [...new Set(input.managedTribeIds)];
    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`
        UPDATE squad_member SET is_lead = (squad_id = ANY(${sql.param(leadIds)}::uuid[]))
         WHERE user_id = ${userId}::uuid
      `);
      await tx.execute(sql`
        DELETE FROM tribe_manager
         WHERE user_id = ${userId}::uuid AND NOT (tribe_id = ANY(${sql.param(tribeIds)}::uuid[]))
      `);
      for (const tribeId of tribeIds) {
        await tx.execute(sql`
          INSERT INTO tribe_manager (tribe_id, user_id) VALUES (${tribeId}::uuid, ${userId}::uuid)
          ON CONFLICT DO NOTHING
        `);
      }
    });

    const after = await this.forUser(userId);
    const names = (list: Array<{ name: string }>) => list.map((x) => x.name);
    await this.deps.audit.record({
      actor,
      action: "user.roles_set",
      targetType: "user",
      targetId: userId,
      metadata: {
        role: { from: before.role, to: after.role },
        squadLeadOf: { from: names(before.squads.filter((s) => s.isLead)), to: names(after.squads.filter((s) => s.isLead)) },
        memberOf: { from: names(before.squads), to: names(after.squads) },
        tribeManagerOf: { from: names(before.managedTribes), to: names(after.managedTribes) },
      },
    });
    return after;
  }
}
