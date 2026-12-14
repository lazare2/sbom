import { sql } from "drizzle-orm";
import type {
  ApproveDirectoryGroup,
  DirectoryGroupCandidate,
  DirectoryRulePreview,
  SquadDirectoryLink,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { AppError, ConflictError, NotFoundError, isPgError, PG_UNIQUE_VIOLATION } from "../../lib/errors.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import { DirectoryError, type DirectoryConnector } from "./connector.js";
import type { DirectoryService } from "./directory.service.js";
import type { DirectorySyncService } from "./sync.service.js";

export interface SquadLinkRow extends SquadDirectoryLink {
  squadId: string;
  squadName: string;
  memberCount: number;
}

/** How many matching groups a rule preview lists. The count is always complete. */
const PREVIEW_LIMIT = 500;

/** A directory problem as an HTTP answer: 502 with the step that failed. */
function asHttp(error: unknown): never {
  if (error instanceof DirectoryError) {
    throw new AppError({ statusCode: 502, code: `directory_${error.code}`, message: error.message });
  }
  throw error;
}

/**
 * Which squad takes its members from which directory group, and the groups the squad-group rule
 * found that wait for an administrator.
 *
 * Linking checks the group exists in the directory now and keeps its name and DN for the screen;
 * the group's id is what is followed later. Linking an existing squad hands its members to the
 * group: the next sync keeps those in the group and removes the others, with the usual limits.
 * Unlinking keeps everybody, as hand-added members.
 */
export class DirectoryLinksService {
  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      directory: DirectoryService;
      sync: DirectorySyncService;
    },
  ) {}

  async list(): Promise<SquadLinkRow[]> {
    const rows = await this.deps.db.execute<
      Row<{
        squad_id: string;
        squad_name: string;
        member_count: number | string;
        group_id: string;
        group_name: string;
        group_dn: string;
        linked_at: string | Date;
        origin: "manual" | "rule";
        status: "ok" | "gone" | "unmatched";
        status_since: string | Date | null;
      }>
    >(sql`
      SELECT l.squad_id, s.name AS squad_name,
             (SELECT count(*) FROM squad_member sm WHERE sm.squad_id = s.id)::int AS member_count,
             l.group_id, l.group_name, l.group_dn, l.linked_at, l.origin, l.status, l.status_since
        FROM squad_directory_link l JOIN squad s ON s.id = l.squad_id
       ORDER BY lower(s.name)
    `);
    return rowsOf(rows).map((r) => ({
      squadId: r.squad_id,
      squadName: r.squad_name,
      memberCount: Number(r.member_count),
      groupId: r.group_id,
      groupName: r.group_name,
      groupDn: r.group_dn,
      linkedAt: toIso(r.linked_at)!,
      origin: r.origin ?? "manual",
      status: r.status ?? "ok",
      statusSince: toIso(r.status_since ?? null),
    }));
  }

  private async requireEnabled(): Promise<void> {
    if (!(await this.deps.directory.enabled())) {
      throw new AppError({
        statusCode: 409,
        code: "module_disabled",
        message: "Switch the directory on (Administration > Directory) before linking squads to its groups.",
      });
    }
  }

  private async connector(): Promise<DirectoryConnector> {
    try {
      return await this.deps.directory.connector();
    } catch (error) {
      return asHttp(error);
    }
  }

  async link(squadId: string, groupId: string, actor: Actor): Promise<SquadLinkRow> {
    await this.requireEnabled();
    const squad = rowsOf(
      await this.deps.db.execute<Row<{ name: string }>>(sql`SELECT name FROM squad WHERE id = ${squadId}::uuid`),
    )[0];
    if (!squad) throw new NotFoundError("Squad");
    const group = await (await this.connector()).group(groupId).catch(asHttp);
    if (!group) throw new NotFoundError("Directory group");

    await this.insertLink(squadId, group, "manual", actor, true);
    await this.deps.audit.record({
      actor,
      action: "squad.directory_link",
      targetType: "squad",
      targetId: squadId,
      metadata: { squad: squad.name, groupId: group.id, group: group.name, dn: group.dn },
    });
    return (await this.list()).find((l) => l.squadId === squadId)!;
  }

  /**
   * One transaction: the link, the squad's present members handed to the group, and the group
   * off the waiting list. `move` lets a squad already linked switch to another group.
   */
  private async insertLink(
    squadId: string,
    group: { id: string; name: string; dn: string },
    origin: "manual" | "rule",
    actor: Actor,
    move: boolean,
  ): Promise<void> {
    try {
      await this.deps.db.transaction(async (tx) => {
        await tx.execute(
          move
            ? sql`
              INSERT INTO squad_directory_link (squad_id, group_id, group_name, group_dn, linked_by, origin)
              VALUES (${squadId}::uuid, ${group.id}, ${group.name}, ${group.dn}, ${actor.id}::uuid, ${origin})
              ON CONFLICT (squad_id) DO UPDATE
                SET group_id = EXCLUDED.group_id, group_name = EXCLUDED.group_name, group_dn = EXCLUDED.group_dn,
                    linked_at = now(), linked_by = EXCLUDED.linked_by, origin = EXCLUDED.origin,
                    status = 'ok', status_since = NULL`
            : sql`
              INSERT INTO squad_directory_link (squad_id, group_id, group_name, group_dn, linked_by, origin)
              VALUES (${squadId}::uuid, ${group.id}, ${group.name}, ${group.dn}, ${actor.id}::uuid, ${origin})`,
        );
        await tx.execute(sql`UPDATE squad_member SET source = 'directory' WHERE squad_id = ${squadId}::uuid`);
        await tx.execute(sql`DELETE FROM directory_group_candidate WHERE group_id = ${group.id}`);
      });
    } catch (error) {
      if (isPgError(error, PG_UNIQUE_VIOLATION)) {
        const other = rowsOf(
          await this.deps.db.execute<Row<{ name: string; group_id: string }>>(sql`
            SELECT s.name, l.group_id FROM squad_directory_link l JOIN squad s ON s.id = l.squad_id
             WHERE l.group_id = ${group.id} OR l.squad_id = ${squadId}::uuid
          `),
        );
        const feeding = other.find((o) => o.group_id === group.id);
        throw new ConflictError(
          feeding
            ? `The group "${group.name}" already feeds the squad "${feeding.name}". A group feeds one squad.`
            : `That squad already takes its members from another directory group. Unlink it first.`,
        );
      }
      throw error;
    }
  }

  async unlink(squadId: string, actor: Actor): Promise<void> {
    const removed = await this.deps.db.transaction(async (tx) => {
      const row = rowsOf(
        await tx.execute<Row<{ group_name: string }>>(sql`
          DELETE FROM squad_directory_link WHERE squad_id = ${squadId}::uuid RETURNING group_name
        `),
      )[0];
      if (row) await tx.execute(sql`UPDATE squad_member SET source = 'manual' WHERE squad_id = ${squadId}::uuid`);
      return row;
    });
    if (!removed) throw new NotFoundError("Squad link");
    await this.deps.audit.record({
      actor,
      action: "squad.directory_unlink",
      targetType: "squad",
      targetId: squadId,
      metadata: { group: removed.group_name, membersKept: true },
    });
  }

  // ---- the squad-group rule --------------------------------------------------------------------

  /** Tries a rule on the directory as it is now. Changes nothing. */
  async previewRule(rule: { pattern: string; ignoreCase: boolean; searchBase: string | null }): Promise<DirectoryRulePreview> {
    const connector = await this.connector();
    const { groups, scanned, prefix } = await this.deps.sync.matchingGroups(connector, rule).catch(asHttp);
    const linked = new Map(
      (await this.list()).map((l) => [l.groupId, l.squadName]),
    );
    const sorted = groups.sort((a, b) => a.name.localeCompare(b.name));
    return {
      groups: sorted.slice(0, PREVIEW_LIMIT).map((g) => ({ ...g, squadName: linked.get(g.id) ?? null })),
      matched: groups.length,
      scanned,
      prefix,
    };
  }

  /** The groups waiting for approval; with `dismissed`, the dismissed ones instead. */
  async candidates(dismissed = false): Promise<DirectoryGroupCandidate[]> {
    const rows = await this.deps.db.execute<
      Row<{
        group_id: string;
        group_name: string;
        group_dn: string;
        description: string | null;
        first_seen_at: string | Date;
        last_seen_at: string | Date;
        dismissed_at: string | Date | null;
      }>
    >(sql`
      SELECT group_id, group_name, group_dn, description, first_seen_at, last_seen_at, dismissed_at
        FROM directory_group_candidate
       WHERE (dismissed_at IS NOT NULL) = ${dismissed}
       ORDER BY lower(group_name)
    `);
    return rowsOf(rows).map((r) => ({
      groupId: r.group_id,
      groupName: r.group_name,
      groupDn: r.group_dn,
      description: r.description,
      firstSeenAt: toIso(r.first_seen_at)!,
      lastSeenAt: toIso(r.last_seen_at)!,
      dismissedAt: toIso(r.dismissed_at),
    }));
  }

  /**
   * Makes a waiting group a squad - a new one, or an existing squad that then follows the group -
   * and fills it from the group at once. A new squad starts in no tribe: tribes are set by hand.
   */
  async approve(groupId: string, input: ApproveDirectoryGroup, actor: Actor): Promise<SquadLinkRow> {
    await this.requireEnabled();
    const waiting = rowsOf(
      await this.deps.db.execute<Row<{ group_id: string }>>(sql`
        SELECT group_id FROM directory_group_candidate WHERE group_id = ${groupId}
      `),
    )[0];
    if (!waiting) throw new NotFoundError("Waiting group");
    const group = await (await this.connector()).group(groupId).catch(asHttp);
    if (!group) throw new NotFoundError("Directory group");

    let squadId: string;
    let squadName: string;
    if (input.squadId) {
      const existing = rowsOf(
        await this.deps.db.execute<Row<{ name: string }>>(sql`SELECT name FROM squad WHERE id = ${input.squadId}::uuid`),
      )[0];
      if (!existing) throw new NotFoundError("Squad");
      squadId = input.squadId;
      squadName = existing.name;
      await this.insertLink(squadId, group, "rule", actor, false);
    } else {
      squadName = (input.name ?? group.name).trim();
      try {
        squadId = rowsOf(
          await this.deps.db.execute<Row<{ id: string }>>(sql`
            INSERT INTO squad (name, description) VALUES (${squadName}, ${group.description}) RETURNING id
          `),
        )[0]!.id;
      } catch (error) {
        if (isPgError(error, PG_UNIQUE_VIOLATION)) {
          throw new ConflictError(
            `A squad named "${squadName}" already exists. Give the new squad another name, or link the group to that squad.`,
          );
        }
        throw error;
      }
      try {
        await this.insertLink(squadId, group, "rule", actor, false);
      } catch (error) {
        await this.deps.db.execute(sql`DELETE FROM squad WHERE id = ${squadId}::uuid`);
        throw error;
      }
    }

    const added = await this.deps.sync.fillSquad(squadId, actor).catch((error) => {
      // The squad and its link stand; the next sync fills it.
      if (error instanceof DirectoryError) return 0;
      throw error;
    });
    await this.deps.audit.record({
      actor,
      action: "directory.group_approved",
      targetType: "squad",
      targetId: squadId,
      metadata: { squad: squadName, newSquad: !input.squadId, groupId: group.id, group: group.name, membersAdded: added },
    });
    return (await this.list()).find((l) => l.squadId === squadId)!;
  }

  /** Hides a waiting group. It stays hidden on later syncs until restored. */
  async dismiss(groupId: string, actor: Actor, dismissed = true): Promise<void> {
    const row = rowsOf(
      await this.deps.db.execute<Row<{ group_name: string }>>(sql`
        UPDATE directory_group_candidate
           SET dismissed_at = ${dismissed ? sql`now()` : sql`NULL`},
               dismissed_by = ${dismissed ? sql`${actor.id}::uuid` : sql`NULL`}
         WHERE group_id = ${groupId}
        RETURNING group_name
      `),
    )[0];
    if (!row) throw new NotFoundError("Waiting group");
    await this.deps.audit.record({
      actor,
      action: dismissed ? "directory.group_dismissed" : "directory.group_restored",
      targetType: "module",
      targetId: "directory",
      metadata: { groupId, group: row.group_name },
    });
  }
}
