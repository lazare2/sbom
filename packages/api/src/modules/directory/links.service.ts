import { sql } from "drizzle-orm";
import type {
  ApproveDirectoryGroup,
  DirectoryAccountRef,
  DirectoryGroup,
  DirectoryGroupCandidate,
  DirectoryGroupDetail,
  DirectoryGroupHit,
  DirectoryPerson,
  DirectoryPersonDetail,
  DirectoryPersonHit,
  DirectoryRulePreview,
  DirectorySearchResult,
  SquadDirectoryLink,
} from "@sbom/shared";
import { DIRECTORY_SEARCH_MAX, DIRECTORY_SEARCH_PAGE_SIZE } from "@sbom/shared";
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

/** How long a search's matches are kept for turning pages, and how many searches at most. */
const SEARCH_KEPT_MS = 5 * 60_000;
const SEARCHES_KEPT = 50;

/** One page of matches. A page past the end shows the last page. */
function pageOf<T>(all: T[], requested: number): { items: T[]; page: number; pageSize: number; total: number; more: boolean } {
  const more = all.length > DIRECTORY_SEARCH_MAX;
  const total = Math.min(all.length, DIRECTORY_SEARCH_MAX);
  const last = Math.max(1, Math.ceil(total / DIRECTORY_SEARCH_PAGE_SIZE));
  const page = Math.min(Math.max(1, requested), last);
  const start = (page - 1) * DIRECTORY_SEARCH_PAGE_SIZE;
  return { items: all.slice(start, Math.min(start + DIRECTORY_SEARCH_PAGE_SIZE, total)), page, pageSize: DIRECTORY_SEARCH_PAGE_SIZE, total, more };
}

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
    // The group's people join at once, as when a waiting group is approved; removals wait for the sync.
    const added = await this.deps.sync.fillSquad(squadId, actor).catch((error) => {
      if (error instanceof DirectoryError) return 0;
      throw error;
    });
    await this.deps.audit.record({
      actor,
      action: "squad.directory_link",
      targetType: "squad",
      targetId: squadId,
      metadata: { squad: squad.name, groupId: group.id, group: group.name, dn: group.dn, membersAdded: added },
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
        const hadGroup =
          rowsOf(
            await tx.execute<Row<{ squad_id: string }>>(
              sql`SELECT squad_id FROM squad_directory_link WHERE squad_id = ${squadId}::uuid`,
            ),
          ).length > 0;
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
        // A first link hands the squad's present members to the group. A move keeps the people
        // added by hand as they are; those the old group brought now follow the new one.
        if (!hadGroup) await tx.execute(sql`UPDATE squad_member SET source = 'directory' WHERE squad_id = ${squadId}::uuid`);
        await tx.execute(sql`DELETE FROM directory_group_candidate WHERE group_id = ${group.id}`);
        // Who was in the previous group says nothing about this one; the next read fills it.
        await tx.execute(sql`DELETE FROM squad_directory_member WHERE squad_id = ${squadId}::uuid`);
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
      if (row) {
        await tx.execute(sql`UPDATE squad_member SET source = 'manual' WHERE squad_id = ${squadId}::uuid`);
        await tx.execute(sql`DELETE FROM squad_directory_member WHERE squad_id = ${squadId}::uuid`);
      }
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
        await this.deps.db.execute<Row<{ name: string; link_status: string | null }>>(sql`
          SELECT s.name, l.status AS link_status
            FROM squad s LEFT JOIN squad_directory_link l ON l.squad_id = s.id
           WHERE s.id = ${input.squadId}::uuid
        `),
      )[0];
      if (!existing) throw new NotFoundError("Squad");
      squadId = input.squadId;
      squadName = existing.name;
      // A squad whose group is gone or no longer matches may take this one instead; a squad with a
      // working group must be unlinked first.
      await this.insertLink(squadId, group, "rule", actor, existing.link_status != null && existing.link_status !== "ok");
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

  // ---- searching the directory -----------------------------------------------------------------

  /**
   * Matches read from the directory, kept a short while: turning pages asks the directory once,
   * not once per page. Only what the directory says is kept; accounts and squads here are looked
   * up for each page as it is shown, so they are never stale.
   */
  private readonly found = new Map<string, { at: number; list: Promise<unknown[]> }>();

  private matches<T extends DirectoryPerson | DirectoryGroup>(kind: "people" | "groups", q: string, read: () => Promise<T[]>): Promise<T[]> {
    const now = Date.now();
    for (const [key, entry] of this.found) if (now - entry.at > SEARCH_KEPT_MS) this.found.delete(key);
    const key = `${kind}:${q.trim().toLowerCase()}`;
    const kept = this.found.get(key);
    if (kept) return kept.list as Promise<T[]>;
    const list = read();
    // A failed search is not kept: the next page or a retry asks again.
    list.catch(() => this.found.delete(key));
    this.found.set(key, { at: now, list });
    while (this.found.size > SEARCHES_KEPT) this.found.delete(this.found.keys().next().value!);
    return list;
  }

  /** People and groups whose names contain `q`, a page of each, each with what they are here. */
  async search(q: string, pages: { peoplePage?: number; groupsPage?: number } = {}): Promise<DirectorySearchResult> {
    const connector = await this.connector();
    // One more than the most listed, to know whether there were more.
    const [people, groups] = await Promise.all([
      this.matches("people", q, () => connector.findPeople(q, DIRECTORY_SEARCH_MAX + 1)).catch(asHttp),
      this.matches("groups", q, () => connector.findGroups(q, DIRECTORY_SEARCH_MAX + 1)).catch(asHttp),
    ]);
    const peoplePage = pageOf(people, pages.peoplePage ?? 1);
    const groupsPage = pageOf(groups, pages.groupsPage ?? 1);
    return {
      people: { ...peoplePage, items: await this.withAccounts(peoplePage.items) },
      groups: { ...groupsPage, items: await this.withSquads(groupsPage.items) },
    };
  }

  async personDetail(id: string): Promise<DirectoryPersonDetail> {
    const connector = await this.connector();
    const person = await connector.person(id).catch(asHttp);
    if (!person) throw new NotFoundError("Directory person");
    const [hit] = await this.withAccounts([person]);
    const groups = await this.withSquads(await connector.memberOf(id).catch(asHttp));
    const squads = hit!.account
      ? rowsOf(
          await this.deps.db.execute<Row<{ id: string; name: string; source: "directory" | "manual" }>>(sql`
            SELECT s.id, s.name, sm.source FROM squad_member sm JOIN squad s ON s.id = sm.squad_id
             WHERE sm.user_id = ${hit!.account.id}::uuid
             ORDER BY lower(s.name)
          `),
        ).map((r) => ({ id: r.id, name: r.name, source: r.source === "directory" ? ("directory" as const) : ("manual" as const) }))
      : [];
    return { person: hit!, groups, squads };
  }

  async groupDetail(id: string): Promise<DirectoryGroupDetail> {
    const connector = await this.connector();
    const group = await connector.group(id).catch(asHttp);
    if (!group) throw new NotFoundError("Directory group");
    const [hit] = await this.withSquads([group]);
    const members = await this.withAccounts(
      (await connector.members(id).catch(asHttp)).sort((a, b) => (a.name ?? a.email ?? "").localeCompare(b.name ?? b.email ?? "")),
    );
    return { group: hit!, members };
  }

  /** Each person with the account here they match: by directory id, else by email. */
  private async withAccounts(people: DirectoryPerson[]): Promise<DirectoryPersonHit[]> {
    if (people.length === 0) return [];
    const ids = people.map((p) => p.id);
    const emails = people.map((p) => p.email).filter((e): e is string => !!e);
    const rows = rowsOf(
      await this.deps.db.execute<
        Row<{ id: string; email: string; directory_id: string | null; last_login_at: string | Date | null; is_active: boolean }>
      >(sql`
        SELECT id, lower(email) AS email, directory_id, last_login_at, is_active FROM "user"
         WHERE directory_id = ANY(${sql.param(ids)}::text[]) OR lower(email) = ANY(${sql.param(emails)}::text[])
      `),
    );
    const ref = (r: (typeof rows)[number]): DirectoryAccountRef => ({
      id: r.id,
      email: r.email,
      lastLoginAt: toIso(r.last_login_at),
      isActive: r.is_active,
    });
    return people.map((p) => {
      const byId = rows.find((r) => r.directory_id === p.id);
      // An address whose account is matched to somebody else is not this person's.
      const byEmail = p.email ? rows.find((r) => r.email === p.email && (!r.directory_id || r.directory_id === p.id)) : undefined;
      const match = byId ?? byEmail;
      const taken = !match && !!p.email && rows.some((r) => r.email === p.email);
      return { ...p, account: match ? ref(match) : null, addressTaken: taken };
    });
  }

  /** Each group with the squad it feeds and its place on the waiting list. */
  private async withSquads(groups: DirectoryGroup[]): Promise<DirectoryGroupHit[]> {
    if (groups.length === 0) return [];
    const ids = groups.map((g) => g.id);
    const links = rowsOf(
      await this.deps.db.execute<Row<{ group_id: string; squad_id: string; name: string; status: "ok" | "gone" | "unmatched" }>>(sql`
        SELECT l.group_id, l.squad_id, s.name, l.status FROM squad_directory_link l JOIN squad s ON s.id = l.squad_id
         WHERE l.group_id = ANY(${sql.param(ids)}::text[])
      `),
    );
    const waiting = rowsOf(
      await this.deps.db.execute<Row<{ group_id: string; dismissed: boolean }>>(sql`
        SELECT group_id, dismissed_at IS NOT NULL AS dismissed FROM directory_group_candidate
         WHERE group_id = ANY(${sql.param(ids)}::text[])
      `),
    );
    return groups.map((g) => {
      const l = links.find((x) => x.group_id === g.id);
      const w = waiting.find((x) => x.group_id === g.id);
      return {
        ...g,
        squad: l ? { id: l.squad_id, name: l.name, status: l.status ?? "ok" } : null,
        waiting: w ? (w.dismissed ? "dismissed" : "waiting") : null,
      };
    });
  }
}
