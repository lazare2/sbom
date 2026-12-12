import { sql, type SQL } from "drizzle-orm";
import type { AuditLogEntry, ListAuditLogQuery, Paginated, SortDirection } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { auditLog } from "../../db/schema.js";
import { offsetOf, paginate, totalFromRows } from "../../lib/pagination.js";
import { direction, directionNullsLast, orderBy } from "../../lib/sorting.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";

/**
 * Sort clause for the audit trail.
 *
 * Every branch keeps `al.created_at DESC` as its secondary key so that within one actor or
 * one action the entries still read newest-first, which is the only order an audit trail
 * is useful in. `al.id` is the unique tail - bulk operations write many rows inside one
 * transaction and they share a timestamp exactly.
 */
function auditOrderBy(sortBy: ListAuditLogQuery["sortBy"], dir: SortDirection): SQL {
  const dir_ = direction(dir);
  const byNewest = sql`al.created_at DESC`;

  switch (sortBy) {
    case "actorEmail":
      // NULLS LAST: a null actor is the system acting, not an empty name.
      return orderBy([sql`al.actor_email ${directionNullsLast(dir)}`, byNewest], sql`al.id`);
    case "action":
      return orderBy([sql`al.action ${dir_}`, byNewest], sql`al.id`);
    case "targetType":
      return orderBy([sql`al.target_type ${dir_}`, byNewest], sql`al.id`);
    case "createdAt":
    default:
      return orderBy([sql`al.created_at ${dir_}`], sql`al.id`);
  }
}

/** The actor behind a write. Denormalised into the row so the trail survives account deletion. */
export interface Actor {
  id: string;
  email: string;
  /**
   * The personal API token that authenticated this write, when one did.
   *
   * Recorded because the alternative is a trail in which a write made with a leaked credential
   * is indistinguishable from one its owner made at their desk. The account is the actor
   * either way -- that is what the token means -- but "which credential" is the first question
   * asked after a token goes missing, and it has to be answerable from the trail rather than
   * from inference.
   */
  viaToken?: string;
}

/**
 * Append-only record of admin write actions.
 *
 * The motivating case is pending-app resolution: a merge moves scan history
 * between projects and then deletes the source app. Without this, "why does
 * payments-api suddenly have 40 more scans, and where did payments_api go" is
 * unanswerable.
 */
export class AuditService {
  constructor(private readonly deps: { db: Database }) {}

  /**
   * Record one action.
   *
   * Takes an optional transaction handle so a write and its audit row commit or
   * roll back together. Passing the transaction is the default at every call
   * site: an audit row describing a merge that was rolled back is worse than no
   * row at all, because it reads as authoritative.
   */
  async record(
    entry: {
      actor: Actor | null;
      action: string;
      targetType: string;
      targetId?: string | null;
      metadata?: Record<string, unknown>;
    },
    tx?: Database,
  ): Promise<void> {
    const db = tx ?? this.deps.db;
    await db.insert(auditLog).values({
      actorUserId: entry.actor?.id ?? null,
      actorEmail: entry.actor?.email ?? null,
      action: entry.action,
      targetType: entry.targetType,
      targetId: entry.targetId ?? null,
      /*
        The token folded in here rather than given a column of its own. A column would be
        better to filter on, but it would also mean a migration and a change to every reader;
        the trail's own rules already put the discriminating facts in metadata, and this is
        one.
      */
      metadata: {
        ...(entry.metadata ?? {}),
        ...(entry.actor?.viaToken === undefined ? {} : { viaApiToken: entry.actor.viaToken }),
      },
    });
  }

  async list(query: ListAuditLogQuery): Promise<Paginated<AuditLogEntry>> {
    const conditions: SQL[] = [sql`TRUE`];
    // A project's own changes and those in one environment are one history to the reader.
    if (query.targetType === "project_instance") conditions.push(sql`al.target_type IN ('project_instance', 'application', 'project')`);
    else if (query.targetType) conditions.push(sql`al.target_type = ${query.targetType}`);
    if (query.targetId) conditions.push(sql`al.target_id = ${query.targetId}`);
    if (query.action) conditions.push(sql`al.action IN (${query.action}, ${formerName(query.action)})`);

    const rows = await this.deps.db.execute<Row<AuditRow>>(sql`
      SELECT
        al.id, al.actor_user_id, al.actor_email, al.action,
        al.target_type, al.target_id, al.metadata, al.created_at,
        count(*) OVER () AS total
      FROM audit_log al
      WHERE ${sql.join(conditions, sql` AND `)}
      ${auditOrderBy(query.sortBy, query.sortDir)}
      LIMIT ${query.pageSize} OFFSET ${offsetOf(query)}
    `);

    const items = rowsOf(rows).map(
      (r): AuditLogEntry => ({
        id: r.id,
        actorUserId: r.actor_user_id,
        actorEmail: r.actor_email,
        action: currentName(r.action),
        targetType: currentName(r.target_type),
        targetId: r.target_id,
        metadata: r.metadata ?? {},
        createdAt: toIso(r.created_at)!,
      }),
    );

    return paginate(items, totalFromRows(rowsOf(rows)), query);
  }
}

interface AuditRow {
  id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  metadata: Record<string, unknown> | null;
  created_at: Date | string;
  total?: number | string;
}

/**
 * Names recorded up to 0.7.6, when a project in one environment was called an application.
 *
 * The trail is append-only, so old entries keep what they say and are read under today's names.
 */
const FORMER_NAMES: ReadonlyArray<readonly [former: string, current: string]> = [
  ["application_group", "project_group"],
  ["user.application_access_set", "user.project_access_set"],
  ["application", "project_instance"],
];

export function currentName(recorded: string): string {
  const hit = FORMER_NAMES.find(([former]) => recorded === former || recorded.startsWith(`${former}.`));
  return hit ? hit[1] + recorded.slice(hit[0].length) : recorded;
}

/** The name an entry would have been recorded under before, or the same one. */
export function formerName(current: string): string {
  const hit = FORMER_NAMES.find(([, name]) => current === name || current.startsWith(`${name}.`));
  return hit ? hit[0] + current.slice(hit[1].length) : current;
}
