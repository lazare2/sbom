import { sql, type SQL } from "drizzle-orm";
import type { Database } from "../../../db/client.js";
import { rowsOf, type Row } from "../../../lib/rows.js";

/**
 * Packages that only repositories have.
 *
 * The packages of a repository no project checks go into `component` like all others, so the scanners
 * and the malicious check see them. But everything that reads `component` without going through a
 * build must leave them out, or a repository would change what projects show. Those queries use
 * `ofBuilds`; test/unit/component-readers.test.ts fails when a new one is not looked at.
 *
 * `id` is a component's id. A package a build ever had is never "only in repositories".
 */
export const onlyInRepositories = (id: SQL): SQL => sql`(
  EXISTS (SELECT 1 FROM repository_component only_rc WHERE only_rc.component_id = ${id})
  AND NOT EXISTS (SELECT 1 FROM scan_component only_sc WHERE only_sc.component_id = ${id}))`;

/** The opposite, written as one NOT EXISTS: PostgreSQL makes a join of it, so searches stay as fast as without it. */
export const ofBuilds = (id: SQL): SQL => sql`NOT EXISTS (
  SELECT 1 FROM repository_component only_rc WHERE only_rc.component_id = ${id}
     AND NOT EXISTS (SELECT 1 FROM scan_component only_sc WHERE only_sc.component_id = only_rc.component_id))`;

/** Some repository's stored result names it. One that nobody has any more is not checked again. */
export const inARepository = (id: SQL): SQL => sql`EXISTS (SELECT 1 FROM repository_package in_rp WHERE in_rp.component_id = ${id})`;

const AT_ONCE = 5_000;

/**
 * A build brought packages that only repositories had. What was found out about them is dropped, so
 * from here on they are new packages like any other: checked at once, "known since" from now, and
 * the same figures as if no repository had ever had them.
 */
export async function takenOverByBuilds(db: Database): Promise<number> {
  let taken = 0;
  for (;;) {
    const n = await db.transaction(async (tx) => {
      const rows = await tx.execute<Row<{ id: string }>>(sql`
        DELETE FROM repository_component WHERE component_id IN (
          SELECT rc.component_id FROM repository_component rc
           WHERE EXISTS (SELECT 1 FROM scan_component sc WHERE sc.component_id = rc.component_id) LIMIT ${AT_ONCE})
        RETURNING component_id AS id`);
      const ids = sql`${sql.param(rowsOf(rows).map((r) => Number(r.id)))}::bigint[]`;
      if (rowsOf(rows).length === 0) return 0;
      await forget(tx as never, ids);
      await tx.execute(sql`
        UPDATE scan SET vuln_status = 'pending' WHERE vuln_status = 'scanned'
           AND id IN (SELECT sc.scan_id FROM scan_component sc WHERE sc.component_id = ANY(${ids}))`);
      return rowsOf(rows).length;
    });
    taken += n;
    if (n < AT_ONCE) return taken;
  }
}

/** Packages no repository has any more: what is known about them goes. The name stays, as an upload may be using it. */
export async function forgetLeftOver(db: Database): Promise<number> {
  const rows = await db.execute<Row<{ id: string }>>(sql`
    SELECT rc.component_id AS id FROM repository_component rc JOIN component c ON c.id = rc.component_id
     WHERE ${onlyInRepositories(sql`rc.component_id`)} AND NOT ${inARepository(sql`rc.component_id`)}
       AND (c.vuln_scanned_at IS NOT NULL OR c.mal_scanned_at IS NOT NULL
            OR EXISTS (SELECT 1 FROM component_scan_result r WHERE r.component_id = c.id)) LIMIT 50000`);
  const ids = rowsOf(rows).map((r) => Number(r.id));
  if (ids.length > 0) await db.transaction((tx) => forget(tx as never, sql`${sql.param(ids)}::bigint[]`));
  return ids.length;
}

async function forget(tx: Database, ids: SQL): Promise<void> {
  await tx.execute(sql`DELETE FROM component_vulnerability WHERE component_id = ANY(${ids})`);
  await tx.execute(sql`DELETE FROM component_malicious WHERE component_id = ANY(${ids})`);
  await tx.execute(sql`DELETE FROM component_scan_result WHERE component_id = ANY(${ids})`);
  await tx.execute(sql`
    UPDATE component SET vuln_scanned_at = NULL, vuln_db_built_at = NULL, vuln_provider = NULL, mal_scanned_at = NULL, mal_feed_built_at = NULL
     WHERE id = ANY(${ids})`);
}
