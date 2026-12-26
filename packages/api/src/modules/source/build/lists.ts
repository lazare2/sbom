import { sql, type SQL } from "drizzle-orm";
import type { Database } from "../../../db/client.js";
import { sha256Hex } from "../../../lib/crypto.js";
import { rowsOf, type Row } from "../../../lib/rows.js";
import type { LockedPackage } from "../lockfiles.js";

/** Keeping a list and tidying up take turns: a package is not thrown away while a list is about to name it. */
const LOCK = sql`SELECT pg_advisory_xact_lock(727064)`;

/** Keeps a list of build packages once, however many lock files are the same. Returns its id. */
export async function keepBuildList(db: Database, ecosystem: string, packages: readonly LockedPackage[]): Promise<number> {
  const list = JSON.stringify(packages.map((p) => ({ name: p.name, version: p.version })));
  const hash = sha256Hex(`${ecosystem} ${list}`);
  return db.transaction(async (tx) => {
    await tx.execute(LOCK);
    const known = rowsOf(await tx.execute<Row<{ id: string }>>(sql`UPDATE build_list SET used_at = now() WHERE hash = ${hash} RETURNING id`))[0];
    if (known) return Number(known.id);
    const id = Number(rowsOf(await tx.execute<Row<{ id: string }>>(sql`INSERT INTO build_list (hash, package_count) VALUES (${hash}, ${packages.length}) RETURNING id`))[0]!.id);
    await tx.execute(sql`
      INSERT INTO build_package (ecosystem, name, version)
      SELECT ${ecosystem}, x.name, x.version FROM jsonb_to_recordset(${list}::jsonb) AS x(name text, version text) ON CONFLICT DO NOTHING`);
    await tx.execute(sql`
      INSERT INTO build_list_package (list_id, package_id)
      SELECT ${id}, bp.id FROM jsonb_to_recordset(${list}::jsonb) AS x(name text, version text)
        JOIN build_package bp ON bp.ecosystem = ${ecosystem} AND bp.name = x.name AND bp.version = x.version`);
    return id;
  });
}

/** Lists nothing names any more, and then packages no list and no find names. */
export async function forgetBuildLists(db: Database): Promise<void> {
  await db.transaction(async (tx) => {
    await tx.execute(LOCK);
    await tx.execute(sql`
      DELETE FROM build_list b WHERE b.used_at < now() - interval '1 day'
         AND NOT EXISTS (SELECT 1 FROM scan_build_list x WHERE x.list_id = b.id)
         AND NOT EXISTS (SELECT 1 FROM build_lock_file x WHERE x.list_id = b.id)
         AND NOT EXISTS (SELECT 1 FROM repository_lock_file x WHERE x.build_list_id = b.id)`);
    await tx.execute(sql`
      DELETE FROM build_package p
       WHERE NOT EXISTS (SELECT 1 FROM build_list_package x WHERE x.package_id = p.id)
         AND NOT EXISTS (SELECT 1 FROM scan_build_malicious x WHERE x.package_id = p.id)`);
  });
}

/** Lists with a package that was not checked against any feed yet. */
export const UNCHECKED_LISTS: SQL = sql`(
  SELECT ulp.list_id FROM build_package up JOIN build_list_package ulp ON ulp.package_id = up.id WHERE up.mal_feed_built_at IS NULL)`;

/**
 * Over `src` (scan_source) and `sb` (scan_build_packages) of one build: what is known about its build
 * packages, as one of `buildPackagesStates`.
 */
export const BUILD_STATE: SQL = sql`CASE
  WHEN src.state = 'no_front_end' THEN 'none'
  WHEN NOT ${hasLockFile()} THEN 'not_checked'
  WHEN sb.state = 'failed' THEN 'failed'
  WHEN sb.state IS NULL THEN 'waiting'
  WHEN NOT EXISTS (SELECT 1 FROM scan_build_list sl WHERE sl.scan_id = sb.scan_id AND sl.list_id IS NOT NULL) THEN 'cannot_tell'
  WHEN EXISTS (SELECT 1 FROM scan_build_list sl WHERE sl.scan_id = sb.scan_id AND sl.list_id IN ${UNCHECKED_LISTS}) THEN 'waiting'
  ELSE 'checked' END`;

/** Over `src`: a lock file of the build was read, or it lists nothing but build packages. */
export function hasLockFile(): SQL {
  return sql`coalesce(src.state = 'read' OR (src.state = 'failed' AND src.reason = 'only_development'), false)`;
}
