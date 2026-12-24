import { sql, type SQL } from "drizzle-orm";

/**
 * Comparing two builds when only one of them had its source checked.
 *
 * A build's method (`scan_source.method`) says how its source was checked: null when it was not,
 * otherwise who picked the lock files (a: the platform, c: a person) and which ones. Source parts
 * are only compared between builds checked the same way. In every other case:
 *
 * - what was in the earlier build's source and is gone is **not checked any more**, never removed or
 *   fixed, even when its image had it too: the lock file may still list it;
 * - what is only in the later build's source and is new is **newly visible**, never added or
 *   introduced;
 * - what is in both builds is unchanged, wherever each of them had it. So a package that moves from
 *   the image into the source, or back, is neither removed nor new.
 *
 * A build is also held against the last build before it whose source was checked, so that a fix made
 * while builds went unchecked is counted when the source is next read.
 */

export function sourceMethod(paths: readonly string[], chosen: boolean): string {
  return `${chosen ? "c" : "a"}:${[...paths].sort().join("\n")}`;
}

export function comparableMethods(a: string | null, b: string | null): boolean {
  if (a === null || b === null) return false;
  return (a[0] === "a" && b[0] === "a") || a.slice(2) === b.slice(2);
}

/** The same in SQL; never null. */
export function comparableMethodsSql(a: SQL, b: SQL): SQL {
  return sql`coalesce((left(${a}, 1) = 'a' AND left(${b}, 1) = 'a') OR substr(${a}, 3) = substr(${b}, 3), false)`;
}

/** A scan's method, by its id. */
export const methodOf = (scanId: SQL): SQL => sql`(SELECT src.method FROM scan_source src WHERE src.scan_id = ${scanId})`;

/** The last build at or before this one, of the same project, whose source was checked. */
export const checkedUpTo = (scanId: SQL): SQL => sql`(
  SELECT cs.id FROM scan at JOIN scan cs ON cs.instance_id = at.instance_id AND (cs.created_at, cs.id) <= (at.created_at, at.id)
    JOIN scan_source css ON css.scan_id = cs.id AND css.method IS NOT NULL
   WHERE at.id = ${scanId} ORDER BY cs.created_at DESC, cs.id DESC LIMIT 1)`;

/**
 * What was last seen in a scan's lock file (`paths`, `scanId`, `createdAt`) is not known to be gone from
 * the project: no later build had its source checked the same way.
 */
export function notCheckedSince(l: { paths: SQL; instanceId: SQL; scanId: SQL; createdAt: SQL }): SQL {
  return sql`(${l.paths} IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM scan ls JOIN scan_source lsrc ON lsrc.scan_id = ls.id
     WHERE ls.instance_id = ${l.instanceId} AND (ls.created_at, ls.id) > (${l.createdAt}, ${l.scanId})
       AND ${comparableMethodsSql(sql`lsrc.method`, methodOf(l.scanId))}))`;
}

/** `movement` in SQL, over boolean columns that are never null. */
export function movementSql(c: { nowImage: SQL; now: SQL; before: SQL; checkedSource: SQL; alike: SQL }): SQL {
  return sql`CASE
    WHEN ${c.now} THEN CASE
      WHEN ${c.before} THEN 'unchanged'
      WHEN ${c.checkedSource} THEN CASE WHEN ${c.alike} THEN 'unchanged' ELSE 'newly_visible' END
      WHEN ${c.nowImage} OR ${c.alike} THEN 'added'
      ELSE 'newly_visible' END
    WHEN ${c.checkedSource} THEN CASE WHEN ${c.alike} THEN 'gone' WHEN ${c.before} THEN 'not_checked' END
    WHEN ${c.before} THEN 'gone'
  END`;
}

/**
 * Whether a package's first row in a project (`first`, an alias of scan_component) only came into view:
 * it was in the source alone, and no build before it had its source checked the same way.
 */
export function cameIntoViewSql(first: SQL): SQL {
  return sql`(NOT ${first}.in_image AND NOT EXISTS (
    SELECT 1 FROM scan ws JOIN scan_source was ON was.scan_id = ws.id
     WHERE ws.instance_id = ${first}.instance_id AND ws.created_at < ${first}.created_at
       AND ${comparableMethodsSql(sql`was.method`, methodOf(sql`${first}.scan_id`))}))`;
}

/** What one side of a comparison knows about a package or a finding. */
export interface Seen {
  image: boolean;
  source: boolean;
}

export type Movement = "unchanged" | "gone" | "added" | "not_checked" | "newly_visible" | null;

/**
 * What happened between two builds.
 * `before`: the build it replaced. `checked`: the last build before it whose source was checked, which
 * may be the same one. `alike`: that build and this one were checked the same way.
 */
export function movement(now: Seen | null, before: Seen | null, checked: Seen | null, alike: boolean): Movement {
  const inSource = checked?.source === true;
  if (now) {
    if (before) return "unchanged";
    if (inSource) return alike ? "unchanged" : "newly_visible";
    return now.image || alike ? "added" : "newly_visible";
  }
  if (inSource) return alike ? "gone" : before ? "not_checked" : null;
  // Only in the source of a build checked another way: nothing says whether it is still there.
  return before ? "gone" : null;
}
