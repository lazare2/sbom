import { sql, type SQL } from "drizzle-orm";
import type { Database } from "../../db/client.js";

/**
 * Every malicious package of every build, as a table to read from under the alias `cm`: those in the
 * product (`scan_component`) and those used for building only (`scan_build_malicious`, `build_only`).
 *
 * Whoever counts or lists malicious packages of projects reads this, so all screens and emails agree.
 * The two halves have the same columns. `only` narrows both to certain builds, given their id: that
 * keeps a question about one project as fast as it was.
 */
export function maliciousHits(only: (scanId: SQL) => SQL = () => sql`true`): SQL {
  return sql`(
    SELECT hm.malicious_package_id, hm.component_id, hm.source, hm.vulnerability_ids, hc.ecosystem, hc.name, hc.version, hc.kind,
           hs.scan_id, hs.instance_id, hs.paths, hs.layer_id, hs.pulled_in_by, hs.in_image, hs.source_paths, false AS build_only
      FROM component_malicious hm
      JOIN component hc ON hc.id = hm.component_id
      JOIN scan_component hs ON hs.component_id = hm.component_id
     WHERE ${only(sql`hs.scan_id`)}
    UNION ALL
    SELECT bm.malicious_package_id, NULL::bigint, 'ossf', NULL::text[], bp.ecosystem, bp.name, bp.version, NULL::text,
           sm.scan_id, bs.instance_id, NULL::text[], NULL::text, NULL::text[], false, sm.paths, true
      FROM scan_build_malicious sm
      JOIN scan bs ON bs.id = sm.scan_id
      JOIN build_package bp ON bp.id = sm.package_id
      JOIN build_package_malicious bm ON bm.package_id = sm.package_id
     WHERE ${only(sql`sm.scan_id`)})`;
}

/** Over grouped rows with `build_only` and `current`: not in the product now, or, when gone, never in it. */
export const onlyForBuilding = (buildOnly: SQL, current: SQL): SQL => sql`coalesce(bool_and(${buildOnly}) FILTER (WHERE ${current}), bool_and(${buildOnly}))`;

/** Notes which current builds have a malicious build package. It stays noted when the next build comes. */
export async function noteMaliciousBuildPackages(db: Database): Promise<void> {
  await db.execute(sql`
    INSERT INTO scan_build_malicious (scan_id, package_id, paths)
    SELECT sl.scan_id, lp.package_id, array_agg(DISTINCT sl.path ORDER BY sl.path)
      FROM (SELECT DISTINCT package_id FROM build_package_malicious) m
      JOIN build_list_package lp ON lp.package_id = m.package_id
      JOIN scan_build_list sl ON sl.list_id = lp.list_id
     GROUP BY sl.scan_id, lp.package_id
    ON CONFLICT (scan_id, package_id) DO UPDATE SET paths = excluded.paths WHERE scan_build_malicious.paths <> excluded.paths`);
  // Its report was withdrawn: nothing says any more that it was malicious.
  await db.execute(sql`DELETE FROM scan_build_malicious sm WHERE NOT EXISTS (SELECT 1 FROM build_package_malicious bm WHERE bm.package_id = sm.package_id)`);
}
