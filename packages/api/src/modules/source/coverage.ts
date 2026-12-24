import { sql, type SQL } from "drizzle-orm";
import type { SourceCoverage } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";

/**
 * For how many of these projects (a condition over the alias `a`, project_instance) the current build
 * had its source checked. Null while that is so for none: then every total is about images alone, and
 * there is nothing to explain.
 */
export async function sourceCoverage(db: Pick<Database, "execute">, projects: SQL): Promise<SourceCoverage | null> {
  const rows = await db.execute<Row<{ checked: number | string; not_checked: number | string; before: number | string }>>(sql`
    SELECT count(*) FILTER (WHERE p.checked) AS checked, count(*) FILTER (WHERE NOT p.checked) AS not_checked,
           count(*) FILTER (WHERE NOT p.checked AND p.before) AS before
      FROM (
        -- One row per project: over several environments it is checked when it is so in each of them.
        SELECT bool_and(src.method IS NOT NULL) AS checked,
               bool_or(src.method IS NOT NULL OR EXISTS (
                 SELECT 1 FROM scan b JOIN scan_source bs ON bs.scan_id = b.id WHERE b.instance_id = a.id AND bs.method IS NOT NULL)) AS before
          FROM project_instance a LEFT JOIN scan_source src ON src.scan_id = a.latest_scan_id
         WHERE a.status <> 'inactive' AND a.latest_scan_id IS NOT NULL AND ${projects}
         GROUP BY a.project_id) p`);
  const r = rowsOf(rows)[0];
  const [checked, notChecked, checkedBefore] = [Number(r?.checked ?? 0), Number(r?.not_checked ?? 0), Number(r?.before ?? 0)];
  return checked + checkedBefore === 0 ? null : { checked, notChecked, checkedBefore };
}
