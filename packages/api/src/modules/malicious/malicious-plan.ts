import { sql, type SQL } from "drizzle-orm";
import { BUILD_ONLY_HELP, EMPTY_SEVERITY_COUNTS, foundByText, type ActionPlanItem, type ProjectUrgencyCounts } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { maliciousHits } from "./hits.js";

/**
 * Malicious packages in a project's action plan and status.
 *
 * Only the current build, and only what nobody has acknowledged: an acknowledged package has
 * been handled (or ruled out) and drops out, as it does from the dashboard alert. One line per
 * package, whatever number of sources reported it.
 */

/** Malicious packages in each project's current build, unacknowledged, for its status. */
export async function maliciousCounts(db: Database, instanceIds: readonly string[]): Promise<Map<string, ProjectUrgencyCounts>> {
  const out = new Map<string, ProjectUrgencyCounts>();
  if (instanceIds.length === 0) return out;
  const rows = await db.execute<Row<{ instance_id: string; n: number }>>(sql`
    SELECT a.id AS instance_id, count(DISTINCT lower(cm.ecosystem) || ':' || lower(cm.name))::int AS n
      FROM project_instance a
      JOIN ${maliciousHits(currentOf(instanceIds))} cm ON cm.scan_id = a.latest_scan_id
      JOIN malicious_package mp ON mp.id = cm.malicious_package_id AND mp.withdrawn_at IS NULL
     WHERE a.id = ANY(${sql.param([...instanceIds])}::uuid[])
       AND NOT EXISTS (
         SELECT 1 FROM malicious_acknowledgement ack
          WHERE ack.malicious_package_id = mp.id AND (ack.project_id IS NULL OR ack.project_id = a.project_id)
       )
     GROUP BY a.id
  `);
  for (const r of rowsOf(rows)) {
    out.set(r.instance_id, {
      total: 0, now: 0, nowUsedInAttacks: 0, soon: 0, later: 0, none: 0, noneSerious: 0, late: 0, newSinceVisit: 0,
      malicious: Number(r.n),
    });
  }
  return out;
}

interface PlanRow {
  ecosystem: string;
  name: string;
  versions: string[] | null;
  report_ids: string[] | null;
  found_by: string | null;
  build_only: boolean;
}

/** Only the current builds of these projects. */
const currentOf = (instanceIds: readonly string[]) => (scanId: SQL): SQL =>
  sql`${scanId} IN (SELECT cur.latest_scan_id FROM project_instance cur WHERE cur.id = ANY(${sql.param([...instanceIds])}::uuid[]))`;

/** One "remove it" line per malicious package in the current build, before every other line. */
export async function maliciousPlanItems(db: Database, instanceId: string): Promise<ActionPlanItem[]> {
  const rows = await db.execute<Row<PlanRow>>(sql`
    SELECT min(cm.ecosystem) AS ecosystem, min(cm.name) AS name, bool_and(cm.build_only) AS build_only,
           array_remove(array_agg(DISTINCT cm.version), NULL) AS versions,
           array_agg(DISTINCT mp.id ORDER BY mp.id) AS report_ids,
           string_agg(DISTINCT CASE cm.source
             WHEN 'ossf' THEN 'openssf'
             WHEN 'xray' THEN 'xray'
             ELSE coalesce((SELECT string_agg(array_to_string(fcv.found_by, ','), ',') FROM component_vulnerability fcv
                             WHERE fcv.component_id = cm.component_id AND fcv.vulnerability_id = ANY(cm.vulnerability_ids)), 'scanner')
           END, ',') AS found_by
      FROM project_instance a
      JOIN ${maliciousHits(currentOf([instanceId]))} cm ON cm.scan_id = a.latest_scan_id
      JOIN malicious_package mp ON mp.id = cm.malicious_package_id AND mp.withdrawn_at IS NULL
     WHERE a.id = ${instanceId}::uuid
       AND NOT EXISTS (
         SELECT 1 FROM malicious_acknowledgement ack
          WHERE ack.malicious_package_id = mp.id AND (ack.project_id IS NULL OR ack.project_id = a.project_id)
       )
     GROUP BY lower(cm.ecosystem) || ':' || lower(cm.name)
     ORDER BY 2
  `);
  return rowsOf(rows).map((r, i): ActionPlanItem => {
    const versions = (r.versions ?? []).sort();
    const found = [...new Set((r.found_by ?? "").split(",").filter(Boolean))];
    return {
      key: `malicious:${r.ecosystem.toLowerCase()}:${r.name.toLowerCase()}`,
      kind: "malicious",
      title: `Remove ${r.name}${versions.length > 0 ? ` ${versions.join(", ")}` : ""}: it is malware`,
      reason:
        `Reported by ${foundByText(found) || "a malware check"} (${(r.report_ids ?? []).join(", ")}). ` +
        (r.build_only ? `Build only. ${BUILD_ONLY_HELP}` : "It ran when it was installed, so removing it is not enough: rotate every credential the build machines could read (CI tokens, registry and cloud keys)."),
      urgency: "now",
      // Before every vulnerability line, in package order.
      priority: -1_000_000 + i,
      clears: 0,
      counts: { ...EMPTY_SEVERITY_COUNTS },
      usedInAttacks: 0,
      remote: 0,
      packageName: r.name,
      packageEcosystem: r.ecosystem,
      vulnerabilityIds: [],
    };
  });
}
