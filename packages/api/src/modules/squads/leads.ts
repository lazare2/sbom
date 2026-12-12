import { sql } from "drizzle-orm";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { MANAGED_TRIBE_PROJECTS, SQUAD_PROJECTS, SQUAD_PEOPLE } from "./reach.js";

/** The project a project is an instance of, as a scalar subquery. */
function projectOf(instanceId: string) {
  return sql`(SELECT project_id FROM project_instance WHERE id = ${instanceId}::uuid)`;
}

/** Whether a person leads any squad, or manages any tribe. */
export async function leadsAnySquad(db: Database, userId: string): Promise<boolean> {
  const rows = await db.execute<Row<{ lead: boolean }>>(sql`
    SELECT (EXISTS (SELECT 1 FROM squad_member WHERE user_id = ${userId}::uuid AND is_lead)
            OR EXISTS (SELECT 1 FROM tribe_manager WHERE user_id = ${userId}::uuid)) AS lead
  `);
  return rowsOf(rows)[0]?.lead === true;
}

/**
 * Whether a person is team lead of a squad this project belongs to, or manages its tribe.
 *
 * "Belongs to" is the same reach a squad grants for reading: its own projects, its tribes'
 * projects, and the members of its groups - in every environment. A lead of one squad has no say over another
 * squad's projects, whatever else they may read.
 */
export async function isLeadOf(db: Database, userId: string, instanceId: string): Promise<boolean> {
  const rows = await db.execute<Row<{ lead: boolean }>>(sql`
    SELECT EXISTS (
      SELECT 1 FROM ${SQUAD_PEOPLE} sm
       WHERE sm.user_id = ${userId}::uuid AND sm.is_lead
         AND (EXISTS (SELECT 1 FROM ${SQUAD_PROJECTS} sp
                       WHERE sp.squad_id = sm.squad_id AND sp.project_id = ${projectOf(instanceId)})
              OR EXISTS (SELECT 1 FROM squad_group sg
                           JOIN project_group_member gm ON gm.group_id = sg.group_id
                          WHERE sg.squad_id = sm.squad_id AND gm.project_id = ${projectOf(instanceId)}))
    ) OR EXISTS (
      SELECT 1 FROM ${MANAGED_TRIBE_PROJECTS} mt
       WHERE mt.user_id = ${userId}::uuid AND mt.project_id = ${projectOf(instanceId)}
    ) AS lead
  `);
  return rowsOf(rows)[0]?.lead === true;
}

/**
 * Which lead role lets this person accept risks on the project: squad lead (they lead one of
 * its squads themselves) before tribe manager (only through a tribe they manage), or null.
 */
export async function leadRoleOf(
  db: Database,
  userId: string,
  instanceId: string,
): Promise<"squad_lead" | "tribe_manager" | null> {
  const rows = await db.execute<Row<{ own: boolean }>>(sql`
    SELECT EXISTS (
      SELECT 1 FROM squad_member sm
       WHERE sm.user_id = ${userId}::uuid AND sm.is_lead
         AND (EXISTS (SELECT 1 FROM ${SQUAD_PROJECTS} sp
                       WHERE sp.squad_id = sm.squad_id AND sp.project_id = ${projectOf(instanceId)})
              OR EXISTS (SELECT 1 FROM squad_group sg
                           JOIN project_group_member gm ON gm.group_id = sg.group_id
                          WHERE sg.squad_id = sm.squad_id AND gm.project_id = ${projectOf(instanceId)}))
    ) AS own
  `);
  if (rowsOf(rows)[0]?.own === true) return "squad_lead";
  return (await isLeadOf(db, userId, instanceId)) ? "tribe_manager" : null;
}
