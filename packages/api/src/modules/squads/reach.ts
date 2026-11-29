import { sql } from "drizzle-orm";

/**
 * Every application a squad is given by name, as (squad_id, application_id) rows: the ones
 * granted to the squad itself, and the ones assigned to any tribe the squad sits under.
 *
 * Used in place of a bare squad_application wherever access is decided, so a tribe assignment
 * reaches people through exactly the same paths as a squad's own grant: the application axis,
 * the estates a squad brings with it, the "has any access" test and the reach counts. Groups
 * are separate (squad_group) and are not part of this set.
 *
 * Interpolate it in a FROM clause and give it an alias: ${SQUAD_APPLICATIONS} sa.
 */
export const SQUAD_APPLICATIONS = sql`(
  SELECT squad_id, application_id FROM squad_application
  UNION
  SELECT st.squad_id, ta.application_id
    FROM squad_tribe st
    JOIN tribe_application ta ON ta.tribe_id = st.tribe_id
)`;

/**
 * Everyone a squad counts as its people, as (squad_id, user_id, is_lead) rows: its members, and
 * the managers of any tribe the squad sits under, who count as its leads.
 *
 * Used in place of a bare squad_member wherever access or leadership is decided, so a tribe
 * manager reads, sees My teams for and accepts risks on exactly what a lead of each of the
 * tribe's squads would - one rule, not a second one to keep in step.
 *
 * Interpolate it in a FROM clause and give it an alias: ${SQUAD_PEOPLE} sm.
 */
export const SQUAD_PEOPLE = sql`(
  SELECT squad_id, user_id, is_lead FROM squad_member
  UNION
  SELECT st.squad_id, tm.user_id, TRUE AS is_lead
    FROM tribe_manager tm
    JOIN squad_tribe st ON st.tribe_id = tm.tribe_id
)`;

/**
 * Applications assigned straight to a tribe its managers manage, as (user_id, application_id):
 * a manager reaches these even when the tribe has no squad yet.
 */
export const MANAGED_TRIBE_APPLICATIONS = sql`(
  SELECT tm.user_id, ta.application_id
    FROM tribe_manager tm
    JOIN tribe_application ta ON ta.tribe_id = tm.tribe_id
)`;
