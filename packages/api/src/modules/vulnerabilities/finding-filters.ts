import { sql, type SQL } from "drizzle-orm";
import type { FindingsQuery } from "@sbom/shared";
import { attackVectorCondition, cvssMetricConditions, cvssVersionCondition, NO_PREREQUISITES_CONDITION } from "./attack-vector.js";
import { scopePredicate } from "./scope.js";

/**
 * The filters of a findings list as SQL over `c`, `cv` and `v`: one place for the flat list and the
 * table by package, so both always hold the same findings. Accepted risks are the caller's part.
 */
export function findingConditions(
  query: Pick<FindingsQuery, "scope" | "severity" | "fixable" | "knownExploited" | "attackVector" | "noPrerequisites" | "cvss" | "cvssVersion" | "search">,
): SQL[] {
  const conditions: SQL[] = [scopePredicate(query.scope)];
  const severities = query.severity === undefined ? [] : Array.isArray(query.severity) ? query.severity : [query.severity];
  if (severities.length > 0) conditions.push(sql`cv.severity = ANY(${sql.param(severities)}::text[])`);
  if (query.fixable === true) conditions.push(sql`cv.fix_state = 'fixed'`);
  if (query.fixable === false) conditions.push(sql`cv.fix_state <> 'fixed'`);
  if (query.knownExploited === true) conditions.push(sql`v.known_exploited`);
  const attack = attackVectorCondition(query.attackVector);
  if (attack) conditions.push(attack);
  if (query.noPrerequisites === true) conditions.push(NO_PREREQUISITES_CONDITION);
  conditions.push(...cvssMetricConditions(query.cvss));
  const version = cvssVersionCondition(query.cvssVersion);
  if (version) conditions.push(version);
  if (query.search) {
    const like = `%${query.search.toLowerCase()}%`;
    conditions.push(sql`(
      lower(c.name) LIKE ${like}
      OR lower(v.id) LIKE ${like}
      OR EXISTS (SELECT 1 FROM unnest(v.aliases) AS a WHERE lower(a) LIKE ${like})
    )`);
  }
  return conditions;
}
