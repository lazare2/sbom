import { sql } from "drizzle-orm";
import {
  PROJECT_STATUS_RANK,
  projectStatus,
  type ActionPlanResponse,
  type MyProject,
  type MyProjectsResponse,
  type ProjectUrgencyCounts,
} from "@sbom/shared";
import type { AppContext } from "../../context.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import { instanceInScope, type ReadAccess, type ReadScope } from "../environments/environment.service.js";
import { SQUAD_PROJECTS, SQUAD_PEOPLE } from "../squads/reach.js";
import { EMPTY_URGENCY_COUNTS } from "../platform/registry.js";
import { isLeadOf } from "../squads/leads.js";

const DAY_MS = 24 * 60 * 60 * 1000;

function daysSince(iso: string | null): number | null {
  if (!iso) return null;
  return Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / DAY_MS));
}

/**
 * The developer view: a person's own projects with a status in words, and one project's plan.
 *
 * "Own" means reached through the person's squads or granted to them directly (a project or
 * a group). It is always inside what they may read - the selected environment and their
 * visibility - so an administrator's unrestricted access does not turn every project into theirs.
 */
export class DeveloperService {
  constructor(private readonly ctx: AppContext) {}

  async myProjects(user: { id: string; role: string }, scope: ReadScope): Promise<MyProjectsResponse> {
    const { db } = this.ctx;
    const userId = user.id;
    const membership = await db.execute<Row<{ any: boolean }>>(sql`
      SELECT (EXISTS (SELECT 1 FROM ${SQUAD_PEOPLE} sm WHERE sm.user_id = ${userId}::uuid)
           OR EXISTS (SELECT 1 FROM user_project WHERE user_id = ${userId}::uuid)
           OR EXISTS (SELECT 1 FROM user_group WHERE user_id = ${userId}::uuid)) AS any
    `);
    const hasMembership = rowsOf(membership)[0]?.any === true;
    // An administrator on no squad and with no grant sees every project, as on My teams;
    // otherwise the page would be empty for exactly the person who can see everything.
    const viewAs: MyProjectsResponse["viewAs"] = !hasMembership && user.role === "admin" ? "admin" : "member";
    const stale = await this.ctx.settings.staleInterval();
    const rows = await db.execute<
      Row<{
        id: string;
        name: string;
        last_scan_at: string | Date | null;
        is_stale: boolean;
        squads: string[] | null;
        direct: boolean;
      }>
    >(sql`
      SELECT * FROM (
        SELECT a.id, a.name, a.last_scan_at,
               (a.last_scan_at IS NOT NULL AND a.last_scan_at < now() - ${stale}) AS is_stale,
               (SELECT array_agg(DISTINCT s.name ORDER BY s.name)
                  FROM ${SQUAD_PEOPLE} sm JOIN squad s ON s.id = sm.squad_id
                 WHERE sm.user_id = ${userId}::uuid
                   AND (EXISTS (SELECT 1 FROM ${SQUAD_PROJECTS} sa
                                 WHERE sa.squad_id = sm.squad_id AND sa.project_id = a.project_id)
                        OR EXISTS (SELECT 1 FROM squad_group sg
                                     JOIN project_group_member gm ON gm.group_id = sg.group_id
                                    WHERE sg.squad_id = sm.squad_id AND gm.project_id = a.project_id))
               ) AS squads,
               (EXISTS (SELECT 1 FROM user_project ua
                         WHERE ua.user_id = ${userId}::uuid AND ua.project_id = a.project_id)
                OR EXISTS (SELECT 1 FROM user_group ug
                             JOIN project_group_member gm ON gm.group_id = ug.group_id
                            WHERE ug.user_id = ${userId}::uuid AND gm.project_id = a.project_id)
               ) AS direct
          FROM project_instance a
         WHERE a.status <> 'inactive'
           AND ${instanceInScope("a", scope)}
      ) mine
      WHERE ${viewAs === "admin" ? sql`TRUE` : sql`mine.squads IS NOT NULL OR mine.direct`}
    `);
    const list = rowsOf(rows);

    const visits = await this.visitsOf(userId, list.map((r) => r.id));
    const counts = await this.ctx.modules.urgencyCounts(this.ctx, list.map((r) => r.id), visits);
    // Asked of the setting: the malicious-package module adds counts of its own.
    const scanningOff = !(await this.ctx.settings.vulnScanningEnabled());
    const projects: MyProject[] = list.map((r) => {
      const lastBuildAt = r.last_scan_at === null ? null : new Date(r.last_scan_at).toISOString();
      const c: ProjectUrgencyCounts = counts?.get(r.id) ?? { ...EMPTY_URGENCY_COUNTS };
      const { status, reason } = projectStatus({
        counts: c,
        hasBuild: lastBuildAt !== null,
        stale: r.is_stale === true,
        daysSinceBuild: daysSince(lastBuildAt),
        scanningOff,
      });
      const via =
        viewAs === "admin"
          ? ["administrator"]
          : [...(r.squads ?? []).map((s) => `squad ${s}`), ...(r.direct ? ["granted to you"] : [])];
      return { instanceId: r.id, name: r.name, status, reason, lastBuildAt, counts: c, via };
    });
    projects.sort(
      (a, b) =>
        PROJECT_STATUS_RANK[a.status] - PROJECT_STATUS_RANK[b.status] ||
        b.counts.now - a.counts.now ||
        b.counts.soon - a.counts.soon ||
        a.name.localeCompare(b.name),
    );
    return { projects, hasMembership, viewAs };
  }

  /**
   * One project's status and action plan. 404 when it is outside the caller's access.
   *
   * Records the visit. "New" is measured from the visit before this one; `since` lets the page
   * keep measuring from the same point while it is open, rather than every refresh clearing the
   * marks it has just shown.
   */
  async actionPlan(
    instanceId: string,
    user: { id: string; role: string },
    access: ReadAccess,
    since?: Date,
  ): Promise<ActionPlanResponse> {
    const app = await this.ctx.projects.getById(instanceId, access);
    const stored = (await this.visitsOf(user.id, [instanceId])).get(instanceId) ?? null;
    const previous = since ?? stored;
    const visits = new Map<string, Date>(previous ? [[instanceId, previous]] : []);

    const counts = await this.ctx.modules.urgencyCounts(this.ctx, [instanceId], visits);
    const c = counts?.get(instanceId) ?? { ...EMPTY_URGENCY_COUNTS };
    const { status, reason } = projectStatus({
      counts: c,
      hasBuild: app.lastScanAt !== null,
      stale: app.isStale,
      daysSinceBuild: daysSince(app.lastScanAt),
      scanningOff: !(await this.ctx.settings.vulnScanningEnabled()),
    });
    // The registry checks access again before asking any module; cheap, and it keeps the rule
    // in one place for every caller.
    let checking = false;
    const items = await this.ctx.modules.actionPlan(this.ctx, instanceId, access, previous, {
      onChecking: () => {
        checking = true;
      },
    });
    const canAcceptRisk = user.role === "admin" || (await isLeadOf(this.ctx.db, user.id, instanceId));
    const targets = await this.ctx.settings.getTargetDates();

    await this.ctx.db.execute(sql`
      INSERT INTO project_visit (user_id, project_id, visited_at)
      SELECT ${user.id}::uuid, project_id, now() FROM project_instance WHERE id = ${instanceId}::uuid
      ON CONFLICT (user_id, project_id) DO UPDATE SET visited_at = now()
    `);

    return {
      instanceId,
      name: app.name,
      previousVisitAt: previous?.toISOString() ?? null,
      canAcceptRisk,
      targets,
      status,
      reason,
      counts: c,
      lastBuildAt: app.lastScanAt,
      checking,
      items,
    };
  }

  /** The caller's previous visit to each project, where there was one. */
  private async visitsOf(userId: string, instanceIds: readonly string[]): Promise<Map<string, Date>> {
    if (instanceIds.length === 0) return new Map();
    const rows = await this.ctx.db.execute<Row<{ instance_id: string; visited_at: string | Date }>>(sql`
      -- Visits are per project, so a visit in any environment counts for every instance.
      SELECT a.id AS instance_id, v.visited_at
        FROM project_visit v JOIN project_instance a ON a.project_id = v.project_id
       WHERE v.user_id = ${userId}::uuid AND a.id = ANY(${sql.param([...instanceIds])}::uuid[])
    `);
    return new Map(rowsOf(rows).map((r) => [r.instance_id, new Date(r.visited_at)]));
  }
}
