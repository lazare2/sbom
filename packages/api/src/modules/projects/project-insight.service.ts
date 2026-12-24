import { sql, type SQL } from "drizzle-orm";
import type {
  ProjectRepositoryRef,
  OverviewEnvironment,
  ProjectDetail,
  ProjectFinding,
  ProjectFindingState,
  ProjectMatrixRow,
  PromotionDiff,
  PromotionFindingRef,
  PromotionSide,
  VulnSeverity,
} from "@sbom/shared";
import { SEVERITY_ORDER, shownId } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { BadRequestError, NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { DiffService } from "../diff/diff.service.js";
import { comparePromotion, type EnvironmentService, type ReadAccess } from "../environments/environment.service.js";
import { comparableMethods, movement, type Seen } from "../source/compare.js";
import { BASE_IMAGE_PREDICATE, NOT_SUPPRESSED } from "../vulnerabilities/scope.js";

interface FindingRow {
  instance_id: string;
  environment_id: string;
  vulnerability_id: string;
  aliases: string[] | null;
  severity: VulnSeverity;
  summary: string | null;
  known_exploited: boolean;
  side: "app" | "os";
  package_name: string;
  package_version: string | null;
  in_image: boolean;
  in_source: boolean;
}

/**
 * One project seen across its environments: its findings listed once, and what a promotion
 * from one environment into another would change.
 *
 * Both read each environment's current build (the project's latest scan) and nothing older,
 * because "where does this stand" is a question about what runs now.
 */
export class ProjectInsightService {
  constructor(
    private readonly deps: {
      db: Database;
      environments: EnvironmentService;
      diff: DiffService;
    },
  ) {}

  async detail(projectId: string, access: ReadAccess, staleInterval: SQL, scanning: boolean): Promise<ProjectDetail> {
    const row = await this.row(projectId, access, staleInterval, scanning);
    const findings = scanning ? await this.findingsAcross(row.project, row.environments) : null;
    const repositories = rowsOf(
      await this.deps.db.execute<Row<ProjectRepositoryRef>>(sql`
        SELECT pr.id, rs.name AS "serverName", pr.path, pr.web_url AS "webUrl", pr.state
          FROM project_repository pr JOIN repository_server rs ON rs.id = pr.server_id
         WHERE pr.project_id = ${row.project.projectId}::uuid
         ORDER BY lower(pr.path)
      `),
    );
    return { project: row.project, environments: row.environments, findings, repositories };
  }

  async promotion(
    projectId: string,
    fromEnvironmentId: string,
    toEnvironmentId: string,
    access: ReadAccess,
    staleInterval: SQL,
    scanning: boolean,
  ): Promise<PromotionDiff> {
    if (fromEnvironmentId === toEnvironmentId) throw new BadRequestError("Choose two different environments.");
    const { project, environments } = await this.row(projectId, access, staleInterval, scanning);
    const incoming = await this.side(project, environments, fromEnvironmentId);
    const current = await this.side(project, environments, toEnvironmentId);

    const packages = await this.deps.diff.componentDelta(current.scan.id, incoming.scan.id, false);
    let findings: PromotionDiff["findings"] = null;
    if (scanning) {
      const rows = await this.findingRows(project.projectId, [current.instanceId, incoming.instanceId]);
      const now = refsOf(rows.filter((r) => r.instance_id === current.instanceId));
      const next = refsOf(rows.filter((r) => r.instance_id === incoming.instanceId));
      const seenIn = (instanceId: string) => {
        const seen = new Map<string, Seen>();
        for (const r of rows.filter((x) => x.instance_id === instanceId)) {
          const s = seen.get(r.vulnerability_id) ?? { image: false, source: false };
          seen.set(r.vulnerability_id, { image: s.image || r.in_image, source: s.source || r.in_source });
        }
        return seen;
      };
      const [seenNow, seenNext] = [seenIn(current.instanceId), seenIn(incoming.instanceId)];
      const [methodNow, methodNext] = await Promise.all([this.methodOf(current.scan.id), this.methodOf(incoming.scan.id)]);
      const alike = comparableMethods(methodNow, methodNext);
      const moved = (id: string) => {
        const before = seenNow.get(id) ?? null;
        return movement(seenNext.get(id) ?? null, before, methodNow === null ? null : before, alike);
      };
      const which = (refs: Map<string, PromotionFindingRef>, m: ReturnType<typeof movement>) => [...refs.values()].filter((f) => moved(f.vulnerabilityId) === m);
      findings = {
        fixed: sortRefs(which(now, "gone")),
        introduced: sortRefs(which(next, "added")),
        unchanged: which(now, "unchanged").length,
        newlyVisible: sortRefs(which(next, "newly_visible")),
        notChecked: which(now, "not_checked").length,
      };
    }

    return {
      project: { id: project.projectId, name: project.name },
      current,
      incoming,
      // The matrix's own rule: same commit, else same image.
      sameBuild:
        comparePromotion({ build: { ...current.scan, branch: null } }, { build: { ...incoming.scan, branch: null } }) === "same",
      packages,
      findings,
    };
  }

  // -------------------------------------------------------------------------

  /** The project's matrix row, or 404 when the caller cannot see it (or it does not exist). */
  private async row(
    projectId: string,
    access: ReadAccess,
    staleInterval: SQL,
    scanning: boolean,
  ): Promise<{ project: ProjectMatrixRow; environments: OverviewEnvironment[] }> {
    const matrix = await this.deps.environments.projectMatrix(access, staleInterval, scanning, {}, projectId);
    const project = matrix.projects[0];
    if (!project) throw new NotFoundError("Project");
    return { project, environments: matrix.environments };
  }

  private async side(project: ProjectMatrixRow, environments: OverviewEnvironment[], environmentId: string): Promise<PromotionSide> {
    const env = environments.find((e) => e.id === environmentId);
    const cell = project.cells.find((c) => c.environmentId === environmentId);
    if (!env || !cell) throw new BadRequestError(`${project.name} is not deployed to ${env?.name ?? "that environment"}.`);
    const scan = rowsOf(
      await this.deps.db.execute<
        Row<{ id: string; created_at: Date | string; commit_sha: string | null; build_number: string | null; image_ref: string | null }>
      >(sql`
        SELECT s.id, s.created_at, s.commit_sha, s.build_number, s.image_ref
          FROM project_instance a JOIN scan s ON s.id = a.latest_scan_id
         WHERE a.id = ${cell.instanceId}::uuid
      `),
    )[0];
    if (!scan) throw new BadRequestError(`${project.name} has no build in ${env.name} yet.`);
    return {
      environmentId: env.id,
      environmentName: env.name,
      instanceId: cell.instanceId,
      scan: {
        id: scan.id,
        createdAt: new Date(scan.created_at).toISOString(),
        commitSha: scan.commit_sha,
        buildNumber: scan.build_number,
        imageRef: scan.image_ref,
      },
    };
  }

  private async methodOf(scanId: string): Promise<string | null> {
    const rows = await this.deps.db.execute<Row<{ method: string | null }>>(sql`SELECT method FROM scan_source WHERE scan_id = ${scanId}::uuid`);
    return rowsOf(rows)[0]?.method ?? null;
  }

  /** Open (not accepted) findings in the current build of each given project of the project. */
  private async findingRows(projectId: string, instanceIds: string[] | null): Promise<FindingRow[]> {
    const only = instanceIds ? sql`AND a.id = ANY(${sql.param(instanceIds)}::uuid[])` : sql``;
    return rowsOf(
      await this.deps.db.execute<Row<FindingRow>>(sql`
        SELECT DISTINCT a.id AS instance_id, a.environment_id, v.id AS vulnerability_id, v.aliases, cv.severity, v.summary,
               v.known_exploited,
               CASE WHEN ${BASE_IMAGE_PREDICATE} THEN 'os' ELSE 'app' END AS side,
               c.name AS package_name, c.version AS package_version, sc.in_image, sc.source_paths IS NOT NULL AS in_source
          FROM project_instance a
          JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
          JOIN component c ON c.id = sc.component_id
          JOIN component_vulnerability cv ON cv.component_id = c.id
          JOIN vulnerability v ON v.id = cv.vulnerability_id
         WHERE a.project_id = ${projectId}::uuid ${only}
           AND ${NOT_SUPPRESSED}
      `),
    );
  }

  private async findingsAcross(project: ProjectMatrixRow, environments: OverviewEnvironment[]): Promise<ProjectFinding[]> {
    // Only the instances the caller can see: the matrix row already holds exactly those.
    const visible = project.cells.map((c) => c.instanceId);
    if (visible.length === 0) return [];
    const rows = await this.findingRows(project.projectId, visible);
    const stage = new Map(environments.map((e, i) => [e.id, i]));
    const deployed = project.cells.map((c) => c.environmentId).sort((a, b) => (stage.get(a) ?? 0) - (stage.get(b) ?? 0));
    const downstream = deployed[deployed.length - 1];

    const byVuln = new Map<string, ProjectFinding>();
    for (const r of rows) {
      let f = byVuln.get(r.vulnerability_id);
      if (!f) {
        f = {
          vulnerabilityId: r.vulnerability_id,
          aliases: r.aliases ?? [],
          severity: r.severity,
          summary: r.summary,
          knownExploited: r.known_exploited === true,
          side: r.side,
          presentIn: [],
          packages: [],
          state: "everywhere",
        };
        byVuln.set(r.vulnerability_id, f);
      }
      // One row per vulnerability over all its packages: the highest of them.
      if (SEVERITY_ORDER[r.severity] > SEVERITY_ORDER[f.severity]) f.severity = r.severity;
      if (!f.presentIn.includes(r.environment_id)) f.presentIn.push(r.environment_id);
      f.packages.push({ environmentId: r.environment_id, name: r.package_name, version: r.package_version });
    }

    for (const f of byVuln.values()) {
      f.presentIn.sort((a, b) => (stage.get(a) ?? 0) - (stage.get(b) ?? 0));
      f.packages.sort((a, b) => (stage.get(a.environmentId) ?? 0) - (stage.get(b.environmentId) ?? 0));
      f.state = stateOf(f.presentIn, deployed, downstream);
    }
    return [...byVuln.values()].sort(
      (a, b) =>
        STATE_ORDER[a.state] - STATE_ORDER[b.state] ||
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        shownId(a).localeCompare(shownId(b)),
    );
  }
}

/** Fixes waiting for a promotion first: they are the cheapest risk to remove. */
const STATE_ORDER: Record<ProjectFindingState, number> = {
  "fixed-not-deployed": 0,
  everywhere: 1,
  "not-yet-downstream": 2,
};

export function stateOf(presentIn: string[], deployed: string[], downstream: string | undefined): ProjectFindingState {
  if (presentIn.length === deployed.length) return "everywhere";
  if (downstream && presentIn.includes(downstream)) return "fixed-not-deployed";
  return "not-yet-downstream";
}

function refsOf(rows: FindingRow[]): Map<string, PromotionFindingRef> {
  const out = new Map<string, PromotionFindingRef>();
  for (const r of rows) {
    const known = out.get(r.vulnerability_id);
    if (known && SEVERITY_ORDER[known.severity] >= SEVERITY_ORDER[r.severity]) continue;
    out.set(r.vulnerability_id, {
      vulnerabilityId: r.vulnerability_id,
      aliases: r.aliases ?? [],
      severity: r.severity,
      summary: r.summary,
      knownExploited: r.known_exploited === true,
      side: r.side,
      package: r.package_version ? `${r.package_name}@${r.package_version}` : r.package_name,
    });
  }
  return out;
}

function sortRefs(refs: PromotionFindingRef[]): PromotionFindingRef[] {
  return refs.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || shownId(a).localeCompare(shownId(b)));
}
