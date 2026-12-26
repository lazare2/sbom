import { findingsOfPackages, fixesForAll } from "../vulnerabilities/package-fixes.js";
import type { WalkStored } from "../vulnerabilities/fix-advisor.js";
import { listCapSql } from "../../lib/list-detail.js";
import { sql, type SQL } from "drizzle-orm";
import {
  EXPANDABLE_LIST_CAP,
  staysOpenText,
  type AnalyticsReport,
  type AttentionPackage,
  type AttentionSettings,
  type BuildDeltaPair,
  type FragmentationTrend,
  type ProjectProgress,
  type TeamFilter,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { ReadScope } from "../environments/environment.service.js";
import { filteredProjects } from "../inventory/team-filter.js";
import { highestSeverity, APP_DEPENDENCY_PREDICATE, BASE_IMAGE_PREDICATE, NOT_SUPPRESSED, shownAdvisoryId } from "../vulnerabilities/scope.js";
import { checkedUpTo, comparableMethodsSql, methodOf, movementSql } from "../source/compare.js";
import {
  attentionProjects,
  baselineBuild,
  buildCadence,
  buildDeltaSection,
  buildPairs,
  MOVEMENTS,
  projectBuildDeltas,
  rollup,
  sameBasis,
  windowMovement,
  zeroPair,
  type BuildFact,
  type BuildPair,
  type CurrentRiskFacts,
} from "./progress.js";

/**
 * How many builds before the window are fetched per project.
 *
 * Enough to find the baseline and the previous distinct build behind a short run of identical
 * rebuilds, without reading a project's whole history. A longer run of byte-identical rebuilds
 * just before the window would leave its first in-window build unpaired, which costs one
 * comparison and is stated nowhere else because it changes no figure by more than that.
 */
const BUILDS_BEFORE_WINDOW = 6;

/** Rows in the package ranking and the fragmentation trend. */
const PACKAGE_LIMIT = 25;

const CAP = (): SQL => listCapSql();

/**
 * The progress half of Analytics: how each project's vulnerabilities moved from build to build,
 * how often it builds, and which projects and packages need attention.
 *
 * Every query starts from the projects the reader may see in one estate, narrowed by the
 * team filter, never inactive. Findings are judged by today's database throughout and exclude
 * accepted risks through the shared predicate.
 */
export class ProgressService {
  constructor(private readonly deps: { db: Database; walk?: WalkStored }) {}

  async sections(args: {
    scope: ReadScope;
    filter: TeamFilter;
    periodStart: Date;
    now: Date;
    settings: AttentionSettings;
    vulnEnabled: boolean;
  }): Promise<Pick<AnalyticsReport, "progress" | "attention" | "buildDeltas">> {
    const { scope, filter, periodStart, now, settings, vulnEnabled } = args;
    const apps = filteredProjects(scope, filter);

    const projects = await this.projects(apps);
    const cadenceStart = new Date(now.getTime() - settings.cadenceWindowDays * 86_400_000);
    const cutoff = cadenceStart < periodStart ? cadenceStart : periodStart;
    const builds = await this.builds(apps, cutoff);

    const byApp = new Map<string, BuildFact[]>();
    for (const b of builds) {
      const list = byApp.get(b.instanceId) ?? [];
      list.push(b);
      byApp.set(b.instanceId, list);
    }

    // Pairs per project, and the comparable ones the findings query has to look at.
    const pairsByApp = new Map<string, BuildPair[]>();
    let identicalSkipped = 0;
    for (const p of projects) {
      const { pairs, identicalSkippedInWindow } = buildPairs(byApp.get(p.id) ?? [], periodStart);
      pairsByApp.set(p.id, pairs);
      identicalSkipped += identicalSkippedInWindow;
    }
    const wanted = [...pairsByApp.values()].flat().filter((p) => p.comparable && (p.inWindow || p.isLast));

    const [deltas, fixTimes, risk] = vulnEnabled
      ? await Promise.all([
          this.pairDeltas(wanted),
          this.fixTimes(wanted.filter((p) => p.inWindow)),
          this.currentRisk(apps, now),
        ])
      : [new Map<string, BuildDeltaPair>(), new Map<string, { mean: number; count: number }>(), new Map<string, CurrentRiskFacts>()];

    // Where the first and the last figure were measured in different ways, only their image parts are compared.
    const mixed = projects.flatMap((p) => {
      const appBuilds = byApp.get(p.id) ?? [];
      const baseline = baselineBuild(appBuilds, periodStart);
      const latest = appBuilds.find((b) => b.scanId === p.latestScanId);
      return baseline && latest && !sameBasis(baseline, latest) ? [{ id: p.id, before: baseline.scanId, now: latest.scanId }] : [];
    });
    const imageOnly = vulnEnabled ? await this.criticalHighInImage(mixed.flatMap((m) => [m.before, m.now])) : new Map<string, number>();
    const mixedOf = new Map(mixed.map((m) => [m.id, m]));

    const progress: ProjectProgress[] = projects.map((p) => {
      const appBuilds = byApp.get(p.id) ?? [];
      const pairs = pairsByApp.get(p.id) ?? [];
      const movement = windowMovement(pairs, deltas);
      const baseline = baselineBuild(appBuilds, periodStart);
      const m = mixedOf.get(p.id);
      const openCH = p.openCritical === null || p.openHigh === null ? null : m ? (imageOnly.get(m.now) ?? 0) : p.openCritical + p.openHigh;
      const startCH = baseline?.criticalHigh == null ? null : m ? (imageOnly.get(m.before) ?? 0) : baseline.criticalHigh;
      const timing = fixTimes.get(p.id);
      return {
        instanceId: p.id,
        name: p.name,
        status: p.status,
        squads: p.squads,
        tribes: p.tribes,
        builds: buildCadence(appBuilds, now, periodStart, settings.cadenceWindowDays),
        vulnerabilities: vulnEnabled
          ? {
              comparedBuilds: movement.compared,
              fixed: movement.fixed,
              introduced: movement.introduced,
              net: movement.introduced - movement.fixed,
              fixedCriticalHigh: movement.fixedCH,
              introducedCriticalHigh: movement.introducedCH,
              openCritical: p.openCritical,
              openHigh: p.openHigh,
              criticalHighAtStart: startCH,
              criticalHighChange: openCH !== null && startCH !== null ? openCH - startCH : null,
              criticalHighImageOnly: m !== undefined,
              meanDaysToFix: timing ? timing.mean : null,
              fixesTimed: timing?.count ?? 0,
            }
          : null,
      };
    });

    const flaggedProjects = attentionProjects(progress, risk, settings);
    const flagged = new Set(flaggedProjects.map((p) => p.instanceId));

    const [packages, fragmentationRising] = await Promise.all([
      vulnEnabled ? this.attentionPackages(apps) : Promise.resolve([]),
      this.fragmentationRising(
        apps,
        projects.flatMap((p) => {
          const baseline = baselineBuild(byApp.get(p.id) ?? [], periodStart);
          return baseline && p.latestScanId && baseline.scanId !== p.latestScanId
            ? [{ before: baseline.scanId, now: p.latestScanId, imageOnly: mixedOf.has(p.id) }]
            : [];
        }),
      ),
    ]);

    return {
      progress: {
        projects: progress,
        squads: rollup(progress, "squads", flagged),
        tribes: rollup(progress, "tribes", flagged),
      },
      attention: { projects: flaggedProjects, packages, fragmentationRising },
      buildDeltas: vulnEnabled
        ? buildDeltaSection(
            projects.map((p) => projectBuildDeltas(p.id, p.name, pairsByApp.get(p.id) ?? [], deltas)),
            identicalSkipped,
          )
        : null,
    };
  }

  /** The projects in scope, with their squads, tribes and current open critical / high. */
  private async projects(apps: SQL) {
    const rows = await this.deps.db.execute<Row<ProjectRow>>(sql`
      SELECT a.id, a.name, a.status, a.latest_scan_id,
             coalesce((SELECT array_agg(s.name ORDER BY s.name) FROM squad_project sa
                        JOIN squad s ON s.id = sa.squad_id WHERE sa.project_id = a.project_id), '{}') AS squads,
             coalesce((SELECT array_agg(t.name ORDER BY t.name) FROM tribe_project ta
                        JOIN tribe t ON t.id = ta.tribe_id WHERE ta.project_id = a.project_id), '{}') AS tribes,
             vs.app_critical + vs.os_critical AS open_critical,
             vs.app_high + vs.os_high AS open_high
      FROM project_instance a
      LEFT JOIN scan_vuln_summary vs ON vs.scan_id = a.latest_scan_id
      WHERE a.status <> 'inactive' AND ${apps}
      ORDER BY lower(a.name)
    `);
    return rowsOf(rows).map((r) => ({
      id: r.id,
      name: r.name,
      status: r.status,
      latestScanId: r.latest_scan_id,
      squads: r.squads ?? [],
      tribes: r.tribes ?? [],
      openCritical: r.open_critical === null ? null : Number(r.open_critical),
      openHigh: r.open_high === null ? null : Number(r.open_high),
    }));
  }

  /**
   * Builds since the cutoff, plus the few just before it.
   *
   * `criticalHigh` reads the summary's live columns, which move with every database update -
   * so a build's figure is what today's database says about it, the same basis as the pair
   * comparisons, never a mix of what was known then and what is known now.
   */
  private async builds(apps: SQL, cutoff: Date): Promise<BuildFact[]> {
    const rows = await this.deps.db.execute<Row<BuildRow>>(sql`
      WITH ranked AS (
        SELECT s.id, s.instance_id, s.created_at, s.sbom_sha256, s.build_number,
               row_number() OVER (
                 PARTITION BY s.instance_id, (s.created_at >= ${cutoff})
                 ORDER BY s.created_at DESC, s.id DESC
               ) AS rn
        FROM scan s
        JOIN project_instance a ON a.id = s.instance_id
        WHERE a.status <> 'inactive' AND ${apps}
      )
      SELECT r.id, r.instance_id, r.created_at, r.sbom_sha256, r.build_number,
             (vs.scan_id IS NOT NULL) AS assessed, src.method AS source_method,
             CASE WHEN src.method IS NOT NULL THEN (
               SELECT string_agg(l.path || '=' || l.blob_key, ' ' ORDER BY l.path) FROM source_lock_file l JOIN scan ls ON ls.id = r.id
                WHERE l.server_id = src.server_id AND l.repo_id = src.repo_id AND l.commit_sha = lower(ls.commit_sha) AND l.path = ANY(src.lock_files)
             ) END AS source_list,
             vs.app_critical + vs.app_high + vs.os_critical + vs.os_high AS critical_high
      FROM ranked r
      LEFT JOIN scan_vuln_summary vs ON vs.scan_id = r.id
      LEFT JOIN scan_source src ON src.scan_id = r.id
      WHERE r.created_at >= ${cutoff} OR r.rn <= ${BUILDS_BEFORE_WINDOW}
    `);
    return rowsOf(rows).map((r) => ({
      instanceId: r.instance_id,
      scanId: r.id,
      createdAt: new Date(r.created_at),
      sha: r.sbom_sha256,
      buildNumber: r.build_number,
      assessed: r.assessed === true,
      criticalHigh: r.critical_high === null ? null : Number(r.critical_high),
      sourceMethod: r.source_method,
      sourceList: r.source_list,
    }));
  }

  /** Critical and high findings in the image part of these builds, counted as the build figures are. */
  private async criticalHighInImage(scanIds: string[]): Promise<Map<string, number>> {
    if (scanIds.length === 0) return new Map();
    const rows = await this.deps.db.execute<Row<{ scan_id: string; n: number | string }>>(sql`
      SELECT sc.scan_id, count(*) AS n
      FROM scan_component sc
      JOIN component c ON c.id = sc.component_id
      JOIN component_vulnerability cv ON cv.component_id = c.id AND cv.severity IN ('critical', 'high')
      JOIN vulnerability v ON v.id = cv.vulnerability_id
      JOIN project_instance a ON a.id = sc.instance_id
      WHERE sc.scan_id = ANY(${sql.param([...new Set(scanIds)])}::uuid[]) AND sc.in_image AND ${NOT_SUPPRESSED}
      GROUP BY sc.scan_id`);
    return new Map(rowsOf(rows).map((r) => [r.scan_id, Number(r.n)]));
  }

  /**
   * Fixed / introduced / unchanged per build pair, both halves, keyed by the later build.
   *
   * A finding's identity is the package name within its ecosystem plus the advisory, so
   * upgrading 2.14.0 to 2.14.1 while still affected is *unchanged* rather than one fixed and one
   * introduced. Collapsing to that identity happens per build (`DISTINCT`), after the
   * accepted-risk rule has been applied to the exact component it names.
   */
  private async pairDeltas(pairs: readonly BuildPair[]): Promise<Map<string, BuildDeltaPair>> {
    const out = new Map<string, BuildDeltaPair>();
    if (pairs.length === 0) return out;

    const counts: SQL[] = [];
    for (const half of ["app", "os"] as const) {
      const isOs = half === "os" ? sql`is_os` : sql`NOT is_os`;
      for (const [movement, cond] of [
        ["fixed", sql`movement = 'gone'`],
        ["introduced", sql`movement = 'added'`],
        ["unchanged", sql`movement = 'unchanged'`],
        ["newlyVisible", sql`movement = 'newly_visible'`],
        ["notChecked", sql`movement = 'not_checked'`],
      ] as const) {
        counts.push(sql`count(*) FILTER (WHERE ${isOs} AND ${cond})::int AS ${sql.raw(`"${half}_${movement}_total"`)}`);
        counts.push(
          sql`count(*) FILTER (WHERE ${isOs} AND ${cond} AND severity = 'critical')::int AS ${sql.raw(`"${half}_${movement}_critical"`)}`,
        );
        counts.push(
          sql`count(*) FILTER (WHERE ${isOs} AND ${cond} AND severity = 'high')::int AS ${sql.raw(`"${half}_${movement}_high"`)}`,
        );
      }
    }

    const rows = await this.deps.db.execute<Row<Record<string, number | string>>>(sql`
      WITH ${keyedFindings(pairs)}
      SELECT to_scan, ${sql.join(counts, sql`, `)}
      FROM keyed
      GROUP BY to_scan
    `);

    for (const row of rowsOf(rows)) {
      const pair = zeroPair();
      for (const half of ["app", "os"] as const) {
        for (const movement of MOVEMENTS) {
          for (const level of ["total", "critical", "high"] as const) {
            pair[half][movement][level] = Number(row[`${half}_${movement}_${level}`] ?? 0);
          }
        }
      }
      out.set(String(row.to_scan), pair);
    }
    return out;
  }

  /**
   * Days to fix, per project: for every critical or high finding removed inside the window,
   * from the first build of this project that carried it to the build that removed it.
   */
  private async fixTimes(pairs: readonly BuildPair[]): Promise<Map<string, { mean: number; count: number }>> {
    const out = new Map<string, { mean: number; count: number }>();
    if (pairs.length === 0) return out;
    const rows = await this.deps.db.execute<Row<{ instance_id: string; mean_days: number | string; fixes: number | string }>>(sql`
      WITH ${keyedFindings(pairs)},
      fixed AS (
        SELECT k.to_scan, k.n, k.e, k.vid FROM keyed k
        WHERE k.movement = 'gone' AND k.severity IN ('critical', 'high')
      ),
      timed AS (
        SELECT s.instance_id,
               extract(epoch FROM (s.created_at - fs.first_seen)) / 86400 AS days
        FROM fixed x
        JOIN scan s ON s.id = x.to_scan
        CROSS JOIN LATERAL (
          SELECT min(sc.created_at) AS first_seen
          FROM component c2
          JOIN component_vulnerability cv2 ON cv2.component_id = c2.id AND cv2.vulnerability_id = x.vid
          JOIN scan_component sc ON sc.component_id = c2.id AND sc.instance_id = s.instance_id
          WHERE lower(c2.name) = x.n AND c2.ecosystem = x.e AND sc.created_at < s.created_at
        ) fs
        WHERE fs.first_seen IS NOT NULL
      )
      SELECT instance_id, avg(days) AS mean_days, count(*)::int AS fixes
      FROM timed GROUP BY instance_id
    `);
    for (const r of rowsOf(rows)) {
      out.set(r.instance_id, { mean: Math.round(Number(r.mean_days) * 10) / 10, count: Number(r.fixes) });
    }
    return out;
  }

  /**
   * What is open in each current build that a flag may name: known-exploited advisories, and
   * critical findings with a fix, with how long each has been open.
   *
   * "Open since" is the later of when this project first shipped the affected package and when
   * the finding was first recorded at all - an advisory published last week has not been
   * ignored for a year just because the package is old.
   */
  private async currentRisk(apps: SQL, now: Date): Promise<Map<string, CurrentRiskFacts>> {
    const shown = shownAdvisoryId(sql`v.id`, sql`v.aliases`);
    const [kevRows, critRows] = await Promise.all([
      this.deps.db.execute<Row<{ instance_id: string; ids: string[]; n: number | string }>>(sql`
        SELECT a.id AS instance_id,
               (array_agg(DISTINCT ${shown} ORDER BY ${shown}))[1:5] AS ids,
               count(DISTINCT v.id)::int AS n
        FROM project_instance a
        JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id AND v.known_exploited
        WHERE a.status <> 'inactive' AND ${apps} AND ${NOT_SUPPRESSED}
        GROUP BY a.id
      `),
      this.deps.db.execute<Row<{ instance_id: string; shown: string; package: string; open_since: Date | string }>>(sql`
        WITH open_findings AS (
          SELECT a.id AS instance_id, lower(c.name) AS n, c.ecosystem AS e, min(c.name) AS package,
                 v.id AS vid, ${shown} AS shown, min(cv.first_seen_at) AS known_since
          FROM project_instance a
          JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
          JOIN component c ON c.id = sc.component_id
          JOIN component_vulnerability cv ON cv.component_id = c.id AND cv.fix_state = 'fixed'
          JOIN vulnerability v ON v.id = cv.vulnerability_id AND cv.severity = 'critical'
          WHERE a.status <> 'inactive' AND ${apps} AND ${NOT_SUPPRESSED}
          GROUP BY a.id, lower(c.name), c.ecosystem, v.id, v.aliases
        )
        SELECT o.instance_id, o.shown, o.package,
               greatest(o.known_since, coalesce(fs.first_seen, o.known_since)) AS open_since
        FROM open_findings o
        CROSS JOIN LATERAL (
          SELECT min(sc.created_at) AS first_seen
          FROM component c2
          JOIN component_vulnerability cv2 ON cv2.component_id = c2.id AND cv2.vulnerability_id = o.vid
          JOIN scan_component sc ON sc.component_id = c2.id AND sc.instance_id = o.instance_id
          WHERE lower(c2.name) = o.n AND c2.ecosystem = o.e
        ) fs
      `),
    ]);

    const out = new Map<string, CurrentRiskFacts>();
    const entry = (id: string) => {
      let e = out.get(id);
      if (!e) {
        e = { knownExploited: null, criticalFixable: [] };
        out.set(id, e);
      }
      return e;
    };
    for (const r of rowsOf(kevRows)) {
      entry(r.instance_id).knownExploited = { count: Number(r.n), ids: r.ids ?? [] };
    }
    for (const r of rowsOf(critRows)) {
      entry(r.instance_id).criticalFixable.push({
        vulnerabilityId: r.shown,
        packageName: r.package,
        openDays: (now.getTime() - new Date(r.open_since).getTime()) / 86_400_000,
      });
    }
    return out;
  }

  /**
   * Application dependencies to upgrade first: critical or known-exploited advisories that have
   * a fixed version, ranked by how many projects one upgrade would clear.
   */
  private async attentionPackages(apps: SQL): Promise<AttentionPackage[]> {
    const rows = await this.deps.db.execute<Row<AttentionPackageRow>>(sql`
      SELECT lower(c.name) AS n, c.ecosystem, min(c.name) AS name,
             count(DISTINCT a.id)::int AS projects,
             (array_agg(DISTINCT a.name ORDER BY a.name))[1:${CAP()}] AS project_list,
             count(DISTINCT v.id) FILTER (WHERE cv.severity = 'critical')::int AS critical,
             count(DISTINCT v.id) FILTER (WHERE v.known_exploited)::int AS kev,
             count(DISTINCT coalesce(c.version, ''))::int AS versions,
             array_agg(DISTINCT c.id) AS components
      FROM project_instance a
      JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
      JOIN component c ON c.id = sc.component_id
      JOIN component_vulnerability cv ON cv.component_id = c.id AND cv.fix_state = 'fixed'
      JOIN vulnerability v ON v.id = cv.vulnerability_id
      WHERE a.status <> 'inactive' AND ${apps} AND ${APP_DEPENDENCY_PREDICATE} AND ${NOT_SUPPRESSED}
        AND (cv.severity = 'critical' OR v.known_exploited)
      GROUP BY lower(c.name), c.ecosystem
      ORDER BY projects DESC, kev DESC, critical DESC, lower(min(c.name)) ASC
      LIMIT ${PACKAGE_LIMIT}
    `);
    const findings = await findingsOfPackages(this.deps.db, rowsOf(rows).flatMap((r) => r.components.map(Number)));
    const fixes = await fixesForAll(
      new Map(rowsOf(rows).map((r) => [r, { all: r.components.flatMap((id) => findings.get(Number(id)) ?? []), listed: (f) => f.severity === "critical" || f.knownExploited }])),
      this.deps.walk,
    );
    return rowsOf(rows).map((r) => {
      const fix = fixes.get(r)!;
      const apps = Number(r.projects);
      const critical = Number(r.critical);
      const kev = Number(r.kev);
      const what = [
        critical > 0 ? `${critical} critical advisor${critical === 1 ? "y" : "ies"}` : null,
        kev > 0 ? `${kev} KEV` : null,
      ]
        .filter(Boolean)
        .join(" and ");
      return {
        name: r.name,
        ecosystem: r.ecosystem,
        projects: apps,
        projectList: r.project_list ?? [],
        critical,
        knownExploited: kev,
        versionsInUse: Number(r.versions),
        fixVersions: fix.versions.slice(-5),
        ...(fix.versions.length === 0 && fix.noFix ? { noFix: fix.noFix } : {}),
        ...(fix.majorUpgrade ? { majorUpgrade: true } : {}),
        ...(fix.staysOpen > 0 ? { staysOpen: fix.staysOpen } : {}),
        ...(fix.smallerSteps.length > 0 ? { smallerSteps: fix.smallerSteps } : {}),
        reason: `${what} with a fix available, in ${apps} project${apps === 1 ? "" : "s"}${fix.versions.length === 0 ? ", but no single version is known to clear every one that has a fix" : ` - one upgrade clears ${apps === 1 ? "it" : "all of them"}`}.${fix.staysOpen > 0 ? ` ${staysOpenText(fix.staysOpen)}` : ""}`,
      };
    });
  }

  /**
   * Application dependencies now run in more versions than at the start of the window, across
   * the projects that had a build on both sides - so a project onboarded mid-window cannot read
   * as fragmentation.
   */
  private async fragmentationRising(
    apps: SQL,
    pairs: Array<{ before: string; now: string; imageOnly: boolean }>,
  ): Promise<FragmentationTrend[]> {
    if (pairs.length === 0) return [];
    const rows = await this.deps.db.execute<Row<FragmentationRow>>(sql`
      WITH counted AS (
        SELECT sc.scan_id = ANY(${sql.param(pairs.map((p) => p.now))}::uuid[]) AS is_now,
               lower(c.name) AS n, c.ecosystem AS e, c.name, c.version, sc.instance_id
        FROM scan_component sc
        JOIN component c ON c.id = sc.component_id
        JOIN project_instance a ON a.id = sc.instance_id
        WHERE sc.scan_id = ANY(${sql.param([...pairs.map((p) => p.now), ...pairs.map((p) => p.before)])}::uuid[])
          AND ${apps} AND ${APP_DEPENDENCY_PREDICATE}
          -- Compared by the image alone where only one side had its source checked.
          AND (sc.in_image OR NOT sc.scan_id = ANY(${sql.param(pairs.filter((p) => p.imageOnly).flatMap((p) => [p.now, p.before]))}::uuid[]))
      )
      SELECT min(name) AS name, e AS ecosystem,
             count(DISTINCT coalesce(version, '')) FILTER (WHERE NOT is_now)::int AS v_before,
             count(DISTINCT coalesce(version, '')) FILTER (WHERE is_now)::int AS v_now,
             count(DISTINCT instance_id) FILTER (WHERE is_now)::int AS projects
      FROM counted
      GROUP BY n, e
      HAVING count(DISTINCT coalesce(version, '')) FILTER (WHERE is_now) > 1
         AND count(DISTINCT coalesce(version, '')) FILTER (WHERE is_now)
           > count(DISTINCT coalesce(version, '')) FILTER (WHERE NOT is_now)
      ORDER BY (count(DISTINCT coalesce(version, '')) FILTER (WHERE is_now)
              - count(DISTINCT coalesce(version, '')) FILTER (WHERE NOT is_now)) DESC,
               projects DESC, lower(min(name)) ASC
      LIMIT ${PACKAGE_LIMIT}
    `);
    return rowsOf(rows).map((r) => ({
      name: r.name,
      ecosystem: r.ecosystem,
      versionsAtStart: Number(r.v_before),
      versionsNow: Number(r.v_now),
      projects: Number(r.projects),
    }));
  }
}

/**
 * The CTEs both finding queries share: every (package name, advisory) in each build of each
 * pair, and what happened to it (`movementSql`). `keyed` has one row per pair and identity.
 */
function keyedFindings(pairs: readonly BuildPair[]): SQL {
  const from = sql.param(pairs.map((p) => p.from.scanId));
  const to = sql.param(pairs.map((p) => p.to.scanId));
  return sql`
    pairs AS (
      SELECT p.from_scan, p.to_scan, was.checked,
             ${comparableMethodsSql(methodOf(sql`was.checked`), methodOf(sql`p.to_scan`))} AS alike
        FROM unnest(${from}::uuid[], ${to}::uuid[]) AS p(from_scan, to_scan)
        CROSS JOIN LATERAL (SELECT ${checkedUpTo(sql`p.from_scan`)} AS checked) was
    ),
    involved AS (
      SELECT from_scan AS scan_id FROM pairs UNION SELECT to_scan FROM pairs UNION SELECT checked FROM pairs WHERE checked IS NOT NULL
    ),
    f AS (
      SELECT DISTINCT sc.scan_id, lower(c.name) AS n, c.ecosystem AS e, v.id AS vid, cv.severity,
             ${BASE_IMAGE_PREDICATE} AS is_os, sc.in_image, sc.source_paths IS NOT NULL AS in_source
      FROM involved i
      JOIN scan_component sc ON sc.scan_id = i.scan_id
      JOIN component c ON c.id = sc.component_id
      JOIN component_vulnerability cv ON cv.component_id = c.id
      JOIN vulnerability v ON v.id = cv.vulnerability_id
      JOIN project_instance a ON a.id = sc.instance_id
      WHERE ${NOT_SUPPRESSED}
    ),
    sides AS (
      SELECT p.to_scan, p.alike, f.n, f.e, f.vid, f.severity, f.is_os, true AS before, false AS now, false AS now_image, false AS checked_source
      FROM pairs p JOIN f ON f.scan_id = p.from_scan
      UNION ALL
      SELECT p.to_scan, p.alike, f.n, f.e, f.vid, f.severity, f.is_os, false, true, f.in_image, false
      FROM pairs p JOIN f ON f.scan_id = p.to_scan
      UNION ALL
      SELECT p.to_scan, p.alike, f.n, f.e, f.vid, f.severity, f.is_os, false, false, false, true
      FROM pairs p JOIN f ON f.scan_id = p.checked AND f.in_source
    ),
    keyed AS (
      SELECT to_scan, n, e, vid, ${highestSeverity(sql`severity`)} AS severity, bool_or(is_os) AS is_os,
             ${movementSql({ now: sql`bool_or(now)`, nowImage: sql`bool_or(now_image)`, before: sql`bool_or(before)`, checkedSource: sql`bool_or(checked_source)`, alike: sql`bool_or(alike)` })} AS movement
      FROM sides
      GROUP BY to_scan, n, e, vid
    )`;
}

interface ProjectRow {
  id: string;
  name: string;
  status: string;
  latest_scan_id: string | null;
  squads: string[] | null;
  tribes: string[] | null;
  open_critical: number | string | null;
  open_high: number | string | null;
}

interface BuildRow {
  id: string;
  instance_id: string;
  created_at: Date | string;
  sbom_sha256: string;
  build_number: string | null;
  assessed: boolean;
  critical_high: number | string | null;
  source_method: string | null;
  source_list: string | null;
}

interface AttentionPackageRow {
  name: string;
  ecosystem: string;
  projects: number | string;
  project_list: string[] | null;
  critical: number | string;
  kev: number | string;
  versions: number | string;
  components: Array<number | string>;
}

interface FragmentationRow {
  name: string;
  ecosystem: string;
  v_before: number | string;
  v_now: number | string;
  projects: number | string;
}
