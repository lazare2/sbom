import { sql, type SQL } from "drizzle-orm";
import { fixOf, looseFinding, looseSteps } from "../vulnerabilities/package-rows.js";
import { highestSeverity, isMalwareFinding, needsDecision, shownAdvisoryId } from "../vulnerabilities/scope.js";
import {
  EMPTY_TEAM_FILTER,
  reportPeriods,
  teamFilterActive,
  teamFilterLabel,
  type ManagementReport,
  type ManagementReportQuery,
  type ReportExploitedProject,
  type ReportPeriodFlow,
  type ReportPeriodRange,
  type ReportProjectRef,
  type ReportSquadFixes,
  type ReportSquadRow,
  type ReportTopPackage,
  type ReportTopProject,
  type ReportTopVulnerability,
  type ReportTribeRow,
  type SeverityFour,
  type TeamFilter,
  type FindingSourceDetail,
  type FixState,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { ReadScope } from "../environments/environment.service.js";
import { filteredProjects } from "../inventory/team-filter.js";
import { addDays, localDate } from "../reports/period.js";
import type { SettingsService } from "../settings/settings.service.js";

/**
 * The management report, read from the vulnerability history (see VulnHistoryService).
 *
 * A period runs from the end of the day before its first day to the end of its last day. At
 * each end, the projects present are those with a daily record on the latest recorded day on or
 * before it, and the open findings are the spans open at the end of that day. Projects present
 * at both ends make up added and fixed; the others are new or removed projects. That split is
 * what keeps start + added - fixed + new - removed equal to end for every severity, together with
 * the findings that came into view or went out of it only because a build's source was or was not
 * checked (`source/compare.ts`): those are neither added nor fixed.
 *
 * Visibility follows the rest of the platform: projects the caller can see, narrowed by the
 * squad / tribe / group filter. A deleted project has no row to check either against, so its
 * history counts only for unrestricted callers with no filter - and then in every period alike,
 * so the totals still add up.
 */

const SEVERITY_LIST = sql.raw(`('critical','high','medium','low')`);
const TOP = 10;
const FIX_ROWS = 5;

type Kind = "start" | "end" | "added" | "newly_visible" | "fixed" | "not_checked" | "new" | "removed";

interface TopPackageFix {
  component: number;
  id: string;
  name: string;
  version: string | null;
  purl: string | null;
  state: FixState;
  versions: string[];
  sources: FindingSourceDetail[] | null;
  kev: boolean;
}

/** The nearest version for each installed one, worked out as in a project's own table. */
function fixOfTopPackage(ecosystem: string, fixes: TopPackageFix[]): Pick<ReportTopPackage, "fixVersions" | "majorUpgrade" | "noFix"> {
  const { groups, steps } = looseSteps(
    fixes.map((f) =>
      looseFinding({
        componentId: f.component, name: f.name, version: f.version, ecosystem, purl: f.purl,
        vulnerabilityId: f.id, fixState: f.state, fixVersions: f.versions, sources: f.sources ?? [], knownExploited: f.kev,
      }),
    ),
    null,
  );
  const { versions, majorUpgrade, noFix } = fixOf(groups, steps);
  return { fixVersions: versions.slice(-3), ...(majorUpgrade ? { majorUpgrade } : {}), ...(noFix ? { noFix } : {}) };
}

export class ManagementReportService {
  constructor(private readonly deps: { db: Database; settings: SettingsService }) {}

  async report(args: {
    query: ManagementReportQuery;
    scope: ReadScope;
    generatedBy: string | null;
    now?: Date;
  }): Promise<ManagementReport> {
    const now = args.now ?? new Date();
    const { squad, tribe, group } = args.query;
    const filter: TeamFilter = { ...EMPTY_TEAM_FILTER, squad, tribe, group };
    const [{ timeZone }, vulnEnabled] = await Promise.all([
      this.deps.settings.getReportSettings(),
      this.deps.settings.vulnScanningEnabled(),
    ]);
    const ranges = reportPeriods(args.query, localDate(now, timeZone));
    const main = ranges[ranges.length - 1]!;
    const ctx: Ctx = { env: args.scope.id, visible: historyVisible(args.scope, filter) };

    const [periods, meta, cohorts, endLists, squadFixes] = await Promise.all([
      Promise.all(ranges.map((r) => this.flow(ctx, r))),
      this.meta(ctx, main.to),
      this.cohorts(ctx, main),
      this.endLists(ctx, main.to),
      this.squadFixes(ctx, main),
    ]);

    return {
      meta: {
        generatedAt: now.toISOString(),
        generatedBy: args.generatedBy,
        environmentName: args.scope.name,
        filter,
        filterLabel: teamFilterLabel(filter),
        preset: args.query.period,
        timeZone,
        vulnScanningEnabled: vulnEnabled,
        ...meta,
      },
      period: periods[periods.length - 1]!,
      periods,
      ...cohorts,
      ...endLists,
      fixes: squadFixes,
    };
  }

  /** One run of days for an email: the same figures as `report`, without its lists. */
  async summary(args: { scope: ReadScope; from: string; to: string }): Promise<{
    flow: ReportPeriodFlow & { newProjectCount: number };
    exploited: number;
  }> {
    const ctx: Ctx = { env: args.scope.id, visible: historyVisible(args.scope, EMPTY_TEAM_FILTER) };
    const [flow, rows] = await Promise.all([
      this.flow(ctx, { from: args.from, to: args.to, kind: "range" }),
      this.deps.db.execute<Row<{ exploited: number; arrived: number }>>(sql`
        WITH ${presentAt(ctx, "aps", addDays(args.from, -1))},
             ${presentAt(ctx, "ape", args.to)},
             ${openAt(ctx, "fe", args.to, "ape")}
        SELECT (SELECT count(*) FROM fe WHERE known_exploited)::int AS exploited,
               (SELECT count(*) FROM ape WHERE instance_id NOT IN (SELECT instance_id FROM aps))::int AS arrived
      `),
    ]);
    const r = rowsOf(rows)[0];
    return { flow: { ...flow, newProjectCount: Number(r?.arrived ?? 0) }, exploited: Number(r?.exploited ?? 0) };
  }

  /** Every project's own movement in a run of days, counted as `flow` counts the total. */
  async projectFlows(args: { scope: ReadScope; from: string; to: string }): Promise<
    Array<{ instanceId: string; name: string; open: SeverityFour; introduced: SeverityFour; fixed: SeverityFour }>
  > {
    const ctx: Ctx = { env: args.scope.id, visible: historyVisible(args.scope, EMPTY_TEAM_FILTER) };
    const startDay = addDays(args.from, -1);
    const rows = await this.deps.db.execute<
      Row<{ instance_id: string; name: string; kind: "open" | "introduced" | "fixed" | null; severity: keyof SeverityFour | null; n: number }>
    >(sql`
      WITH ${presentAt(ctx, "aps", startDay)},
           ${presentAt(ctx, "ape", args.to)},
           ${openAt(ctx, "fs", startDay, "aps")},
           ${openAt(ctx, "fe", args.to, "ape")},
      moves AS (
        SELECT 'open' AS kind, instance_id, severity FROM fe
        UNION ALL
        SELECT 'introduced', e.instance_id, e.severity FROM fe e
        WHERE e.instance_id IN (SELECT instance_id FROM aps)
          AND NOT EXISTS (SELECT 1 FROM fs x WHERE ${sameFinding("e", "x")})
          AND NOT ${cameIntoView(startDay)}
        UNION ALL
        SELECT 'fixed', x.instance_id, x.severity FROM fs x
        WHERE NOT EXISTS (SELECT 1 FROM fe e WHERE ${sameFinding("e", "x")})
          AND ${goneReason(args.to)} <> 'not_checked'
      )
      SELECT p.instance_id, p.project_name AS name, m.kind, m.severity, count(m.kind)::int AS n
      FROM ape p LEFT JOIN moves m ON m.instance_id = p.instance_id
      GROUP BY p.instance_id, p.project_name, m.kind, m.severity
    `);
    const out = new Map<string, { instanceId: string; name: string; open: SeverityFour; introduced: SeverityFour; fixed: SeverityFour }>();
    for (const r of rowsOf(rows)) {
      const line = out.get(r.instance_id) ?? { instanceId: r.instance_id, name: r.name, open: zero(), introduced: zero(), fixed: zero() };
      out.set(r.instance_id, line);
      if (r.kind && r.severity) line[r.kind][r.severity] += Number(r.n);
    }
    return [...out.values()];
  }

  /** One period's movement. */
  async flow(ctx: Ctx, period: ReportPeriodRange): Promise<ReportPeriodFlow> {
    const startDay = addDays(period.from, -1);
    const rows = await this.deps.db.execute<Row<{ kind: Kind; severity: string; reason: string | null; n: number | string }>>(sql`
      WITH ${presentAt(ctx, "aps", startDay)},
           ${presentAt(ctx, "ape", period.to)},
           ${openAt(ctx, "fs", startDay, "aps")},
           ${openAt(ctx, "fe", period.to, "ape")},
      flows AS (
        SELECT 'start' AS kind, severity, NULL::text AS reason FROM fs
        UNION ALL
        SELECT 'end', severity, NULL FROM fe
        UNION ALL
        SELECT CASE WHEN ${cameIntoView(startDay)} THEN 'newly_visible' ELSE 'added' END, e.severity, NULL FROM fe e
        WHERE e.instance_id IN (SELECT instance_id FROM aps)
          AND NOT EXISTS (SELECT 1 FROM fs x WHERE ${sameFinding("e", "x")})
        UNION ALL
        SELECT CASE WHEN x.reason = 'not_checked' THEN 'not_checked' ELSE 'fixed' END, x.severity, x.reason
        FROM (SELECT x.*, ${goneReason(period.to)} AS reason FROM fs x) x
        WHERE x.instance_id IN (SELECT instance_id FROM ape)
          AND NOT EXISTS (SELECT 1 FROM fe e WHERE ${sameFinding("e", "x")})
        UNION ALL
        SELECT 'new', e.severity, NULL FROM fe e WHERE e.instance_id NOT IN (SELECT instance_id FROM aps)
        UNION ALL
        SELECT 'removed', x.severity, NULL FROM fs x WHERE x.instance_id NOT IN (SELECT instance_id FROM ape)
      )
      SELECT kind, severity, reason, count(*)::int AS n FROM flows GROUP BY kind, severity, reason
      UNION ALL
      SELECT 'projects_start', '', NULL, count(*)::int FROM aps
      UNION ALL
      SELECT 'projects_end', '', NULL, count(*)::int FROM ape
      UNION ALL
      SELECT 'source_not_checked', '', NULL, count(*)::int FROM ape WHERE source_paused
      UNION ALL
      SELECT 'recorded', '', NULL, count(*)::int FROM vuln_snapshot_day
      WHERE environment_id = ${ctx.env}::uuid AND snapshot_on <= ${period.to}::date
    `);

    const out: ReportPeriodFlow = {
      period,
      hasData: false,
      projectsAtStart: 0,
      projectsAtEnd: 0,
      start: zero(),
      added: zero(),
      fixed: zero(),
      fixedBreakdown: { fixed: 0, accepted: 0, withdrawn: 0 },
      newlyVisible: zero(),
      notChecked: zero(),
      sourceNotChecked: 0,
      newProjects: zero(),
      removedProjects: zero(),
      end: zero(),
    };
    const bucket: Record<Kind, SeverityFour> = {
      start: out.start,
      end: out.end,
      added: out.added,
      fixed: out.fixed,
      newly_visible: out.newlyVisible,
      not_checked: out.notChecked,
      new: out.newProjects,
      removed: out.removedProjects,
    };
    for (const r of rowsOf(rows)) {
      const n = Number(r.n);
      if ((r.kind as string) === "projects_start") out.projectsAtStart = n;
      else if ((r.kind as string) === "projects_end") out.projectsAtEnd = n;
      else if ((r.kind as string) === "source_not_checked") out.sourceNotChecked = n;
      else if ((r.kind as string) === "recorded") out.hasData = n > 0;
      else {
        const sev = r.severity as keyof SeverityFour;
        bucket[r.kind][sev] += n;
        if (r.kind === "fixed") {
          const reason = r.reason === "accepted" || r.reason === "withdrawn" ? r.reason : "fixed";
          out.fixedBreakdown[reason] += n;
        }
      }
    }
    return out;
  }

  private async meta(ctx: Ctx, endDay: string) {
    const rows = await this.deps.db.execute<Row<{ first: string | null; backfilled: string | null; db: Date | string | null }>>(sql`
      SELECT
        (SELECT min(snapshot_on)::text FROM vuln_snapshot_day WHERE environment_id = ${ctx.env}::uuid) AS first,
        (SELECT max(snapshot_on)::text FROM vuln_snapshot_day
          WHERE environment_id = ${ctx.env}::uuid AND backfilled) AS backfilled,
        (SELECT max(db_built_at) FROM vuln_snapshot_day
          WHERE environment_id = ${ctx.env}::uuid
            AND snapshot_on = (SELECT max(snapshot_on) FROM vuln_snapshot_day
                               WHERE environment_id = ${ctx.env}::uuid AND snapshot_on <= ${endDay}::date)) AS db
    `);
    const r = rowsOf(rows)[0];
    return {
      historyFrom: r?.first ?? null,
      backfilledThrough: r?.backfilled ?? null,
      dbBuiltAt: r?.db ? new Date(r.db).toISOString() : null,
    };
  }

  /** The projects that arrived and left during the report's period. */
  private async cohorts(ctx: Ctx, period: ReportPeriodRange) {
    const rows = await this.deps.db.execute<Row<{ side: "new" | "removed"; instance_id: string; name: string }>>(sql`
      WITH ${presentAt(ctx, "aps", addDays(period.from, -1))},
           ${presentAt(ctx, "ape", period.to)}
      SELECT 'new' AS side, instance_id, project_name AS name FROM ape
      WHERE instance_id NOT IN (SELECT instance_id FROM aps)
      UNION ALL
      SELECT 'removed', instance_id, project_name FROM aps
      WHERE instance_id NOT IN (SELECT instance_id FROM ape)
      ORDER BY 3
    `);
    const list = rowsOf(rows);
    const squads = await this.memberships(list.map((r) => r.instance_id));
    const ids = list.map((r) => r.instance_id);
    const details = new Map<string, { created_at: Date | string; created_by_label: string | null }>();
    if (ids.length > 0) {
      const found = await this.deps.db.execute<
        Row<{ id: string; created_at: Date | string; created_by_label: string | null }>
      >(sql`SELECT id, created_at, created_by_label FROM project_instance WHERE id IN (${sql.join(
        ids.map((id) => sql`${id}::uuid`),
        sql`, `,
      )})`);
      for (const d of rowsOf(found)) details.set(d.id, d);
    }
    const ref = (r: (typeof list)[number]): ReportProjectRef => {
      const d = details.get(r.instance_id);
      return {
        instanceId: r.instance_id,
        name: r.name,
        squads: squads.get(r.instance_id)?.squads ?? [],
        tribes: squads.get(r.instance_id)?.tribes ?? [],
        createdAt: d ? new Date(d.created_at).toISOString() : null,
        createdBy: d?.created_by_label ?? null,
        exists: d !== undefined,
      };
    };
    return {
      newProjects: list.filter((r) => r.side === "new").map(ref),
      removedProjects: list.filter((r) => r.side === "removed").map(ref),
    };
  }

  /** Everything read from the open findings at the end of the report's period. */
  private async endLists(ctx: Ctx, endDay: string) {
    const base = sql`${presentAt(ctx, "ape", endDay)}, ${openAt(ctx, "fe", endDay, "ape")}`;
    const displayId = shownAdvisoryId(sql`fe.vulnerability_id`, sql`v.aliases`);

    const [projects, exploited, exploitedTotals, packages, vulns, squads, tribes] = await Promise.all([
      this.deps.db.execute<Row<{ instance_id: string; name: string; c: number; h: number; m: number; l: number; k: number }>>(sql`
        WITH ${base}
        SELECT p.instance_id, p.project_name AS name,
               count(*) FILTER (WHERE fe.severity = 'critical')::int AS c,
               count(*) FILTER (WHERE fe.severity = 'high')::int AS h,
               count(*) FILTER (WHERE fe.severity = 'medium')::int AS m,
               count(*) FILTER (WHERE fe.severity = 'low')::int AS l,
               count(*) FILTER (WHERE fe.known_exploited)::int AS k
        FROM ape p JOIN fe ON fe.instance_id = p.instance_id
        GROUP BY p.instance_id, p.project_name
        HAVING count(*) FILTER (WHERE fe.severity IN ('critical','high')) > 0
        ORDER BY count(*) FILTER (WHERE fe.severity IN ('critical','high')) DESC,
                 count(*) FILTER (WHERE fe.severity = 'critical') DESC, lower(p.project_name)
        LIMIT ${TOP}
      `),
      this.deps.db.execute<Row<{ instance_id: string; name: string; k: number; ids: string[] }>>(sql`
        WITH ${base}
        SELECT p.instance_id, p.project_name AS name, count(*)::int AS k,
               array_agg(DISTINCT ${displayId}) AS ids
        FROM ape p
        JOIN fe ON fe.instance_id = p.instance_id AND fe.known_exploited
        LEFT JOIN vulnerability v ON v.id = fe.vulnerability_id
        GROUP BY p.instance_id, p.project_name
        ORDER BY 3 DESC, lower(p.project_name)
        LIMIT ${TOP}
      `),
      this.deps.db.execute<Row<{ findings: number; vulns: number; projects: number }>>(sql`
        WITH ${base}
        SELECT count(*)::int AS findings, count(DISTINCT vulnerability_id)::int AS vulns,
               count(DISTINCT instance_id)::int AS projects
        FROM fe WHERE known_exploited
      `),
      this.deps.db.execute<Row<{ name: string; ecosystem: string; members: string[] | null; versions: number; c: number; h: number; m: number; l: number; k: number; projects: number; components: Array<number | string> | null }>>(sql`
        WITH ${base}
        SELECT g.source AS name, g.ecosystem,
               array_agg(DISTINCT g.member ORDER BY g.member) FILTER (WHERE g.ch) AS members,
               count(DISTINCT g.package_version) FILTER (WHERE g.ch)::int AS versions,
               count(DISTINCT g.vulnerability_id) FILTER (WHERE g.severity = 'critical')::int AS c,
               count(DISTINCT g.vulnerability_id) FILTER (WHERE g.severity = 'high')::int AS h,
               count(DISTINCT g.vulnerability_id) FILTER (WHERE g.severity = 'medium')::int AS m,
               count(DISTINCT g.vulnerability_id) FILTER (WHERE g.severity = 'low')::int AS l,
               count(DISTINCT g.vulnerability_id) FILTER (WHERE g.known_exploited AND g.ch)::int AS k,
               count(DISTINCT g.instance_id) FILTER (WHERE g.ch)::int AS projects,
               array_agg(DISTINCT g.component_id) FILTER (WHERE g.ch AND g.component_id IS NOT NULL) AS components
        FROM (
          /*
            Packages built from one source are one row: a distribution splits openssl into
            libssl3, libcrypto3 and more, all patched by the same update. The source comes from
            the package URL's "upstream" qualifier, without any version it carries.
          */
          SELECT one.*, one.severity IN ('critical','high') AS ch FROM (
          -- Two projects can hold versions that differ in severity: counted once, at the highest.
          SELECT x.instance_id, x.vulnerability_id, x.component_id, x.package_version, x.known_exploited, x.member, x.source, x.ecosystem,
                 ${highestSeverity(sql`x.severity`, sql`OVER (PARTITION BY x.ecosystem, x.source, x.vulnerability_id)`)} AS severity
          FROM (
          SELECT fe.*, coalesce(comp.name, fe.package_name) AS member,
                 coalesce(nullif(lower(split_part(replace(substring(comp.purl from 'upstream=([^&]+)'), '%40', '@'), '@', 1)), ''),
                          lower(coalesce(comp.name, fe.package_name))) AS source,
                 fe.package_ecosystem AS ecosystem
          FROM fe
          LEFT JOIN component comp ON comp.id = fe.component_id
          ) x ) one
        ) g
        GROUP BY g.ecosystem, g.source
        /* Medium and low are counted for the row, but ranking stays on critical and high. */
        HAVING bool_or(g.ch)
        ORDER BY count(DISTINCT g.vulnerability_id) FILTER (WHERE g.ch) DESC,
                 count(DISTINCT g.instance_id) FILTER (WHERE g.ch) DESC, 1
        LIMIT ${TOP}
      `),
      this.deps.db.execute<Row<{ id: string; vid: string; severity: string; k: boolean; packages: string[]; projects: number; fix: boolean; components: Array<number | string> | null }>>(sql`
        WITH ${base}
        SELECT ${displayId} AS id, min(fe.vulnerability_id) AS vid,
               CASE WHEN bool_or(fe.severity = 'critical') THEN 'critical' ELSE 'high' END AS severity,
               bool_or(fe.known_exploited) AS k,
               (array_agg(DISTINCT coalesce(comp.name, fe.package_name)))[1:3] AS packages,
               count(DISTINCT fe.instance_id)::int AS projects,
               coalesce(bool_or(cv.fix_state = 'fixed'), false) AS fix,
               array_agg(DISTINCT fe.component_id) FILTER (WHERE fe.component_id IS NOT NULL) AS components
        FROM fe
        LEFT JOIN vulnerability v ON v.id = fe.vulnerability_id
        LEFT JOIN component comp ON comp.id = fe.component_id
        LEFT JOIN component_vulnerability cv
               ON cv.component_id = fe.component_id AND cv.vulnerability_id = fe.vulnerability_id
        WHERE fe.severity IN ('critical','high')
        -- One row per CVE: scanner advisories that name the same CVE are merged.
        GROUP BY 1
        ORDER BY 6 DESC, (CASE WHEN bool_or(fe.severity = 'critical') THEN 0 ELSE 1 END), 1
        LIMIT ${TOP}
      `),
      this.deps.db.execute<Row<{ name: string; tribes: string[] | null; projects: number; with_ch: number; c: number; h: number; m: number; l: number }>>(sql`
        WITH ${base}
        SELECT sq.name,
               (SELECT array_agg(t.name ORDER BY t.name) FROM squad_tribe st JOIN tribe t ON t.id = st.tribe_id
                 WHERE st.squad_id = sq.id) AS tribes,
               count(DISTINCT p.instance_id)::int AS projects,
               count(DISTINCT fe.instance_id) FILTER (WHERE fe.severity IN ('critical','high'))::int AS with_ch,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'critical')::int AS c,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'high')::int AS h,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'medium')::int AS m,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'low')::int AS l
        FROM squad sq
        JOIN squad_project sa ON sa.squad_id = sq.id
        JOIN project_instance sa_app ON sa_app.project_id = sa.project_id
        JOIN ape p ON p.instance_id = sa_app.id
        LEFT JOIN fe ON fe.instance_id = p.instance_id
        GROUP BY sq.id, sq.name
        ORDER BY count(fe.instance_id) FILTER (WHERE fe.severity IN ('critical','high')) DESC,
                 count(fe.instance_id) FILTER (WHERE fe.severity = 'critical') DESC, lower(sq.name)
        LIMIT ${TOP}
      `),
      this.deps.db.execute<Row<{ name: string; squads: number; projects: number; c: number; h: number; m: number; l: number }>>(sql`
        WITH ${base}
        SELECT t.name,
               (SELECT count(*) FROM squad_tribe st WHERE st.tribe_id = t.id)::int AS squads,
               count(DISTINCT p.instance_id)::int AS projects,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'critical')::int AS c,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'high')::int AS h,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'medium')::int AS m,
               count(fe.instance_id) FILTER (WHERE fe.severity = 'low')::int AS l
        FROM tribe t
        JOIN tribe_project ta ON ta.tribe_id = t.id
        JOIN project_instance ta_app ON ta_app.project_id = ta.project_id
        JOIN ape p ON p.instance_id = ta_app.id
        LEFT JOIN fe ON fe.instance_id = p.instance_id
        GROUP BY t.id, t.name
        ORDER BY count(fe.instance_id) FILTER (WHERE fe.severity IN ('critical','high')) DESC,
                 count(fe.instance_id) FILTER (WHERE fe.severity = 'critical') DESC, lower(t.name)
      `),
    ]);

    const projectRows = rowsOf(projects);
    const exploitedRows = rowsOf(exploited);
    const members = await this.memberships([
      ...projectRows.map((r) => r.instance_id),
      ...exploitedRows.map((r) => r.instance_id),
    ]);
    const m = (id: string) => members.get(id) ?? { squads: [], tribes: [] };
    const totals = rowsOf(exploitedTotals)[0];

    const topProjects: ReportTopProject[] = projectRows.map((r) => ({
      instanceId: r.instance_id,
      name: r.name,
      ...m(r.instance_id),
      critical: Number(r.c),
      high: Number(r.h),
      medium: Number(r.m),
      low: Number(r.l),
      exploited: Number(r.k),
    }));
    const exploitedProjects: ReportExploitedProject[] = exploitedRows.map((r) => ({
      instanceId: r.instance_id,
      name: r.name,
      ...m(r.instance_id),
      exploited: Number(r.k),
      vulnerabilities: [...(r.ids ?? [])].sort(),
    }));
    // Only for the rows the report shows: over every open finding this took most of a minute.
    const [fixes, undecided] = await Promise.all([
      this.fixesOf(rowsOf(packages).flatMap((r) => r.components ?? [])),
      this.undecided(rowsOf(vulns).filter((r) => !r.fix)),
    ]);
    const topPackages: ReportTopPackage[] = rowsOf(packages).map((r) => ({
      name: r.name,
      ecosystem: r.ecosystem,
      packages: r.members ?? [r.name],
      versions: Number(r.versions),
      critical: Number(r.c),
      high: Number(r.h),
      medium: Number(r.m),
      low: Number(r.l),
      exploited: Number(r.k),
      projects: Number(r.projects),
      ...fixOfTopPackage(r.ecosystem, (r.components ?? []).flatMap((c) => fixes.get(Number(c)) ?? [])),
    }));
    const topVulnerabilities: ReportTopVulnerability[] = rowsOf(vulns).map((r) => ({
      id: r.id,
      vulnerabilityId: r.vid,
      severity: r.severity === "critical" ? "critical" : "high",
      exploited: Boolean(r.k),
      packages: r.packages ?? [],
      projects: Number(r.projects),
      fixAvailable: Boolean(r.fix),
      ...(!r.fix && undecided.has(r.vid) ? { needsDecision: true } : {}),
    }));
    const topSquads: ReportSquadRow[] = rowsOf(squads).map((r) => ({
      name: r.name,
      tribes: r.tribes ?? [],
      projects: Number(r.projects),
      projectsWithCriticalHigh: Number(r.with_ch),
      critical: Number(r.c),
      high: Number(r.h),
      medium: Number(r.m),
      low: Number(r.l),
    }));
    const tribeRows: ReportTribeRow[] = rowsOf(tribes).map((r) => ({
      name: r.name,
      squads: Number(r.squads),
      projects: Number(r.projects),
      critical: Number(r.c),
      high: Number(r.h),
      medium: Number(r.m),
      low: Number(r.l),
    }));

    return {
      exploited: {
        findings: Number(totals?.findings ?? 0),
        vulnerabilities: Number(totals?.vulns ?? 0),
        projects: Number(totals?.projects ?? 0),
      },
      topProjects,
      exploitedProjects,
      topPackages,
      topVulnerabilities,
      topSquads,
      tribes: tribeRows,
    };
  }

  /** The critical and high findings of some packages, with what the scanners say about a fix. */
  private async fixesOf(components: Array<number | string>): Promise<Map<number, TopPackageFix[]>> {
    const out = new Map<number, TopPackageFix[]>();
    if (components.length === 0) return out;
    const rows = await this.deps.db.execute<Row<TopPackageFix>>(sql`
      SELECT c.id::int AS component, v.id, c.name, c.version, c.purl, cv.fix_state AS state, coalesce(cv.fix_versions, '{}') AS versions,
             CASE WHEN cv.fix_state = 'wont-fix' THEN cv.source_details END AS sources, v.known_exploited AS kev
        FROM component c JOIN component_vulnerability cv ON cv.component_id = c.id JOIN vulnerability v ON v.id = cv.vulnerability_id
       WHERE c.id = ANY(${sql.param(components.map(Number))}::bigint[]) AND cv.severity IN ('critical', 'high')
         AND NOT ${isMalwareFinding(sql`c.id`, sql`v.id`)}
    `);
    for (const r of rowsOf(rows)) out.set(r.component, [...(out.get(r.component) ?? []), r]);
    return out;
  }

  /** Which of these CVEs, all without a fix, will not get one by waiting. */
  private async undecided(vulns: Array<{ vid: string; components: Array<number | string> | null }>): Promise<Set<string>> {
    if (vulns.length === 0) return new Set();
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      SELECT DISTINCT v.id FROM component_vulnerability cv JOIN component c ON c.id = cv.component_id JOIN vulnerability v ON v.id = cv.vulnerability_id
       WHERE v.id = ANY(${sql.param(vulns.map((r) => r.vid))}::text[]) AND c.id = ANY(${sql.param(vulns.flatMap((r) => (r.components ?? []).map(Number)))}::bigint[])
         AND ${needsDecision({ component: sql`c`, finding: sql`cv`, knownExploited: sql`v.known_exploited`, scan: null })}
    `);
    return new Set(rowsOf(rows).map((r) => r.id));
  }

  /**
   * Fixes per squad over the report's period, in projects present at both ends.
   *
   * Only real fixes: an accepted risk or a withdrawn advisory also leaves the open list, but a
   * squad that accepted everything must not top this table.
   */
  private async squadFixes(ctx: Ctx, period: ReportPeriodRange): Promise<{ most: ReportSquadFixes[]; fewest: ReportSquadFixes[] }> {
    const startDay = addDays(period.from, -1);
    const rows = await this.deps.db.execute<Row<{ name: string; fixed: number; open_start: number }>>(sql`
      WITH ${presentAt(ctx, "aps", startDay)},
           ${presentAt(ctx, "ape", period.to)},
           both_ends AS (SELECT instance_id FROM aps WHERE instance_id IN (SELECT instance_id FROM ape)),
           ${openAt(ctx, "fs", startDay, "both_ends")},
           ${openAt(ctx, "fe", period.to, "both_ends")},
      gone AS (
        SELECT x.* FROM fs x
        WHERE NOT EXISTS (SELECT 1 FROM fe e WHERE ${sameFinding("e", "x")})
          AND ${goneReason(period.to)} = 'fixed'
      )
      SELECT sq.name,
             (SELECT count(*) FROM gone g JOIN project_instance ga ON ga.id = g.instance_id JOIN squad_project sa2 ON sa2.project_id = ga.project_id
               WHERE sa2.squad_id = sq.id)::int AS fixed,
             (SELECT count(*) FROM fs JOIN project_instance fa ON fa.id = fs.instance_id JOIN squad_project sa3 ON sa3.project_id = fa.project_id
               WHERE sa3.squad_id = sq.id)::int AS open_start
      FROM squad sq
      WHERE EXISTS (SELECT 1 FROM squad_project sa JOIN project_instance ba ON ba.project_id = sa.project_id JOIN both_ends b ON b.instance_id = ba.id
                    WHERE sa.squad_id = sq.id)
    `);
    const all: ReportSquadFixes[] = rowsOf(rows).map((r) => ({
      name: r.name,
      fixed: Number(r.fixed),
      openAtStart: Number(r.open_start),
    }));
    return rankFixes(all);
  }

  /** Current squads and tribes of the given projects. */
  private async memberships(ids: string[]): Promise<Map<string, { squads: string[]; tribes: string[] }>> {
    const out = new Map<string, { squads: string[]; tribes: string[] }>();
    const unique = [...new Set(ids)];
    if (unique.length === 0) return out;
    const rows = await this.deps.db.execute<Row<{ id: string; squads: string[] | null; tribes: string[] | null }>>(sql`
      SELECT x.id,
             (SELECT array_agg(s.name ORDER BY s.name) FROM squad_project sa JOIN squad s ON s.id = sa.squad_id
               WHERE sa.project_id = xa.project_id) AS squads,
             (SELECT array_agg(t.name ORDER BY t.name) FROM tribe_project ta JOIN tribe t ON t.id = ta.tribe_id
               WHERE ta.project_id = xa.project_id) AS tribes
      FROM unnest(${sql.param(unique)}::uuid[]) AS x(id)
      LEFT JOIN project_instance xa ON xa.id = x.id
    `);
    for (const r of rowsOf(rows)) out.set(r.id, { squads: r.squads ?? [], tribes: r.tribes ?? [] });
    return out;
  }
}

/** The five squads with the most fixes, and the five with the fewest among those that had something to fix. */
export function rankFixes(all: readonly ReportSquadFixes[]): { most: ReportSquadFixes[]; fewest: ReportSquadFixes[] } {
  const rate = (s: ReportSquadFixes) => (s.openAtStart > 0 ? s.fixed / s.openAtStart : 0);
  const most = all
    .filter((s) => s.fixed > 0)
    .sort((a, b) => b.fixed - a.fixed || rate(b) - rate(a) || a.name.localeCompare(b.name))
    .slice(0, FIX_ROWS);
  const taken = new Set(most.map((s) => s.name));
  const fewest = all
    .filter((s) => s.openAtStart > 0 && !taken.has(s.name))
    .sort((a, b) => a.fixed - b.fixed || rate(a) - rate(b) || a.name.localeCompare(b.name))
    .slice(0, FIX_ROWS);
  return { most, fewest };
}

interface Ctx {
  env: string;
  /** Visibility over a history row alias with `instance_id` and `environment_id`. */
  visible: (alias: string) => SQL;
}

/**
 * Which history rows the caller may count. A row of a project that still exists follows the
 * project's visibility and the filter; a row of a deleted project only an unrestricted, unfiltered
 * caller counts.
 */
export function historyVisible(scope: ReadScope, filter: TeamFilter): (alias: string) => SQL {
  const deletedToo = scope.visibility.unrestricted && !teamFilterActive(filter);
  return (alias) => {
    const h = sql.raw(alias);
    const live = sql`EXISTS (SELECT 1 FROM project_instance a WHERE a.id = ${h}.instance_id
                              AND ${filteredProjects(scope, filter)})`;
    const gone = deletedToo
      ? sql` OR NOT EXISTS (SELECT 1 FROM project_instance a WHERE a.id = ${h}.instance_id)`
      : sql``;
    return sql`${h}.environment_id = ${scope.id}::uuid AND (${live}${gone})`;
  };
}

/** CTE `name`: the visible projects present at the end of `day`, with their recorded name. */
function presentAt(ctx: Ctx, name: string, day: string): SQL {
  return sql`${sql.raw(name)} AS (
    SELECT d.instance_id, d.project_name,
           (d.source_method IS NULL AND EXISTS (
             SELECT 1 FROM vuln_snapshot_day was
              WHERE was.instance_id = d.instance_id AND was.snapshot_on < d.snapshot_on AND was.source_method IS NOT NULL)) AS source_paused
    FROM vuln_snapshot_day d
    WHERE d.environment_id = ${ctx.env}::uuid
      AND d.snapshot_on = (SELECT max(snapshot_on) FROM vuln_snapshot_day
                           WHERE environment_id = ${ctx.env}::uuid AND snapshot_on <= ${day}::date)
      AND ${ctx.visible("d")}
  )`;
}

/** CTE `name`: findings open at the end of `day` in the projects of CTE `projects`. */
function openAt(ctx: Ctx, name: string, day: string, projects: string): SQL {
  return sql`${sql.raw(name)} AS (
    SELECT s.instance_id, s.vulnerability_id, s.package_ecosystem, s.package_name, s.package_version,
           s.component_id, s.severity, s.known_exploited, s.closed_on, s.closed_reason, s.came_into_view
    FROM vuln_finding_span s
    WHERE s.environment_id = ${ctx.env}::uuid
      AND s.opened_on <= ${day}::date AND (s.closed_on IS NULL OR s.closed_on > ${day}::date)
      AND s.severity IN ${SEVERITY_LIST}
      AND s.instance_id IN (SELECT instance_id FROM ${sql.raw(projects)})
  )`;
}

/** `e`, open at the end, was not there at the start only because nobody could see it then. */
function cameIntoView(startDay: string): SQL {
  return sql`(e.came_into_view AND NOT EXISTS (
    SELECT 1 FROM vuln_finding_span first
     WHERE first.instance_id = e.instance_id AND first.vulnerability_id = e.vulnerability_id
       AND first.package_ecosystem = e.package_ecosystem AND first.package_name = e.package_name
       AND first.opened_on > ${startDay}::date AND NOT first.came_into_view))`;
}

/** Why `x`, open at the start, is not at the end. A paused one: what was last known of it by then. */
function goneReason(to: string): SQL {
  return sql`(CASE
    WHEN x.closed_on IS NULL OR x.closed_on > ${to}::date THEN 'fixed'
    WHEN x.closed_reason <> 'not_checked' THEN coalesce(x.closed_reason, 'fixed')
    ELSE (
      SELECT CASE
               WHEN l.closed_on IS NULL OR l.closed_on > ${to}::date THEN 'not_checked'
               WHEN l.closed_reason = 'not_checked' AND l.fixed_unseen_on <= ${to}::date THEN 'fixed'
               ELSE l.closed_reason END
        FROM vuln_finding_span l
       WHERE l.instance_id = x.instance_id AND l.vulnerability_id = x.vulnerability_id
         AND l.package_ecosystem = x.package_ecosystem AND l.package_name = x.package_name
         AND l.opened_on <= ${to}::date
       ORDER BY l.opened_on DESC, l.id DESC LIMIT 1)
  END)`;
}

/** The same finding at the same severity; a severity change counts as one gone and one added. */
function sameFinding(a: string, b: string): SQL {
  const x = sql.raw(a);
  const y = sql.raw(b);
  return sql`${x}.instance_id = ${y}.instance_id AND ${x}.vulnerability_id = ${y}.vulnerability_id
    AND ${x}.package_ecosystem = ${y}.package_ecosystem AND ${x}.package_name = ${y}.package_name
    AND ${x}.severity = ${y}.severity`;
}

function zero(): SeverityFour {
  return { critical: 0, high: 0, medium: 0, low: 0 };
}

