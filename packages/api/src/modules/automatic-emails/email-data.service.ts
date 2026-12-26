import { sql } from "drizzle-orm";
import { shownSeverities } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { ManagementReportService } from "../analytics/management-report.service.js";
import { instanceInScope, type ReadScope } from "../environments/environment.service.js";
import { maliciousHits, onlyForBuilding } from "../malicious/hits.js";
import { addDays } from "../reports/period.js";
import type { ReportService } from "../reports/report.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import { BUILD_STATE, hasLockFile } from "../source/build/lists.js";
import { chooseFix } from "../vulnerabilities/fix-advisor.js";
import { findingKey, type BuildSteps, type PackageRowsService } from "../vulnerabilities/package-rows.service.js";
import { NOT_SUPPRESSED, shownAdvisoryId } from "../vulnerabilities/scope.js";
import { once, type EmailData, type EmailExploitedLine, type EmailMaliciousLine, type EmailPeriod } from "./email-data.js";
import { sumShown, type TemplateTypeId } from "./registry.js";

/** One problem in one project: what an alert is sent about once. */
export interface AlertPair {
  finding: string;
  projectId: string;
}
export const pairKey = (p: AlertPair): string => `${p.finding}|${p.projectId}`;

interface MaliciousRow {
  finding: string;
  project_id: string;
  project_name: string;
  ecosystem: string;
  name: string;
  version: string | null;
  summary: string | null;
  reference_url: string | null;
  is_current: boolean;
  build_only: boolean;
}

interface ExploitedRow {
  finding: string;
  project_id: string;
  project_name: string;
  name: string;
  version: string | null;
  severity: string;
  description: string | null;
  fixes: string[] | null;
  instance_id: string;
  scan_id: string;
  vulnerability_id: string;
  component_id: number | string;
}

const SUMMARY_LENGTH = 300;

/** The first sentences of an advisory: enough to know what it is about. */
export function shorten(text: string | null): string | null {
  const one = (text ?? "").replace(/\s+/g, " ").trim();
  if (one === "") return null;
  return one.length <= SUMMARY_LENGTH ? one : `${one.slice(0, SUMMARY_LENGTH).replace(/\s+\S*$/, "")}...`;
}

/**
 * The figures behind one email, for one reader in one environment.
 *
 * Every query takes the reader's `ReadScope`. The scheduled figures come from the management report's
 * own queries, so an email, its PDF and the Analytics page cannot disagree.
 */
export class EmailDataService {
  constructor(
    private readonly deps: {
      db: Database;
      settings: SettingsService;
      managementReport: ManagementReportService;
      reports: ReportService;
      publicUrl: string;
      packageRows: Pick<PackageRowsService, "stepsOf">;
    },
  ) {}

  async load(input: {
    type: TemplateTypeId;
    scope: ReadScope;
    accessKey: string;
    recipientName: string;
    day: string;
    period: EmailPeriod | null;
    now: Date;
    /** Alerts: only these problems. */
    only?: readonly AlertPair[];
  }): Promise<EmailData> {
    const { scope, period, type } = input;
    const severities = shownSeverities(await this.deps.settings.getSeverityDisplay());
    const only = input.only ? new Set(input.only.map(pairKey)) : null;
    const wanted = <T extends { finding: string; project_id: string }>(rows: T[]) =>
      only ? rows.filter((r) => only.has(pairKey({ finding: r.finding, projectId: r.project_id }))) : rows;

    const monthly = once(async () => {
      if (type !== "monthly_report") return null;
      // "Last month" seen from the month after the period, also when a failed one is sent again much later.
      const after = period ? new Date(`${addDays(period.to, 1)}T12:00:00Z`) : input.now;
      const sameMonth = after.toISOString().slice(0, 7) === input.now.toISOString().slice(0, 7);
      return this.deps.reports.monthlyFor({ scope, accessKey: input.accessKey, now: sameMonth ? input.now : after });
    });
    const malicious = once(async () => {
      if (type === "exploited_vulnerability") return [];
      const rows = wanted(await this.maliciousRows(scope));
      // A summary describes what is shipped now; an alert also covers earlier builds.
      return groupMalicious(type === "malicious_package" ? rows : rows.filter((r) => r.is_current));
    });

    return {
      environmentName: scope.name,
      recipientName: input.recipientName,
      day: input.day,
      period,
      severities,
      publicUrl: this.deps.publicUrl,
      generatedAt: input.now,
      totals: once(async () => {
        if (!period) return null;
        if (type === "monthly_report") {
          const report = (await monthly())?.report;
          if (!report?.period.hasData) return null;
          const p = report.period;
          return {
            projects: p.projectsAtEnd, open: p.end, introduced: p.added, fixed: p.fixed,
            newlyVisible: p.newlyVisible, sourceNotChecked: p.sourceNotChecked,
            exploited: report.exploited.findings, newProjects: report.newProjects.length,
          };
        }
        if (!(await this.recorded(scope, period.to))) return null;
        const { flow, exploited } = await this.deps.managementReport.summary({ scope, from: period.from, to: period.to });
        return {
          projects: flow.projectsAtEnd, open: flow.end, introduced: flow.added, fixed: flow.fixed, exploited,
          newlyVisible: flow.newlyVisible, sourceNotChecked: flow.sourceNotChecked,
          newProjects: flow.newProjectCount,
        };
      }),
      projects: once(async () => {
        if (!period) return [];
        const [rows, bad] = await Promise.all([
          this.deps.managementReport.projectFlows({ scope, from: period.from, to: period.to }),
          this.maliciousRows(scope),
        ]);
        const flagged = new Set(bad.filter((r) => r.is_current).map((r) => r.project_name));
        return rows.map((r) => ({
          instanceId: r.instanceId, name: r.name, open: r.open,
          introduced: sumShown(r.introduced, severities), fixed: sumShown(r.fixed, severities), malicious: flagged.has(r.name),
        }));
      }),
      malicious,
      exploited: once(async () => {
        if (type === "malicious_package") return [];
        const rows = wanted(await this.exploitedRows(scope));
        return groupExploited(rows, await this.plansOf(rows));
      }),
      reportPdf: once(async () => {
        const run = await monthly();
        if (!run) return null;
        const { buffer } = await this.deps.reports.pdf(run.id);
        const slug = scope.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "environment";
        return { filename: `sbom-report-${slug}-${run.periodLabel}.pdf`, content: buffer, contentType: "application/pdf" };
      }),
    };
  }

  /** Last month's report of the whole environment, for the history. */
  async fileMonthly(scope: ReadScope, now: Date): Promise<void> {
    await this.deps.reports.monthlyFor({ scope, accessKey: "all", now });
  }

  /** Whether the nightly record for that day exists. Without it the figures would be older than the email says. */
  async recorded(scope: Pick<ReadScope, "id">, day: string): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ n: number }>>(
      sql`SELECT 1 AS n FROM vuln_snapshot_day WHERE environment_id = ${scope.id}::uuid AND snapshot_on = ${day}::date LIMIT 1`,
    );
    return rowsOf(rows).length > 0;
  }

  /** The problems an alert of this type can be about, as this reader sees them now. */
  async problems(type: TemplateTypeId, scope: ReadScope): Promise<AlertPair[]> {
    const rows = type === "malicious_package" ? await this.maliciousRows(scope) : await this.exploitedRows(scope);
    const pairs = new Map<string, AlertPair>();
    for (const r of rows) {
      const pair = { finding: r.finding, projectId: r.project_id };
      pairs.set(pairKey(pair), pair);
    }
    return [...pairs.values()];
  }

  /**
   * KEV alerts that wait: found only in a project's source, which was read for the first time less
   * than a day ago, while more projects are still being read for the first time. What the first
   * round finds is then one email per person. An alert about the image never waits.
   */
  async heldAlerts(scope: ReadScope, now: Date): Promise<Set<string>> {
    const rows = await this.deps.db.execute<Row<{ finding: string; project_id: string }>>(sql`
      WITH first_read AS MATERIALIZED (
        SELECT a.project_id, min(src.finished_at) AS at
          FROM scan_source src JOIN scan s ON s.id = src.scan_id JOIN project_instance a ON a.id = s.instance_id
         WHERE src.method IS NOT NULL GROUP BY a.project_id
      ),
      going_on AS MATERIALIZED (
        SELECT EXISTS (
          SELECT 1 FROM scan_source src JOIN scan s ON s.id = src.scan_id JOIN project_instance a ON a.id = s.instance_id
            LEFT JOIN first_read f ON f.project_id = a.project_id
           WHERE (src.state = 'checking' AND f.at IS NULL)
              OR (src.method IS NOT NULL AND s.vuln_status <> 'scanned' AND f.at > ${now.toISOString()}::timestamptz - interval '1 day')) AS yes
      )
      SELECT ${shownAdvisoryId(sql`v.id`, sql`v.aliases`)} AS finding, a.project_id
        FROM project_instance a
        JOIN first_read f ON f.project_id = a.project_id AND f.at > ${now.toISOString()}::timestamptz - interval '1 day'
        JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
        JOIN component_vulnerability cv ON cv.component_id = sc.component_id
        JOIN vulnerability v ON v.id = cv.vulnerability_id AND v.known_exploited
       WHERE (SELECT yes FROM going_on) AND ${instanceInScope("a", scope)}
       GROUP BY 1, a.project_id HAVING bool_and(NOT sc.in_image)`);
    return new Set(rowsOf(rows).map((r) => pairKey({ finding: r.finding, projectId: r.project_id })));
  }

  /**
   * The same for malicious packages used for building only: held while the first round of reading them
   * goes on, for a day at most. One in the product never waits, nor does a round GitLab does not answer.
   */
  async heldBuildAlerts(scope: ReadScope, now: Date): Promise<Set<string>> {
    const rows = await this.deps.db.execute<Row<{ since: string | null }>>(sql`SELECT value->>'since' AS since FROM setting WHERE key = 'repositories.build_packages'`);
    const since = rowsOf(rows)[0]?.since;
    if (!since || now.getTime() - new Date(since).getTime() > 86_400_000) return new Set();
    const waiting = await this.deps.db.execute(sql`
      SELECT 1 FROM project_instance a JOIN scan_source src ON src.scan_id = a.latest_scan_id
        JOIN scan_build_packages sb ON sb.scan_id = a.latest_scan_id
       WHERE a.status <> 'inactive' AND ${hasLockFile()} AND sb.reason IS NULL AND ${BUILD_STATE} = 'waiting' LIMIT 1`);
    if (rowsOf(waiting).length === 0) return new Set();
    return new Set((await this.maliciousRows(scope)).filter((r) => r.build_only).map((r) => pairKey({ finding: r.finding, projectId: r.project_id })));
  }

  private async maliciousRows(scope: ReadScope): Promise<MaliciousRow[]> {
    if (!(await this.deps.settings.getMaliciousSettings()).enabled) return [];
    const rows = await this.deps.db.execute<Row<MaliciousRow>>(sql`
      SELECT mp.id AS finding, a.project_id, a.name AS project_name, mp.ecosystem, cm.name, cm.version,
             mp.summary, mp.reference_url, bool_or(cm.scan_id = a.latest_scan_id) AS is_current,
             ${onlyForBuilding(sql`cm.build_only`, sql`cm.scan_id = a.latest_scan_id`)} AS build_only
      FROM ${maliciousHits()} cm
      JOIN malicious_package mp ON mp.id = cm.malicious_package_id AND mp.withdrawn_at IS NULL
      JOIN project_instance a ON a.id = cm.instance_id
      WHERE ${instanceInScope("a", scope)} AND a.status <> 'inactive'
        AND NOT EXISTS (
          SELECT 1 FROM malicious_acknowledgement ack
          WHERE ack.malicious_package_id = mp.id AND (ack.project_id IS NULL OR ack.project_id = a.project_id)
        )
      GROUP BY mp.id, a.project_id, a.name, cm.name, cm.version
      ORDER BY lower(cm.name), cm.version, lower(a.name)
    `);
    return rowsOf(rows);
  }

  /** What each project with a KEV can do, from what is already checked: an email does not start the scanner. */
  private async plansOf(rows: readonly ExploitedRow[]): Promise<Map<string, BuildSteps>> {
    const out = new Map<string, BuildSteps>();
    for (const r of rows) {
      if (!out.has(r.instance_id)) out.set(r.instance_id, await this.deps.packageRows.stepsOf(r.scan_id, r.instance_id, true));
    }
    return out;
  }

  private async exploitedRows(scope: ReadScope): Promise<ExploitedRow[]> {
    if (!(await this.deps.settings.vulnScanningEnabled())) return [];
    const rows = await this.deps.db.execute<Row<ExploitedRow>>(sql`
      SELECT ${shownAdvisoryId(sql`v.id`, sql`v.aliases`)} AS finding, a.project_id, a.name AS project_name,
             c.name, c.version, cv.severity, v.description, cv.fix_versions AS fixes,
             a.id AS instance_id, a.latest_scan_id AS scan_id, v.id AS vulnerability_id, c.id AS component_id
      FROM project_instance a
      JOIN scan_component sc ON sc.scan_id = a.latest_scan_id
      JOIN component c ON c.id = sc.component_id
      JOIN component_vulnerability cv ON cv.component_id = c.id
      JOIN vulnerability v ON v.id = cv.vulnerability_id AND v.known_exploited
      WHERE ${instanceInScope("a", scope)} AND a.status <> 'inactive' AND ${NOT_SUPPRESSED}
      ORDER BY 1, lower(a.name), lower(c.name)
    `);
    return rowsOf(rows);
  }
}

function groupMalicious(rows: MaliciousRow[]): EmailMaliciousLine[] {
  // The feed, Xray and the scanners can each report the same package: one entry, every report named.
  const found = new Map<string, EmailMaliciousLine>();
  for (const r of rows) {
    const key = `${r.ecosystem}|${r.name.toLowerCase()}|${r.version ?? ""}`;
    const line = found.get(key) ?? {
      reports: [], ecosystem: r.ecosystem, name: r.name, version: r.version, summary: null, referenceUrl: null, buildOnly: true, projects: [],
    };
    found.set(key, line);
    line.buildOnly &&= r.build_only;
    if (!line.reports.includes(r.finding)) line.reports.push(r.finding);
    line.summary ??= shorten(r.summary);
    line.referenceUrl ??= r.reference_url;
    const project = line.projects.find((p) => p.name === r.project_name);
    if (project) {
      project.inCurrentBuild ||= r.is_current;
      project.buildOnly &&= r.build_only;
    } else line.projects.push({ name: r.project_name, inCurrentBuild: r.is_current, buildOnly: r.build_only });
  }
  const current = (l: EmailMaliciousLine) => Number(l.projects.some((p) => p.inCurrentBuild));
  for (const l of found.values()) l.projects.sort((a, b) => Number(b.inCurrentBuild) - Number(a.inCurrentBuild));
  return [...found.values()].sort((a, b) => current(b) - current(a));
}

const RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, negligible: 1 };

function groupExploited(rows: ExploitedRow[], plans: ReadonlyMap<string, BuildSteps>): EmailExploitedLine[] {
  const found = new Map<string, EmailExploitedLine>();
  for (const r of rows) {
    const line = found.get(r.finding) ?? { id: r.finding, severity: r.severity, summary: null, projects: [] };
    found.set(r.finding, line);
    if ((RANK[r.severity] ?? 0) > (RANK[line.severity] ?? 0)) line.severity = r.severity;
    line.summary ??= shorten(r.description);
    const same = line.projects.find((p) => p.name === r.project_name && p.packageName === r.name && p.version === r.version);
    if (same) continue;
    // The version and the words of the project's own table, so the email and the page agree.
    const plan = plans.get(r.instance_id);
    const step = plan?.steps.get(findingKey(Number(r.component_id), r.vulnerability_id));
    const group = plan?.groups.find((g) => g.findings.some((f) => f.componentId === Number(r.component_id)));
    const target = group ? plan!.targets.get(group.key) : undefined;
    // Of this package alone: the row of the table also counts its sister packages.
    const open = plan?.staysOpen.get(Number(r.component_id)) ?? 0;
    const own = step?.group === "fixable" ? target : undefined;
    // No single version clears everything with a fix on this package: naming this one's own would promise too much.
    const fix = own?.noCommon ? null : (own?.version ?? chooseFix(r.fixes ?? [], r.version));
    line.projects.push({
      name: r.project_name, packageName: r.name, version: r.version,
      fix,
      ...(own?.major ? { majorUpgrade: true } : {}),
      ...(own?.version && open > 0 ? { staysOpen: open } : {}),
      ...(fix === null && step?.fixedIn ? { noFix: step.fixedIn } : {}),
    });
  }
  return [...found.values()].sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0) || b.projects.length - a.projects.length || a.id.localeCompare(b.id));
}
