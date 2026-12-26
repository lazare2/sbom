import { z } from "zod";
import type { SmallerStep } from "../next-step.js";
import { teamFilterSchema, type TeamFilter } from "./inventory.js";

/**
 * The management report: where the estate stands at the end of a period, what changed during
 * it, and the same for a few earlier periods of the same length.
 *
 * Built from the vulnerability history (`vuln_snapshot_day`, `vuln_finding_span`), so every
 * figure describes the end of a day rather than the moment the report was opened, and a
 * report for a finished period reads the same whenever it is generated.
 *
 * Severities are critical, high, medium and low; the scanner's negligible and unknown are
 * left out. Accepted risks are left out, as everywhere else.
 */

export const reportPeriodPresets = ["last_month", "last_2_weeks", "last_90_days", "custom"] as const;
export type ReportPeriodPreset = (typeof reportPeriodPresets)[number];

const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Expected a date as YYYY-MM-DD");

/** Longest custom period, in days: beyond a year the history settings become meaningless. */
export const MAX_CUSTOM_PERIOD_DAYS = 366;
/** Most periods shown, the report's own included. */
export const MAX_REPORT_PERIODS = 12;

export const managementReportQuerySchema = teamFilterSchema
  .extend({
    period: z.enum(reportPeriodPresets).default("last_month"),
    /** Custom period only: first and last day, inclusive, in the report time zone. */
    from: isoDate.optional(),
    to: isoDate.optional(),
    /** How many periods to show, the report's own included. */
    history: z.coerce.number().int().min(1).max(MAX_REPORT_PERIODS).default(4),
  })
  .superRefine((q, ctx) => {
    if (q.period !== "custom") return;
    if (!q.from || !q.to) {
      ctx.addIssue({ code: "custom", message: "A custom period needs both from and to", path: ["from"] });
      return;
    }
    const days = dayNumber(q.to) - dayNumber(q.from) + 1;
    if (days < 1) ctx.addIssue({ code: "custom", message: "from must not be after to", path: ["from"] });
    if (days > MAX_CUSTOM_PERIOD_DAYS) {
      ctx.addIssue({ code: "custom", message: `A custom period is at most ${MAX_CUSTOM_PERIOD_DAYS} days`, path: ["to"] });
    }
  });
export type ManagementReportQuery = z.infer<typeof managementReportQuerySchema>;

/** One reporting period: first and last day, inclusive, as `YYYY-MM-DD`. */
export interface ReportPeriodRange {
  from: string;
  to: string;
  /** A calendar month (labelled by month) or a run of days (labelled by its dates). */
  kind: "month" | "range";
}

function dayNumber(day: string): number {
  const [y, m, d] = day.split("-").map(Number);
  return Date.UTC(y!, m! - 1, d!) / 86_400_000;
}

function fromDayNumber(n: number): string {
  return new Date(n * 86_400_000).toISOString().slice(0, 10);
}

/**
 * The report's periods, oldest first, the report's own last.
 *
 * `today` is the local date in the report time zone; today itself is never inside a period,
 * because it has not ended. A custom period that reaches today or later is cut at yesterday.
 * Earlier periods are calendar months for `last_month`, and runs of the same length directly
 * before for the others.
 */
export function reportPeriods(
  query: Pick<ManagementReportQuery, "period" | "from" | "to" | "history">,
  today: string,
): ReportPeriodRange[] {
  const yesterday = dayNumber(today) - 1;
  const count = query.history;
  const out: ReportPeriodRange[] = [];

  if (query.period === "last_month") {
    const [y, m] = today.split("-").map(Number);
    for (let i = count; i >= 1; i--) {
      const first = new Date(Date.UTC(y!, m! - 1 - i, 1));
      const last = new Date(Date.UTC(y!, m! - i, 0));
      out.push({ from: first.toISOString().slice(0, 10), to: last.toISOString().slice(0, 10), kind: "month" });
    }
    return out;
  }

  let end: number;
  let length: number;
  if (query.period === "custom") {
    end = Math.min(dayNumber(query.to!), yesterday);
    length = Math.max(1, end - dayNumber(query.from!) + 1);
  } else {
    end = yesterday;
    length = query.period === "last_2_weeks" ? 14 : 90;
  }
  for (let i = count - 1; i >= 0; i--) {
    const to = end - i * length;
    out.push({ from: fromDayNumber(to - length + 1), to: fromDayNumber(to), kind: "range" });
  }
  return out;
}

export interface SeverityFour {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

/** How one period moved, from the end of the day before it to the end of its last day. */
export interface ReportPeriodFlow {
  period: ReportPeriodRange;
  /** False when the history does not reach the end of this period. */
  hasData: boolean;
  /** Projects present at the start and at the end. */
  projectsAtStart: number;
  projectsAtEnd: number;
  /** Open at the end of the day before the period. */
  start: SeverityFour;
  /** In projects present at both ends: findings there at the end and not at the start. */
  added: SeverityFour;
  /**
   * In projects present at both ends: findings there at the start and gone at the end, for
   * any reason other than the project going. `fixedBreakdown` says which reason.
   */
  fixed: SeverityFour;
  fixedBreakdown: {
    /** The package left the build or moved to an unaffected version. */
    fixed: number;
    /** Someone accepted the risk. */
    accepted: number;
    /** The advisory stopped matching an unchanged package. */
    withdrawn: number;
  };
  /**
   * In projects present at both ends: findings seen for the first time because the project's source
   * was read (again), and findings out of sight at the end because it was not. Neither is anybody's doing.
   */
  newlyVisible: SeverityFour;
  notChecked: SeverityFour;
  /** Projects at the end whose source was checked before but not for their current build. */
  sourceNotChecked: number;
  /** Findings of projects that first appeared during the period, at its end. */
  newProjects: SeverityFour;
  /** Findings of projects gone by the end (deleted or deactivated), as at the start. */
  removedProjects: SeverityFour;
  /** Open at the end of the period's last day. Always start + added + newly visible - fixed - not checked + new - removed. */
  end: SeverityFour;
}

/** What the "source not checked" mark on a chart means, with the periods it stands on; null without one. */
export function sourceNotCheckedText(flows: readonly ReportPeriodFlow[], label: (p: ReportPeriodRange) => string): string | null {
  const marked = flows.filter((f) => f.hasData && (f.sourceNotChecked ?? 0) > 0);
  if (marked.length === 0) return null;
  const list = marked.map((f) => `${label(f.period)}: ${f.sourceNotChecked} project${f.sourceNotChecked === 1 ? "" : "s"}`).join(", ");
  return `Source not checked at the end of ${list}. The findings of their source packages are out of sight, not fixed.`;
}

export interface ReportProjectRef {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  squads: string[];
  /** Screen-only details for the New / Removed projects popup; never printed in the PDF. */
  tribes?: string[];
  createdAt?: string | null;
  createdBy?: string | null;
  /** False once the project has been deleted from the platform. */
  exists?: boolean;
}

export interface ReportTopProject {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  squads: string[];
  tribes: string[];
  critical: number;
  high: number;
  medium: number;
  low: number;
  /** Open findings known to be exploited, any severity. */
  exploited: number;
}

export interface ReportExploitedProject {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  squads: string[];
  tribes: string[];
  exploited: number;
  /** The exploited advisories, CVE numbers where there is one. */
  vulnerabilities: string[];
}

export interface ReportTopPackage {
  /**
   * The source package: system packages built from one source (libssl3, libcrypto3 from
   * openssl) are one row, named after the source.
   */
  name: string;
  ecosystem: string;
  /** The installed package names in this row, e.g. libssl3 and libcrypto3. */
  packages: string[];
  /** Versions of it in projects with an open finding on it. */
  versions: number;
  /** Distinct advisories on the versions in use, by severity. Ranked on critical and high. */
  critical: number;
  high: number;
  medium: number;
  low: number;
  exploited: number;
  projects: number;
  /** The nearest version that clears everything with a fix, for each installed version. At most 3. */
  fixVersions: string[];
  /** One of them is in another major version than the installed one. Absent in reports made before 0.16.0. */
  majorUpgrade?: boolean;
  /** Without a fix: why. */
  noFix?: string;
  /** Advisories on the versions in use that these versions do not clear, because no fix is known. Left out when none. */
  staysOpen?: number;
  /** Where the version is a bigger step: a smaller one that clears the critical, high and KEV ones. */
  smallerSteps?: SmallerStep[];
}

export interface ReportTopVulnerability {
  /** The CVE number when the advisory has one, otherwise the scanner's own id. */
  id: string;
  /** The scanner's own id, for links to the advisory page. */
  vulnerabilityId: string;
  severity: "critical" | "high";
  exploited: boolean;
  packages: string[];
  projects: number;
  fixAvailable: boolean;
  /** No fix, and waiting will not bring one, or it is a KEV. Absent in reports made before 0.16.0. */
  needsDecision?: boolean;
}

export interface ReportSquadRow {
  name: string;
  tribes: string[];
  projects: number;
  projectsWithCriticalHigh: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ReportTribeRow {
  name: string;
  squads: number;
  projects: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ReportSquadFixes {
  name: string;
  /** Findings fixed during the period, all four severities, in projects present at both ends. */
  fixed: number;
  /** Their open findings at the start, in the same projects. */
  openAtStart: number;
}

export interface ManagementReport {
  meta: {
    generatedAt: string;
    generatedBy: string | null;
    environmentName: string;
    filter: TeamFilter;
    filterLabel: string | null;
    preset: ReportPeriodPreset;
    timeZone: string;
    vulnScanningEnabled: boolean;
    /** First day of recorded history; null with none yet. */
    historyFrom: string | null;
    /** Last day of history rebuilt from builds rather than recorded on the night; null if none. */
    backfilledThrough: string | null;
    /** The vulnerability database the period's end was judged by. */
    dbBuiltAt: string | null;
  };
  /** The report's period. Same as the last entry of `periods`. */
  period: ReportPeriodFlow;
  /** Oldest first, the report's own last. */
  periods: ReportPeriodFlow[];
  newProjects: ReportProjectRef[];
  removedProjects: ReportProjectRef[];
  exploited: { findings: number; vulnerabilities: number; projects: number };
  topProjects: ReportTopProject[];
  exploitedProjects: ReportExploitedProject[];
  topPackages: ReportTopPackage[];
  topVulnerabilities: ReportTopVulnerability[];
  topSquads: ReportSquadRow[];
  tribes: ReportTribeRow[];
  fixes: { most: ReportSquadFixes[]; fewest: ReportSquadFixes[] };
}
