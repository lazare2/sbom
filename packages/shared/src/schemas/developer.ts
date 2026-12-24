import { z } from "zod";
import type { SeverityCounts, VulnSeverity } from "./vulnerability.js";
import type { ProjectInstanceSummary } from "./project-instance.js";

/**
 * The developer view: "My projects" with a status in words, and a project's action plan.
 *
 * ## The rules, in one place
 *
 * Each vulnerability gets an urgency; a project's status is its most urgent one. Accepted risks
 * never count. Step 5 makes the values editable (target dates); until then they live here.
 *
 *   now    a fix is available, and it is used in real attacks (CISA KEV), or it is critical and
 *          can be attacked remotely (CVSS AV:N)
 *   soon   a fix is available, and it is critical or high
 *   later  a fix is available, lower severity
 *   none   no fix: a decision (see `stepGroup`), or nothing to do but wait
 *
 * Project status:
 *   Fix now          some vulnerability is `now`
 *   KEV without a fix  otherwise, some KEV has no known fix; accepting the risk clears it
 *   Fix soon         otherwise, some is `soon`
 *   No recent build  otherwise, the last build is older than the "stale" limit, or there is none
 *   Nothing to do    otherwise
 */

export const urgencies = ["now", "soon", "later", "none"] as const;
export type Urgency = (typeof urgencies)[number];

export const projectStatuses = ["fix-now", "kev-without-fix", "fix-soon", "no-recent-build", "nothing-to-do"] as const;
export type ProjectStatus = (typeof projectStatuses)[number];

export const PROJECT_STATUS_LABELS: Record<ProjectStatus, string> = {
  "fix-now": "Fix now",
  "kev-without-fix": "KEV without a fix",
  "fix-soon": "Fix soon",
  "no-recent-build": "No recent build",
  "nothing-to-do": "Nothing to do",
};

/** Sorts "most urgent first". */
export const PROJECT_STATUS_RANK: Record<ProjectStatus, number> = {
  "fix-now": 0,
  "kev-without-fix": 1,
  "fix-soon": 2,
  "no-recent-build": 3,
  "nothing-to-do": 4,
};

export interface UrgencyInput {
  fixable: boolean;
  usedInAttacks: boolean;
  severity: VulnSeverity;
  remote: boolean;
}

export function findingUrgency(f: UrgencyInput): Urgency {
  if (!f.fixable) return "none";
  if (f.usedInAttacks || (f.severity === "critical" && f.remote)) return "now";
  if (f.severity === "critical" || f.severity === "high") return "soon";
  return "later";
}

/** What a project's status is computed from. The same numbers on the list and the project page. */
export interface ProjectUrgencyCounts {
  /** Vulnerabilities in the current build, accepted risks left out. */
  total: number;
  now: number;
  /** Of `now`: used in real attacks. The rest are critical and remote. */
  nowUsedInAttacks: number;
  soon: number;
  later: number;
  /** No fix: `decision` of them need a decision, the rest wait for one. */
  none: number;
  /** Of `none`: it will not be fixed here, support has ended, or a KEV without a known fix. Absent from an older answer. */
  decision?: number;
  /** Of `none`: KEVs. */
  kevWithoutFix?: number;
  /** Of `none`: critical or high, and only waiting. */
  waitingSerious?: number;
  /** Of `none`: critical or high. Said in the reason, because waiting on them is a risk too. */
  noneSerious: number;
  /** Past their target date (see `targetDays`). */
  late: number;
  /** First seen after the person's previous visit to the project. 0 when there was none. */
  newSinceVisit: number;
  /**
   * Malicious packages in the current build that nobody has acknowledged. Not vulnerabilities
   * and not in `total`: malware is its own kind of finding, and comes first.
   */
  malicious: number;
}

export interface ProjectStatusInput {
  counts: ProjectUrgencyCounts;
  hasBuild: boolean;
  /** The last build is older than the stale limit. */
  stale: boolean;
  /** Days since the last build, for the reason. Null without a build. */
  daysSinceBuild: number | null;
  /** Vulnerability scanning is switched off: the status cannot speak about vulnerabilities. */
  scanningOff: boolean;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** The status and the reason, always together. */
export function projectStatus(input: ProjectStatusInput): { status: ProjectStatus; reason: string } {
  const { counts: c } = input;
  const built = input.daysSinceBuild === null ? "" : `last build ${plural(input.daysSinceBuild, "day")} ago`;

  if (!input.hasBuild) return { status: "no-recent-build", reason: "No build has been received yet." };
  if (c.malicious > 0) {
    return {
      status: "fix-now",
      reason: `${plural(c.malicious, "malicious package")} in the current build: remove ${c.malicious === 1 ? "it" : "them"}, then rotate the credentials the build machines held.`,
    };
  }
  if (input.scanningOff) {
    return input.stale
      ? { status: "no-recent-build", reason: `No recent build: ${built}. Vulnerability scanning is switched off.` }
      : { status: "nothing-to-do", reason: "Vulnerability scanning is switched off, so nothing is checked." };
  }

  const staleNote =
    (c.late > 0 ? ` ${c.late} ${c.late === 1 ? "is" : "are"} past the target date.` : "") +
    (input.stale ? ` No recent build: ${built}.` : "");
  if (c.now > 0) {
    const parts: string[] = [];
    if (c.nowUsedInAttacks > 0) parts.push(`${plural(c.nowUsedInAttacks, "KEV vulnerability", "KEV vulnerabilities")}`);
    const remote = c.now - c.nowUsedInAttacks;
    if (remote > 0) parts.push(`${remote} critical that can be attacked remotely`);
    return { status: "fix-now", reason: `${parts.join(" and ")}, with a fix available.${staleNote}` };
  }
  const kev = c.kevWithoutFix ?? 0;
  if (kev > 0) {
    const also = c.soon > 0 ? ` Also ${c.soon} critical or high with a fix available.` : "";
    return {
      status: "kev-without-fix",
      reason: `${plural(kev, "KEV vulnerability", "KEV vulnerabilities")} without a known fix: limit access, replace the package, or accept the risk.${also}${staleNote}`,
    };
  }
  if (c.soon > 0) {
    return {
      status: "fix-soon",
      reason: `${plural(c.soon, "critical or high vulnerability", "critical or high vulnerabilities")} with a fix available.${staleNote}`,
    };
  }
  const notes: string[] = [];
  if (c.later > 0) notes.push(`${plural(c.later, "lower-severity fix", "lower-severity fixes")} available`);
  const decision = c.decision ?? 0;
  if (decision > 0) notes.push(`${plural(decision, "vulnerability needs a decision", "vulnerabilities need a decision")}`);
  const waiting = c.waitingSerious ?? c.noneSerious;
  if (waiting > 0) notes.push(`${waiting} critical or high without a fix yet`);
  const tail = notes.length > 0 ? ` (${notes.join("; ")})` : "";
  if (input.stale) return { status: "no-recent-build", reason: `No recent build: ${built}${tail}.` };
  return {
    status: "nothing-to-do",
    reason: c.total === 0 ? "No known vulnerabilities." : `No critical or high vulnerability with a fix${tail}.`,
  };
}

// --- Target dates ------------------------------------------------------------------------

/**
 * How many days a team has to fix a vulnerability, by rule. Only vulnerabilities with a fix
 * have one; the rest have none - nobody can be late fixing what cannot be fixed.
 *
 *   usedInAttacksDays  used in real attacks (CISA KEV), fix available      starts at 7
 *   criticalDays       critical, fix available                              starts at the
 *                      existing "critical fix" value in Needs attention (30) - the same setting
 *   highDays           high, fix available                                  starts at 60
 *
 * The clock starts when the vulnerability was first seen in that project: the later of when it
 * was first found in the package version and the project's first build containing that version.
 * Where two rules apply, the shorter one wins.
 */
export const targetDatesSchema = z.object({
  usedInAttacksDays: z.coerce.number().int().min(1).max(3650),
  criticalDays: z.coerce.number().int().min(1).max(3650),
  highDays: z.coerce.number().int().min(1).max(3650),
});
export type TargetDates = z.infer<typeof targetDatesSchema>;

export const DEFAULT_TARGET_DATES: TargetDates = { usedInAttacksDays: 7, criticalDays: 30, highDays: 60 };

export interface TargetRule {
  days: number;
  /** The rule in words, shown beside every date. */
  rule: string;
}

export function targetFor(
  f: { fixable: boolean; usedInAttacks: boolean; severity: VulnSeverity },
  t: TargetDates,
): TargetRule | null {
  if (!f.fixable) return null;
  const rules: TargetRule[] = [];
  if (f.usedInAttacks) rules.push({ days: t.usedInAttacksDays, rule: `KEV, fix available: ${t.usedInAttacksDays} days` });
  if (f.severity === "critical") rules.push({ days: t.criticalDays, rule: `critical, fix available: ${t.criticalDays} days` });
  if (f.severity === "high") rules.push({ days: t.highDays, rule: `high, fix available: ${t.highDays} days` });
  return rules.sort((a, b) => a.days - b.days)[0] ?? null;
}

// --- My projects -------------------------------------------------------------------------

export interface MyProject {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  status: ProjectStatus;
  reason: string;
  lastBuildAt: string | null;
  counts: ProjectUrgencyCounts;
  /** How the person reaches it: their squads, or a grant to them. */
  via: string[];
}

export interface MyProjectsResponse {
  projects: MyProject[];
  /** False when the person is on no squad and has no grant: the page says how to get some. */
  hasMembership: boolean;
  /**
   * `member`: the person's own projects. `admin`: every project in the environment, for an
   * administrator who is on no squad and has no grant - the same rule as My teams.
   */
  viewAs: "member" | "admin";
}

// --- Action plan -------------------------------------------------------------------------

/** One thing to do, not one vulnerability: "upgrade lodash" clears every lodash advisory. */
export interface ActionPlanItem {
  /** Stable within the module, so a later build can be matched to the same action. */
  key: string;
  kind: "upgrade" | "base-image" | "kev-no-fix" | "decision" | "no-fix" | "end-of-life" | "malicious";
  /** What to do, in plain words. */
  title: string;
  /** Why, in plain words. */
  reason: string;
  urgency: Urgency;
  /** Lower comes first. */
  priority: number;
  /** Vulnerabilities this action clears. */
  clears: number;
  counts: SeverityCounts;
  usedInAttacks: number;
  remote: number;
  /** How big the change is: `patch` and `minor` are usually safe, `major` may need code changes. */
  size?: "patch" | "minor" | "major" | "rebuild" | "unknown";
  /** Where to change it: the manifest, the Dockerfile's FROM line. */
  where?: string;
  /** A line the developer can copy. */
  copyLine?: string;
  packageName?: string;
  /** For the link to the package's page. */
  packageEcosystem?: string;
  fromVersion?: string;
  toVersion?: string;
  /** The nearest fix is in another major version. */
  majorUpgrade?: boolean;
  /** With several installed versions: the version each one goes to. `fromVersion` and `toVersion` are the newest one's. */
  versions?: Array<{ from: string; to: string }>;
  /** The advisories behind it, for the link to the full list. */
  vulnerabilityIds: string[];
  /** The earliest target date among its vulnerabilities, and the rule that set it. */
  dueAt?: string;
  dueRule?: string;
  /** Past `dueAt`. */
  late?: boolean;
  /** Some of its vulnerabilities appeared after the person's previous visit. */
  isNew?: boolean;
}

/** An action plan item, tagged with the module that contributed it. */
export interface ModuleActionPlanItem extends ActionPlanItem {
  moduleId: string;
}

export interface ActionPlanResponse {
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  name: string;
  /** The person's previous visit, which "new" is measured from. Null on a first visit. */
  previousVisitAt: string | null;
  /** True for administrators and for team leads of a squad this project belongs to. */
  canAcceptRisk: boolean;
  targets: TargetDates;
  status: ProjectStatus;
  reason: string;
  counts: ProjectUrgencyCounts;
  lastBuildAt: string | null;
  /** True while the versions named are still being put to the scanner: ask again for the final ones. */
  checking: boolean;
  items: ModuleActionPlanItem[];
}


// --- My teams (team lead view) -----------------------------------------------------------

export interface TeamAcceptedRisk {
  id: string;
  vulnerabilityId: string;
  /** Its other ids. `preferCve` picks the one to show. */
  aliases: string[];
  instanceId: string;
  /** Where it is at the current addresses. Added as an answer is sent; absent once deleted. */
  projectId?: string;
  environmentId?: string;
  projectName: string;
  /** "name version" when it is accepted for one package version only. */
  packageLabel: string | null;
  reason: string;
  expiresAt: string | null;
  /** Ends within ENDING_SOON_DAYS. */
  endingSoon: boolean;
  acceptedBy: string | null;
  acceptedAt: string;
}

/** Accepted risks ending within this many days are listed first and marked. */
export const ENDING_SOON_DAYS = 14;

/**
 * One week of the four-week trend: critical and high vulnerabilities in the build each project
 * had at the end of that week, as the vulnerability database knows them today. Accepted risks
 * are left out, as everywhere. Projects without a build by then are not counted.
 */
export interface TeamTrendPoint {
  weekEnding: string;
  critical: number;
  high: number;
  projectsCounted: number;
}

/** Findings by severity, one half of a squad's projects added up (one environment). */
export interface TeamSeverityTotals {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface MyTeam {
  squadId: string;
  name: string;
  /** The squad's projects as the projects list shows them: each half's packages and findings, apart. */
  projectRows: ProjectInstanceSummary[];
  /**
   * The projects' findings added up, their own dependencies (app) and runtime images (os) apart.
   * Projects not checked yet are left out and counted in `notChecked`; with none checked, both are null.
   */
  totals: { app: TeamSeverityTotals | null; os: TeamSeverityTotals | null; notChecked: number };
  acceptedRisks: TeamAcceptedRisk[];
  trend: TeamTrendPoint[];
}

export interface MyTeamsResponse {
  teams: MyTeam[];
  /** `lead`: the squads the person leads. `admin`: every squad, for an administrator (those they lead first). */
  viewAs: "lead" | "admin";
  /** The severities an administrator chose to show: what the PDF's columns are. */
  severities: Array<"critical" | "high" | "medium" | "low">;
  generatedAt: string;
}

/** One squad in the My Teams list, before its report is opened. */
export interface MyTeamsSquad {
  squadId: string;
  name: string;
  /** The caller leads it (as squad lead or as manager of its tribe). */
  led: boolean;
  /** Its projects in the selected environment that the caller may read, inactive ones left out. */
  projectCount: number;
}

/** The squads My Teams shows, light enough for any number of squads; each report loads on its own. */
export interface MyTeamsIndex {
  squads: MyTeamsSquad[];
  viewAs: "lead" | "admin";
}

// --- One search box ----------------------------------------------------------------------

export interface FindResults {
  query: string;
  projects: Array<{ instanceId: string; name: string }>;
  packages: Array<{ name: string; ecosystem: string; versionCount: number }>;
  /** Null when vulnerability scanning is switched off. */
  advisories: Array<{ vulnerabilityId: string; aliases: string[]; severity: string; currentProjects: number }> | null;
}
