import { packageIdentity } from "../../services/scanner/trivy-output.js";
import {
  EMPTY_SEVERITY_COUNTS,
  findingUrgency,
  isMajorUpgrade,
  isUndecidedFix,
  programFileEcosystems,
  staysOpenText,
  targetFor,
  type ActionPlanItem,
  type FindingStep,
  type FixAnswer,
  type FixTarget,
  type StepGroup,
  type TargetDates,
  type ProjectUrgencyCounts,
  type SeverityCounts,
  type Urgency,
  type VulnSeverity,
} from "@sbom/shared";
import { attackVectorLetter } from "./attack-vector.js";
import { compareVersions, normalizeVersion, planPackages, type FindingInput } from "./fix-advisor.js";

/**
 * A project's action plan, from the vulnerabilities in its current build.
 *
 * One line per thing to do, not per vulnerability:
 *
 *   - each application package with a fix: "upgrade lodash from 4.17.15 to 4.17.21", clearing
 *     every advisory against it at once (the version the vulnerability table names); a package
 *     installed in two versions is one line with a version for each;
 *   - packages inside a tool the image brings, such as npm's own tar: rebuild, or remove the tool;
 *   - the whole base image: one "rebuild on an up-to-date base image", because a base image is
 *     fixed by rebuilding, not by upgrading its packages one by one;
 *   - KEVs without a known fix: one line, near the top;
 *   - what will not be fixed here, or has no support any more: one line, "needs a decision";
 *   - what has no fix yet: one closing line, since there is nothing to do but wait.
 *
 * Every vulnerability lands in exactly one line, so the lines add up to the project's
 * vulnerability list (accepted risks left out) - which the tests and the live check hold to.
 * Pure: the service feeds it rows, so it can be tested without a database.
 */

export interface PlanFinding {
  componentId: number;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  origin: "app" | "os";
  vulnerabilityId: string;
  severity: VulnSeverity;
  knownExploited: boolean;
  fixState: string;
  fixVersions: string[];
  cvssVector: string | null;
  /** Where the package sits: manifest or file paths, from the SBOM. */
  paths: string[];
  /** The direct dependency that brought it in, when it is transitive. */
  pulledInBy: string[];
  /** When it was first seen in this project: the target-date clock starts here. */
  startedAt: string;
  /** What the vulnerability table says about it. Absent only where a test leaves it out. */
  step?: FindingStep;
  /** Where its fix comes from, when that was decided. */
  fixAnswer?: FixAnswer | null;
  /** The version its package goes to, as the table names it. */
  target?: FixTarget;
  /** The tool the image brings that contains it: "npm". */
  tool?: string | null;
  /** Only the project's lock file lists the package. */
  lockFileOnly?: boolean;
}

/** `stepGroup` of the finding's step. */
export function groupOf(f: PlanFinding): StepGroup {
  if (f.step) return f.step.group;
  if (f.fixState === "fixed") return "fixable";
  return f.knownExploited || f.fixState === "wont-fix" || isUndecidedFix(f.fixAnswer) ? "decision" : "waiting";
}

/** What the dates on the plan are measured against. */
export interface PlanTiming {
  targets: TargetDates;
  /** The person's previous visit; vulnerabilities seen after it are "new". */
  since: Date | null;
  now: Date;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** The target date of one vulnerability, and the rule that set it. Null when no rule applies. */
export function dueOf(f: PlanFinding, targets: TargetDates): { dueAt: Date; rule: string } | null {
  const target = targetFor({ fixable: f.fixState === "fixed", usedInAttacks: f.knownExploited, severity: f.severity }, targets);
  if (!target) return null;
  return { dueAt: new Date(new Date(f.startedAt).getTime() + target.days * DAY_MS), rule: target.rule };
}

/** Dates for a group of vulnerabilities: the earliest target, whether it has passed, anything new. */
function timingOf(rows: readonly PlanFinding[], timing: PlanTiming | undefined) {
  if (!timing) return {};
  const dues = rows
    .map((r) => dueOf(r, timing.targets))
    .filter((d): d is { dueAt: Date; rule: string } => d !== null)
    .sort((a, b) => a.dueAt.getTime() - b.dueAt.getTime());
  const first = dues[0];
  const isNew = timing.since !== null && rows.some((r) => new Date(r.startedAt) > timing.since!);
  return {
    ...(first
      ? { dueAt: first.dueAt.toISOString(), dueRule: first.rule, late: first.dueAt.getTime() < timing.now.getTime() }
      : {}),
    ...(isNew ? { isNew: true } : {}),
  };
}

export interface PlanContext {
  /** The base image's distribution, e.g. "Debian GNU/Linux 12 (bookworm)". */
  osPretty: string | null;
  imageRef: string | null;
}

const URGENCY_RANK: Record<Urgency, number> = { now: 0, soon: 1, later: 2, none: 3 };
const SEVERITY_ORDER: VulnSeverity[] = ["critical", "high", "medium", "low", "negligible", "unknown"];

export function isRemote(f: { cvssVector: string | null }): boolean {
  return attackVectorLetter(f.cvssVector) === "N";
}

export function urgencyOf(f: PlanFinding): Urgency {
  return findingUrgency({
    fixable: f.fixState === "fixed",
    usedInAttacks: f.knownExploited,
    severity: f.severity,
    remote: isRemote(f),
  });
}

/** The counts a project's status is computed from. */
export function urgencyCounts(findings: readonly PlanFinding[], timing?: PlanTiming): ProjectUrgencyCounts {
  const c: ProjectUrgencyCounts = {
    total: 0, now: 0, nowUsedInAttacks: 0, soon: 0, later: 0, none: 0, noneSerious: 0, late: 0, newSinceVisit: 0,
    decision: 0, kevWithoutFix: 0, waitingSerious: 0, malicious: 0,
  };
  for (const f of findings) {
    if (timing) {
      const due = dueOf(f, timing.targets);
      if (due && due.dueAt.getTime() < timing.now.getTime()) c.late += 1;
      if (timing.since && new Date(f.startedAt) > timing.since) c.newSinceVisit += 1;
    }
    c.total += 1;
    const u = urgencyOf(f);
    c[u] += 1;
    if (u === "now" && f.knownExploited) c.nowUsedInAttacks += 1;
    if (u !== "none") continue;
    const serious = f.severity === "critical" || f.severity === "high";
    if (serious) c.noneSerious += 1;
    if (f.knownExploited) c.kevWithoutFix! += 1;
    if (groupOf(f) === "decision") c.decision! += 1;
    else if (serious) c.waitingSerious! += 1;
  }
  return c;
}

function countsOf(findings: readonly PlanFinding[]): SeverityCounts {
  const counts = { ...EMPTY_SEVERITY_COUNTS };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

function mostUrgent(findings: readonly PlanFinding[]): Urgency {
  return findings.map(urgencyOf).sort((a, b) => URGENCY_RANK[a] - URGENCY_RANK[b])[0] ?? "none";
}

/** "1 KEV, 2 critical, 3 high" - what an action clears, worst first. */
export function describeFindings(findings: readonly PlanFinding[]): string {
  const parts: string[] = [];
  const attacks = findings.filter((f) => f.knownExploited).length;
  if (attacks > 0) parts.push(`${attacks} KEV`);
  const counts = countsOf(findings);
  for (const s of SEVERITY_ORDER) {
    if (counts[s] === 0) continue;
    const remote = findings.filter((f) => f.severity === s && isRemote(f)).length;
    const label = s === "unknown" ? "of unknown severity" : s;
    parts.push(`${counts[s]} ${label}${(s === "critical" || s === "high") && remote > 0 ? ` (${remote} remote)` : ""}`);
  }
  return parts.join(", ");
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** How big a version change is, from the first two numbers. */
export function changeSize(from: string | null, to: string | null): "patch" | "minor" | "major" | "unknown" {
  const nums = (v: string | null) => (normalizeVersion(v ?? "") ?? "").match(/\d+/g)?.map(Number) ?? [];
  const a = nums(from);
  const b = nums(to);
  if (a.length === 0 || b.length === 0) return "unknown";
  if (a[0] !== b[0]) return "major";
  if ((a[1] ?? 0) !== (b[1] ?? 0)) return "minor";
  return "patch";
}

/**
 * The line to copy for an upgrade, in the package manager's own words. Null where there is no
 * single obvious command (the developer then has the version and the place to change it).
 */
export function upgradeLine(ecosystem: string, name: string, version: string, purl: string | null): string | null {
  const eco = ecosystem.toLowerCase();
  switch (eco) {
    case "npm":
      return `npm install ${name}@${version}`;
    case "pypi":
    case "python":
      return `${name}>=${version}`;
    case "maven": {
      // purl: pkg:maven/group/artifact@version
      const m = /^pkg:maven\/([^/]+)\/([^@?#]+)/.exec(purl ?? "");
      const group = m?.[1] ?? name.split(":")[0] ?? name;
      const artifact = m?.[2] ?? name.split(":").pop() ?? name;
      return `<dependency><groupId>${group}</groupId><artifactId>${artifact}</artifactId><version>${version}</version></dependency>`;
    }
    case "golang":
    case "go":
    case "go-module":
      return `go get ${name}@${version.startsWith("v") ? version : `v${version}`}`;
    case "nuget":
      return `dotnet add package ${name} --version ${version}`;
    case "gem":
    case "rubygems":
      return `gem "${name}", ">= ${version}"`;
    case "cargo":
    case "rust-crate":
      return `cargo update -p ${name} --precise ${version}`;
    case "composer":
    case "php-composer":
      return `composer require ${name}:^${version}`;
    default:
      return null;
  }
}

/** Builds the plan. Items come back unsorted by module; the frame sorts by priority. */
export function buildActionPlan(
  findings: readonly PlanFinding[],
  context: PlanContext,
  timing?: PlanTiming,
): ActionPlanItem[] {
  const items: ActionPlanItem[] = [];
  const fixable = (f: PlanFinding) => f.fixState === "fixed";
  const noFix: PlanFinding[] = findings.filter((f) => !fixable(f));

  // --- application packages: one upgrade each ---------------------------------------
  const appFixable = findings.filter((f) => f.origin === "app" && fixable(f) && !f.tool);
  const byPackage = new Map<string, PlanFinding[]>();
  for (const f of appFixable) {
    const key = packageIdentity(f);
    const list = byPackage.get(key);
    if (list) list.push(f);
    else byPackage.set(key, [f]);
  }
  for (const [key, rows] of byPackage) {
    const first = rows[0]!;
    const versions = versionsOf(rows);
    const { from, to } = versions[versions.length - 1]!;
    const urgency = mostUrgent(rows);
    const notes = versionNotes(versions);
    const belowOne = versions.some((v) => v.target?.belowOne);
    const major = versions.some((v) => isMajorUpgrade(v.from, v.to));
    // Below 1.0 the numbers do not say how big a step is.
    const size = major ? "major" : belowOne ? "unknown" : changeSize(from, to);
    const several = versions.length > 1 && versions.every((v) => v.from && v.to);
    const pulledInBy = [...new Set(rows.flatMap((r) => r.pulledInBy))];
    const paths = [...new Set(rows.flatMap((r) => r.paths))];
    const where =
      rows.every((r) => r.lockFileOnly)
        ? "Listed in the project's lock file. Upgrade it, or the package that brings it in, and commit the new lock file."
        : pulledInBy.length > 0
        ? `Brought in by ${pulledInBy.slice(0, 3).join(", ")}: upgrade that, or pin ${first.name} to ${to ?? "a fixed version"} in the application's dependency file.`
        : paths.length > 0
          ? `Found at ${paths.slice(0, 2).join(", ")}${paths.length > 2 ? ` and ${paths.length - 2} more` : ""}. Change the version in the application's dependency file, not in the running container.`
          : "Change the version in the application's dependency file, not in the running container.";
    const copyLine = to ? upgradeLine(first.ecosystem, first.name, to, first.purl) : null;

    items.push({
      key: `upgrade:${key}`,
      kind: "upgrade",
      title: several
        ? `Require ${first.name} ${versions.map((v) => `${v.to} (now ${v.from})`).join(" and ")} in the application`
        : to
        ? `Require ${first.name} ${to} in the application (now ${from ?? "?"})`
        : `Require a fixed version of ${first.name} in the application`,
      reason: `${versions.every((v) => v.target?.noCommon) ? "About" : "Clears"} ${plural(rows.length, "vulnerability", "vulnerabilities")}: ${describeFindings(rows)}. The next build of the application picks up the new version; the running container is replaced, not patched.${notes}`,
      urgency,
      priority: URGENCY_RANK[urgency] * 100_000 - rows.length,
      clears: rows.length,
      counts: countsOf(rows),
      usedInAttacks: rows.filter((r) => r.knownExploited).length,
      remote: rows.filter(isRemote).length,
      size,
      ...(where ? { where } : {}),
      ...(copyLine ? { copyLine } : {}),
      packageName: first.name,
      packageEcosystem: first.ecosystem,
      ...(from ? { fromVersion: from } : {}),
      ...(to ? { toVersion: to } : {}),
      ...(major ? { majorUpgrade: true } : {}),
      ...(several ? { versions: versions.map((v) => ({ from: v.from!, to: v.to! })) } : {}),
      vulnerabilityIds: [...new Set(rows.map((r) => r.vulnerabilityId))],
      ...timingOf(rows, timing),
    });
  }

  // --- inside a tool the image brings: rebuild, or remove the tool -----------------------
  for (const tool of [...new Set(findings.filter(fixable).flatMap((f) => (f.tool ? [f.tool] : [])))].sort()) {
    const rows = findings.filter((f) => f.tool === tool && fixable(f));
    const urgency = mostUrgent(rows);
    const names = [...new Set(rows.map((r) => r.name))];
    items.push({
      key: `image-tool:${tool}`,
      kind: "base-image",
      title: `Rebuild on the newest image, or remove ${tool} from the final image`,
      reason: `Clears ${plural(rows.length, "vulnerability", "vulnerabilities")} in ${listed(names)}: ${describeFindings(rows)}. The image brings its own ${tool}, which contains ${names.length === 1 ? "it" : "them"}; the application's own dependencies are not affected. The newest image may still contain the old version.`,
      urgency,
      priority: URGENCY_RANK[urgency] * 100_000 - rows.length,
      clears: rows.length,
      counts: countsOf(rows),
      usedInAttacks: rows.filter((r) => r.knownExploited).length,
      remote: rows.filter(isRemote).length,
      size: "rebuild",
      where: `The Dockerfile of the application${context.imageRef ? ` (built as ${context.imageRef})` : ""}.`,
      vulnerabilityIds: [...new Set(rows.map((r) => r.vulnerabilityId))],
      ...timingOf(rows, timing),
    });
  }

  // --- the base image: one rebuild ----------------------------------------------------
  const osFixable = findings.filter((f) => f.origin === "os" && fixable(f));
  if (osFixable.length > 0) {
    const urgency = mostUrgent(osFixable);
    const packages = new Set(osFixable.map((f) => `${f.ecosystem}:${f.name}`)).size;
    const base = context.osPretty ?? "runtime image";
    const programs = programUpgrades(osFixable);
    const osOpen = findings.filter((f) => f.origin === "os" && !fixable(f)).length;
    items.push({
      key: "base-image",
      kind: "base-image",
      title: `Move to a newer release of the runtime image (${base})`,
      reason: `Clears ${plural(osFixable.length, "vulnerability", "vulnerabilities")} in ${plural(packages, "package")} that come with the runtime image: ${describeFindings(osFixable)}. Do not upgrade these packages one by one: take the newer release of the image the application is built on, and rebuild the application on it.${
        programs.length > 0 ? ` The new image must have ${programs.join(", ")} or newer.` : ""
      }${osOpen > 0 ? ` ${osOpen} more in the image ${osOpen === 1 ? "has no fix and stays" : "have no fix and stay"} open.` : ""}`,
      urgency,
      priority: URGENCY_RANK[urgency] * 100_000 - osFixable.length,
      clears: osFixable.length,
      counts: countsOf(osFixable),
      usedInAttacks: osFixable.filter((r) => r.knownExploited).length,
      remote: osFixable.filter(isRemote).length,
      size: "rebuild",
      where: `The FROM line of the application's Dockerfile${context.imageRef ? ` (built as ${context.imageRef})` : ""}: point it at the newest release of its runtime image, then rebuild with --pull so the new release is downloaded.`,
      copyLine: "docker build --pull .",
      vulnerabilityIds: [...new Set(osFixable.map((r) => r.vulnerabilityId))],
      ...timingOf(osFixable, timing),
    });
  }

  // --- no fix: a KEV first, then what needs a decision, then what can only be waited for ---
  const without = (key: "kev-no-fix" | "decision" | "no-fix", rows: PlanFinding[], priority: number, title: string, reason: string) => {
    if (rows.length === 0) return;
    items.push({
      key,
      kind: key,
      title,
      reason,
      urgency: "none",
      priority,
      clears: 0,
      counts: countsOf(rows),
      usedInAttacks: rows.filter((r) => r.knownExploited).length,
      remote: rows.filter(isRemote).length,
      vulnerabilityIds: [...new Set(rows.map((r) => r.vulnerabilityId))],
      ...(timing?.since && rows.some((r) => new Date(r.startedAt) > timing.since!) ? { isNew: true } : {}),
    });
  };
  const kev = noFix.filter((f) => f.knownExploited);
  const decision = noFix.filter((f) => !f.knownExploited && groupOf(f) === "decision");
  const waiting = noFix.filter((f) => !f.knownExploited && groupOf(f) === "waiting");
  const names = (rows: readonly PlanFinding[]) => listed([...new Set(rows.map((f) => f.name))]);
  // After what can be fixed now, before what can be fixed soon: the place of the status.
  // A fix named for another package only: known, but not one to install.
  const named = (f: PlanFinding) => isUndecidedFix(f.fixAnswer);
  const kevNamed = kev.filter(named);
  without("kev-no-fix", kev, 50_000,
    `No fix is ${kevNamed.length > 0 ? "confirmed" : "known"} for ${plural(kev.length, "KEV vulnerability", "KEV vulnerabilities")} in ${names(kev)}`,
    `Attackers already use this. Limit access, replace it, or accept the risk.${kevNamed.length > 0 ? ` For ${names(kevNamed)}, the advisory names a fix in another package: open the vulnerability.` : ""}`);
  without("decision", decision, 900_000,
    `Decide about ${plural(decision.length, "vulnerability", "vulnerabilities")} ${decision.some(named) ? "without a confirmed fix" : "that will not be fixed here"}`,
    `${describeFindings(decision)}. ${reasonsOf(decision)}${decision.some(named) ? " Where a fix is named for another package, check the advisory first." : ""} Use another image or package, remove it, or accept the risk.`);
  without("no-fix", waiting, 1_000_000,
    `No fix yet for ${plural(waiting.length, "vulnerability", "vulnerabilities")}`,
    `In ${names(waiting)}: ${describeFindings(waiting)}. Nothing to do until a fix is published; they will move up here when one is.`);

  return items;
}

/** "a, b, c, d and 3 more". */
function listed(names: readonly string[]): string {
  return `${names.slice(0, 4).join(", ")}${names.length > 4 ? ` and ${names.length - 4} more` : ""}`;
}

/** "Ubuntu will not fix: acl, util-linux. No more updates for ...". */
function reasonsOf(rows: readonly PlanFinding[]): string {
  const by = new Map<string, Set<string>>();
  for (const f of rows) {
    const why = f.step?.fixedIn ?? "Will not be fixed";
    by.set(why, (by.get(why) ?? new Set()).add(f.name));
  }
  return [...by].map(([why, packages]) => `${why}: ${listed([...packages])}.`).join(" ");
}

interface VersionStep {
  from: string | null;
  to: string | null;
  target: FixTarget | undefined;
}

/** One entry per installed version, oldest first: each goes to its own nearest fix. */
function versionsOf(rows: readonly PlanFinding[]): VersionStep[] {
  const byVersion = new Map<string, PlanFinding[]>();
  for (const r of rows) byVersion.set(r.version ?? "", [...(byVersion.get(r.version ?? "") ?? []), r]);
  return [...byVersion.values()]
    .sort((a, b) => compareVersions(a[0]!.version ?? "", b[0]!.version ?? ""))
    .map((list) => ({
      from: list[0]!.version,
      to: list[0]!.target ? list[0]!.target.version : (planPackages(list.map(toFindingInput))[0]?.minimumVersion ?? null),
      target: list[0]!.target,
    }));
}

/** What the table says beside the version: a smaller upgrade that helps, and what to look out for. */
function versionNotes(versions: readonly VersionStep[]): string {
  const several = versions.length > 1;
  const notes = versions.some((v) => v.target?.noCommon)
    ? ["No single version is known to clear every one that has a fix: open each vulnerability to see its own fixed versions."]
    : [];
  notes.push(...versions.flatMap((v) => {
    const p = v.target?.partial;
    return p ? [`${several ? `From ${v.from}, ` : ""}${p.version} already clears ${p.clears} of ${p.of}.`] : [];
  }));
  if (versions.some((v) => isMajorUpgrade(v.from, v.to))) notes.push("Major upgrade: check for breaking changes and test.");
  if (versions.some((v) => v.target?.belowOne)) notes.push("Versions below 1.0 can break things in any update. Test it.");
  const open = staysOpenText(versions.reduce((n, v) => n + (v.target?.staysOpen ?? 0), 0));
  if (open) notes.push(open);
  return notes.length > 0 ? ` ${notes.join(" ")}` : "";
}

/**
 * Programs compiled into the image (PHP, Node, nginx found as files) and the version each must
 * reach: "PHP 8.3.38 (now 8.3.35)". An image tag names them, so this is what to look for when
 * choosing the new one. Distribution packages are left out: the image release fixes those.
 */
function programUpgrades(rows: readonly PlanFinding[]): string[] {
  const byProgram = new Map<string, PlanFinding[]>();
  for (const f of rows) {
    if (!(programFileEcosystems as readonly string[]).includes(f.ecosystem.toLowerCase())) continue;
    const key = runtimeLabel(f.name);
    const list = byProgram.get(key);
    if (list) list.push(f);
    else byProgram.set(key, [f]);
  }
  const out: string[] = [];
  for (const [label, list] of byProgram) {
    // Files of one program (php-cli, libphp) come together: the highest version any of them needs.
    const steps = versionsOf(list).filter((v) => v.to !== null);
    const highest = list
      .map((f) => f.target?.version ?? null)
      .filter((v): v is string => v !== null)
      .reduce<string | null>((a, b) => (a === null || compareVersions(b, a) > 0 ? b : a), steps[steps.length - 1]?.to ?? null);
    const to = highest;
    if (!to) continue;
    const from = steps[steps.length - 1]?.from ?? list[0]!.version;
    out.push(`${label} ${to}${from ? ` (now ${from})` : ""}`);
  }
  return out.sort();
}

/** "php-cli" and "libphp" read as PHP, "node" as Node.js; other programs keep their name. */
function runtimeLabel(name: string): string {
  const n = name.toLowerCase();
  if (n === "php" || n === "php-cli" || n === "php-fpm" || n === "libphp") return "PHP";
  if (n === "node" || n === "nodejs") return "Node.js";
  if (n === "python" || n === "python3") return "Python";
  if (n === "openjdk" || n === "java") return "Java";
  return name;
}

function toFindingInput(f: PlanFinding): FindingInput {
  return {
    componentId: f.componentId,
    name: f.name,
    version: f.version,
    ecosystem: f.ecosystem,
    purl: f.purl,
    origin: f.origin,
    vulnerabilityId: f.vulnerabilityId,
    severity: f.severity,
    knownExploited: f.knownExploited,
    fixState: f.fixState,
    fixVersions: f.fixVersions,
  };
}

export { compareVersions };
