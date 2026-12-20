import {
  EMPTY_SEVERITY_COUNTS,
  findingUrgency,
  programFileEcosystems,
  targetFor,
  type ActionPlanItem,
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
 *     every advisory against it at once (the version is the fix advisor's minimum);
 *   - the whole base image: one "rebuild on an up-to-date base image", because a base image is
 *     fixed by rebuilding, not by upgrading its packages one by one;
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
  /**
   * The environment-wide recommended version per package (recommend.ts), so the action plan and
   * the package page name the same version. Keyed `ecosystem:name`, lower case.
   */
  recommended?: ReadonlyMap<string, { version: string | null }>;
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
    malicious: 0,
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
    if (u === "none" && (f.severity === "critical" || f.severity === "high")) c.noneSerious += 1;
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

/** "1 used in real attacks, 2 critical, 3 high" - what an action clears, worst first. */
export function describeFindings(findings: readonly PlanFinding[]): string {
  const parts: string[] = [];
  const attacks = findings.filter((f) => f.knownExploited).length;
  if (attacks > 0) parts.push(`${attacks} used in real attacks`);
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
  const appFixable = findings.filter((f) => f.origin === "app" && fixable(f));
  const byPackage = new Map<string, PlanFinding[]>();
  for (const f of appFixable) {
    const key = `${f.ecosystem.toLowerCase()}:${f.name.toLowerCase()}`;
    const list = byPackage.get(key);
    if (list) list.push(f);
    else byPackage.set(key, [f]);
  }
  for (const [key, rows] of byPackage) {
    const plan = planPackages(rows.map(toFindingInput))[0];
    const first = rows[0]!;
    const from = plan?.installedVersions[plan.installedVersions.length - 1] ?? first.version;
    // The package page's version where there is one; this project's own minimum otherwise.
    const to = context.recommended?.get(key)?.version ?? plan?.minimumVersion ?? null;
    const urgency = mostUrgent(rows);
    const size = changeSize(from, to);
    const pulledInBy = [...new Set(rows.flatMap((r) => r.pulledInBy))];
    const paths = [...new Set(rows.flatMap((r) => r.paths))];
    const where =
      pulledInBy.length > 0
        ? `Brought in by ${pulledInBy.slice(0, 3).join(", ")}: upgrade that, or pin ${first.name} to ${to ?? "a fixed version"} in the application's dependency file.`
        : paths.length > 0
          ? `Found at ${paths.slice(0, 2).join(", ")}${paths.length > 2 ? ` and ${paths.length - 2} more` : ""}. Change the version in the application's dependency file, not in the running container.`
          : "Change the version in the application's dependency file, not in the running container.";
    const copyLine = to ? upgradeLine(first.ecosystem, first.name, to, first.purl) : null;

    items.push({
      key: `upgrade:${key}`,
      kind: "upgrade",
      title: to
        ? `Require ${first.name} ${to} in the application (now ${from ?? "?"})`
        : `Require a fixed version of ${first.name} in the application`,
      reason: `Clears ${plural(rows.length, "vulnerability", "vulnerabilities")}: ${describeFindings(rows)}. The next build of the application picks up the new version; the running container is replaced, not patched.${
        size === "major" ? " A major version: check the release notes for breaking changes." : ""
      }`,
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
      vulnerabilityIds: [...new Set(rows.map((r) => r.vulnerabilityId))],
      ...timingOf(rows, timing),
    });
  }

  // --- the base image: one rebuild ----------------------------------------------------
  const osFixable = findings.filter((f) => f.origin === "os" && fixable(f));
  if (osFixable.length > 0) {
    const urgency = mostUrgent(osFixable);
    const packages = new Set(osFixable.map((f) => `${f.ecosystem}:${f.name}`)).size;
    const base = context.osPretty ?? "base image";
    const programs = programUpgrades(osFixable);
    items.push({
      key: "base-image",
      kind: "base-image",
      title: `Move to a newer release of the runtime image (${base})`,
      reason: `Clears ${plural(osFixable.length, "vulnerability", "vulnerabilities")} in ${plural(packages, "package")} that come with the runtime image: ${describeFindings(osFixable)}. Do not upgrade these packages one by one: take the newer release of the image the application is built on, and rebuild the application on it.${
        programs.length > 0 ? ` The new image must have ${programs.join(", ")} or newer.` : ""
      }`,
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

  // --- no fix yet: one closing line ---------------------------------------------------
  if (noFix.length > 0) {
    const packages = [...new Set(noFix.map((f) => f.name))];
    items.push({
      key: "no-fix",
      kind: "no-fix",
      title: `No fix yet for ${plural(noFix.length, "vulnerability", "vulnerabilities")}`,
      reason: `In ${packages.slice(0, 4).join(", ")}${packages.length > 4 ? ` and ${packages.length - 4} more` : ""}: ${describeFindings(noFix)}. Nothing to do until a fix is published; they will move up here when one is.`,
      urgency: "none",
      priority: 1_000_000,
      clears: 0,
      counts: countsOf(noFix),
      usedInAttacks: noFix.filter((r) => r.knownExploited).length,
      remote: noFix.filter(isRemote).length,
      vulnerabilityIds: [...new Set(noFix.map((r) => r.vulnerabilityId))],
      ...(timing?.since && noFix.some((r) => new Date(r.startedAt) > timing.since!) ? { isNew: true } : {}),
    });
  }

  return items;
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
    const plan = planPackages(list.map(toFindingInput))[0];
    const to = plan?.minimumVersion;
    if (!to) continue;
    const from = plan.installedVersions[plan.installedVersions.length - 1] ?? list[0]!.version;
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
