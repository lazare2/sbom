import { publishedOf, type ListsOf } from "../package-versions/stored-lists.js";
import { packageIdentity } from "../../services/scanner/trivy-output.js";
import { sql } from "drizzle-orm";
import {
  EMPTY_SEVERITY_COUNTS,
  isMajorUpgrade,
  osPackageEcosystems,
  type CandidateAdvisory,
  type CandidateCheck,
  type FixRecommendation,
  type FixRecommendationAdvisory,
  type FixRecommendationQuery,
  type FixRecommendationReport,
  type FixRecommendationStatus,
  type FixRecommendationTarget,
  type FixRanges,
  type FixState,
  type VulnSeverity,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import { instanceReadableBy, type ReadAccess } from "../environments/environment.service.js";
import type { MatchResult, ParsedFinding, ScannablePackage, VulnerabilityScanner } from "../../services/scanner/index.js";
import { findingKey, stayingOpen, type PackageGroup } from "./package-rows.js";
import { startsOf, type PackageRowsService } from "./package-rows.service.js";
import { raise, ruleOf } from "./fix-target.js";
import { NOT_SUPPRESSED, SCOPE_GROUP_EXPR, scopePredicate } from "./scope.js";

/**
 * Fix recommendations: one upgrade target per vulnerable package, checked before it is offered.
 *
 * Two halves. The pure half below turns the findings already stored for a build into a minimum
 * version per package. The service half asks the scanner about that version as though it were a
 * package in an SBOM, and walks forward while the answer is still "affected, fixed in a later
 * version". The contract and its limits are described in `schemas/fix-recommendation`.
 */

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

/**
 * One fix-version string, cleaned of the notation providers wrap it in.
 *
 * Grype reports bare versions. Xray reports `[2.15.0]`-style ranges, and occasionally a
 * leading operator. Neither the brackets nor the operator are part of the version, and a
 * comparator handed `[2.15.0]` would order it by the bracket.
 */
export function normalizeVersion(raw: string): string | null {
  let v = raw.trim();
  v = v.replace(/^[[(]+/, "").replace(/[\])]+$/, "");
  if (v.includes(",")) v = v.split(",").map((part) => part.trim()).find((part) => part !== "") ?? "";
  v = v.replace(/^[<>=^\s]+/, "").trim();
  if (/^v\d/i.test(v)) v = v.slice(1);
  return v === "" ? null : v;
}

type Token = { kind: "num"; value: number } | { kind: "str"; value: string } | { kind: "tilde" };

/** Words that mark a version as earlier than the release they qualify, in order. */
const PRE_RELEASE_RANK: Record<string, number> = {
  snapshot: 0,
  dev: 0,
  alpha: 1,
  a: 1,
  beta: 2,
  b: 2,
  milestone: 3,
  m: 3,
  rc: 4,
  cr: 4,
  pre: 4,
  preview: 4,
  ea: 4,
};

/** Words that mean "the release itself": `1.0.Final` is `1.0`. */
const RELEASE_WORDS = new Set(["final", "ga", "release", "r"]);

interface Tokenized {
  epoch: number;
  tokens: readonly Token[];
}

/** One page compares the same few hundred versions thousands of times. Emptied when full. */
const tokenized = new Map<string, Tokenized>();

function tokenize(version: string): Tokenized {
  let known = tokenized.get(version);
  if (!known) {
    if (tokenized.size >= 20_000) tokenized.clear();
    known = readTokens(version);
    tokenized.set(version, known);
  }
  return known;
}

function readTokens(version: string): Tokenized {
  let rest = version;
  let epoch = 0;
  // Debian and RPM epochs: `1:2.3-4` sorts after any `2.x` with no epoch.
  const epochMatch = /^(\d+):(.+)$/.exec(rest);
  if (epochMatch) {
    epoch = Number(epochMatch[1]);
    rest = epochMatch[2]!;
  }
  const tokens: Token[] = [];
  for (const match of rest.matchAll(/(\d+)|([a-z]+)|(~)/gi)) {
    if (match[1] !== undefined) tokens.push({ kind: "num", value: Number(match[1]) });
    else if (match[2] !== undefined) tokens.push({ kind: "str", value: match[2].toLowerCase() });
    else tokens.push({ kind: "tilde" });
  }
  return { epoch, tokens };
}

/** How a token compares against the end of a shorter version: negative means it sorts before. */
function againstEnd(token: Token): number {
  if (token.kind === "tilde") return -1; // Debian: `1.0~rc1` < `1.0`
  if (token.kind === "num") return 1; // `1.0.1` > `1.0`
  if (token.value in PRE_RELEASE_RANK) return -1; // `1.0-rc1` < `1.0`
  if (RELEASE_WORDS.has(token.value)) return 0; // `1.0.Final` = `1.0`
  return 1; // `1.0-sp1`, `1.0-1ubuntu1`: a revision after the release
}

/**
 * Orders two version strings, ecosystem-blind.
 *
 * A heuristic, and stated as one: Maven, npm, PyPI, Debian and RPM each define their own
 * ordering, and none of them is implemented exactly. What is implemented is the part they agree
 * on - numeric runs compare as numbers, `~` and the common pre-release words sort before the
 * release they qualify, an epoch outranks everything - which orders the fix versions scanners
 * actually report correctly in the overwhelming majority of cases. The recommendation is then
 * checked against the scanner, which is what catches the cases this gets wrong.
 */
export function compareVersions(left: string, right: string): number {
  const a = tokenize(left);
  const b = tokenize(right);
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;

  const length = Math.max(a.tokens.length, b.tokens.length);
  for (let i = 0; i < length; i++) {
    const x = a.tokens[i];
    const y = b.tokens[i];
    if (x === undefined && y === undefined) return 0;
    if (x === undefined) {
      const order = againstEnd(y!);
      if (order !== 0) return -order;
      continue;
    }
    if (y === undefined) {
      const order = againstEnd(x);
      if (order !== 0) return order;
      continue;
    }

    if (x.kind === "tilde" || y.kind === "tilde") {
      if (x.kind === y.kind) continue;
      return x.kind === "tilde" ? -1 : 1;
    }
    if (x.kind === "num" && y.kind === "num") {
      if (x.value !== y.value) return x.value < y.value ? -1 : 1;
      continue;
    }
    // A number outranks a word in the same position: `1.0.1` > `1.0.rc1`.
    if (x.kind === "num") return 1;
    if (y.kind === "num") return -1;

    const rank = (word: string) =>
      word in PRE_RELEASE_RANK ? PRE_RELEASE_RANK[word]! : RELEASE_WORDS.has(word) ? 5 : 6;
    const rx = rank(x.value);
    const ry = rank(y.value);
    if (rx !== ry) return rx < ry ? -1 : 1;
    if (rx === 6 && x.value !== y.value) return x.value < y.value ? -1 : 1;
  }
  return 0;
}

const isOsPackage = (ecosystem: string) => (osPackageEcosystems as readonly string[]).includes(ecosystem.toLowerCase());

function maxVersion(versions: readonly string[]): string | null {
  let best: string | null = null;
  for (const v of versions) if (best === null || compareVersions(v, best) > 0) best = v;
  return best;
}

/**
 * The fix that applies to an installed version: the lowest one above it.
 *
 * An advisory can list several fixed versions, one per release line (`2.12.2`, `2.15.0`), and
 * the one that matters is the nearest upgrade, not the newest release. Versions at or below the
 * installed one are ignored - they belong to an older line - and if nothing is above it, there
 * is no fix to recommend from this advisory.
 */
export function chooseFix(fixVersions: readonly string[], installed: string | null): string | null {
  const candidates = fixVersions
    .map(normalizeVersion)
    .filter((v): v is string => v !== null)
    .filter((v) => installed === null || compareVersions(v, installed) > 0);
  let best: string | null = null;
  for (const v of candidates) if (best === null || compareVersions(v, best) < 0) best = v;
  return best;
}

/**
 * The package URL with another version in it.
 *
 * Qualifiers survive, and they are the reason this is done on the purl rather than on name and
 * version: `?distro=debian-12` is what tells the scanner which advisories apply to a deb, and a
 * candidate checked without it would be compared against the wrong distribution.
 *
 * The version is the part after the *last* `@` in the path, so a scoped npm name spelled with a
 * literal `@` (`pkg:npm/@babel/core@7.0.0`) keeps its scope.
 */
export function withVersion(purl: string, version: string): string | null {
  if (!purl.startsWith("pkg:")) return null;
  const cut = purl.search(/[?#]/);
  let base = cut < 0 ? purl : purl.slice(0, cut);
  const tail = cut < 0 ? "" : purl.slice(cut);
  const at = base.lastIndexOf("@");
  if (at > base.lastIndexOf("/")) base = base.slice(0, at);
  return `${base}@${encodeURIComponent(version)}${tail}`;
}

// ---------------------------------------------------------------------------
// From findings to a minimum version
// ---------------------------------------------------------------------------

/** One stored finding, as the report query returns it. */
export interface FindingInput {
  componentId: number;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  origin: "app" | "os";
  vulnerabilityId: string;
  aliases?: string[];
  severity: VulnSeverity;
  knownExploited: boolean;
  fixState: string;
  fixVersions: string[];
  fixBoundaries?: string[] | null;
  fixRanges?: FixRanges | null;
}

/** A package with its minimum, before any checking. */
export interface PackagePlan {
  key: string;
  name: string;
  ecosystem: string;
  origin: "app" | "os";
  installedVersions: string[];
  /** The purl to substitute candidate versions into, from the newest installed version. */
  purl: string | null;
  advisories: FixRecommendationAdvisory[];
  minimumVersion: string | null;
  /** Fixes are named, but no version is known to clear them all. */
  noCommon: boolean;
  resolvedByMinimum: number;
  /** The lowest version from this one up that clears every finding. Null when none is known. */
  lift: (version: string) => string | null;
}

const SEVERITY_RANK: Record<VulnSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  negligible: 1,
  unknown: 0,
};

/**
 * Groups findings by package and works out the least upgrade that clears them.
 *
 * Grouped by ecosystem and name, not by component, because "the same package" is what the
 * upgrade is about: a build carrying log4j 2.14 in one jar and 2.16 in another is fixed by
 * moving both to one version, and two rows recommending different ones would be two answers to
 * one question.
 *
 * The minimum starts at the highest of the per-advisory fixes, never below a version already
 * shipped - recommending 2.15 to a build that also ships 2.16 would be advising a downgrade - and
 * is raised until it clears every one of them (`fix-target.ts`). An operating system package has the
 * one fix its distribution names, and is not raised.
 */
export function planPackages(
  findings: readonly FindingInput[],
  /** What one package is. A caller that knows only names keeps the default. */
  identity: (f: FindingInput) => string = (f) => `${f.ecosystem.toLowerCase()}:${f.name.toLowerCase()}`,
): PackagePlan[] {
  const groups = new Map<string, FindingInput[]>();
  for (const finding of findings) {
    const key = identity(finding);
    const list = groups.get(key);
    if (list) list.push(finding);
    else groups.set(key, [finding]);
  }

  const plans: PackagePlan[] = [];
  for (const [key, rows] of groups) {
    const first = rows[0]!;
    const installed = [...new Set(rows.map((r) => r.version).filter((v): v is string => v !== null))]
      .sort(compareVersions);
    const newestInstalled = installed[installed.length - 1] ?? null;

    // One advisory can be reported against two installed versions; it is one advisory to fix.
    const seen = new Set<string>();
    const advisories: FixRecommendationAdvisory[] = [];
    for (const row of rows) {
      const id = `${row.vulnerabilityId}@${row.version ?? ""}`;
      if (seen.has(id)) continue;
      seen.add(id);
      advisories.push({
        vulnerabilityId: row.vulnerabilityId,
        aliases: row.aliases ?? [],
        severity: row.severity,
        knownExploited: row.knownExploited,
        installedVersion: row.version,
        fixVersions: row.fixVersions,
        fixedIn: chooseFix(row.fixVersions, row.version),
        fixState: row.fixState,
      });
    }
    advisories.sort(
      (x, y) =>
        SEVERITY_RANK[y.severity] - SEVERITY_RANK[x.severity] ||
        x.vulnerabilityId.localeCompare(y.vulnerabilityId),
    );

    const fixes = advisories.map((a) => a.fixedIn).filter((v): v is string => v !== null);
    let minimum = maxVersion(fixes);
    if (minimum !== null && newestInstalled !== null && compareVersions(minimum, newestInstalled) < 0) {
      minimum = newestInstalled;
    }
    const os = isOsPackage(first.ecosystem);
    const rules = os ? [] : [...new Map(rows.map((r) => [`${r.vulnerabilityId}@${r.version ?? ""}`, r])).values()]
      .map((r) => ruleOf(r, r.version)).filter((r) => r.offered.length > 0);
    const lift = (version: string) => raise(version, rules);
    if (minimum !== null) minimum = lift(minimum);

    const purlSource =
      [...rows]
        .filter((r) => r.purl !== null)
        .sort((x, y) => compareVersions(x.version ?? "", y.version ?? ""))
        .pop() ?? null;

    plans.push({
      key,
      name: first.name,
      ecosystem: first.ecosystem,
      origin: first.origin,
      installedVersions: installed,
      purl: purlSource?.purl ?? null,
      advisories,
      minimumVersion: minimum,
      noCommon: minimum === null && fixes.length > 0,
      resolvedByMinimum: minimum === null ? 0 : fixes.length,
      lift,
    });
  }
  return plans;
}

/** What the scanner said about one candidate version. */
export interface CandidateFinding {
  vulnerabilityId: string;
  aliases: string[];
  severity: VulnSeverity;
  fixState: FixState;
  fixVersions: string[];
}

function toCandidate(f: ParsedFinding): CandidateFinding {
  const { vulnerabilityId, aliases, severity, fixState, fixVersions } = f;
  return { vulnerabilityId, aliases, severity, fixState, fixVersions };
}

/** A stored answer. Those recorded before aliases were kept have none until the next check. */
function storedFindings(findings: CandidateFinding[] | null): CandidateFinding[] {
  return (findings ?? []).map((f) => ({ ...f, aliases: f.aliases ?? [] }));
}

/**
 * Walks one package forward from its minimum while the scanner keeps saying "fixed later".
 *
 * Pure over a lookup, so the walk can be tested without a scanner: `lookup` answers for a
 * version, or returns undefined when it could not be asked. Ends at the first version with
 * nothing against it (`clean`), at one whose remaining advisories have no later fix
 * (`residual`), or when it runs out of answers or rounds (`unverified`).
 */
export function walkCandidate(
  start: string,
  lookup: (version: string) => CandidateFinding[] | undefined,
  maxRounds: number,
  /** Keeps the version clear of what is reported today, which the scanner does not know in every version. */
  lift: (version: string) => string | null = (v) => v,
): { status: FixRecommendationStatus; recommendedVersion: string; checks: CandidateCheck[] } {
  const checks: CandidateCheck[] = [];
  let target = start;
  for (let round = 0; round < maxRounds; round++) {
    const found = lookup(target);
    if (found === undefined) {
      // Never asked about this version. The last one that was asked is still the best answer,
      // but it was not shown clean, so the result is unverified rather than residual.
      return { status: "unverified", recommendedVersion: target, checks };
    }
    const advisories: CandidateAdvisory[] = found.map((f) => ({
      vulnerabilityId: f.vulnerabilityId,
      aliases: f.aliases,
      severity: f.severity,
      fixedIn: chooseFix(f.fixVersions, target),
    }));
    checks.push({ version: target, advisories });
    if (advisories.length === 0) return { status: "clean", recommendedVersion: target, checks };

    const later = maxVersion(advisories.map((a) => a.fixedIn).filter((v): v is string => v !== null));
    // A later fix that brings back what is reported today is none: stay at the version that clears that.
    const next = later === null ? null : lift(later);
    if (next === null || compareVersions(next, target) <= 0) {
      return { status: "residual", recommendedVersion: target, checks };
    }
    target = next;
  }
  return { status: "unverified", recommendedVersion: target, checks };
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/** How long an answer waits for its scanner check before it is sent without it. */
const CHECK_GRACE_MS = 400;

/** How long a finished check is not repeated for the same packages, whatever it found. */
const CHECK_REPEAT_MS = 5 * 60 * 1000;

/** A package to walk forward from the version that clears what is reported today. */
export interface WalkStart {
  key: string;
  name: string;
  ecosystem: string;
  purl: string;
  start: string;
  /** See `walkCandidate`. */
  lift?: (version: string) => string | null;
}

/** Where a walk ended. */
export interface Walked {
  version: string;
  checked: boolean;
  /** The advisories the scanners still report against that version, by every name they have. Null: not checked. */
  left: ReadonlySet<string> | null;
}
export type WalkStored = (packages: readonly WalkStart[]) => Promise<Map<string, Walked>>;

export function walked(walk: ReturnType<typeof walkCandidate>): Walked {
  const checked = walk.status === "clean" || walk.status === "residual";
  const last = walk.checks[walk.checks.length - 1];
  return { version: walk.recommendedVersion, checked, left: checked && last ? new Set(last.advisories.flatMap((a) => [a.vulnerabilityId, ...a.aliases])) : null };
}

const NOTHING: ReadonlySet<string> = new Set();

/** How many versions one package is walked through before the answer is called unverified. */
const MAX_ROUNDS = 5;

/** Raise it when the scanners' answers are read differently: stored checks are then asked again. */
const CANDIDATE_RULES = 1;

/**
 * Packages verified per request.
 *
 * A base image can carry hundreds of vulnerable packages, and the first open of an unverified
 * build pays one scanner run per round for all of them. Past this the rest are reported as
 * unverified rather than making the request wait; the cache means the next open goes further.
 */
const MAX_VERIFIED_PACKAGES = 400;

interface ReportFindingRow {
  component_id: number | string;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  origin: string;
  vulnerability_id: string;
  aliases: string[] | null;
  severity: VulnSeverity;
  known_exploited: boolean;
  fix_state: string;
  fix_versions: string[] | null;
  fix_boundaries: string[] | null;
  fix_ranges: FixRanges | null;
}

export class FixAdvisorService {
  /** Scanner runs in flight. The database update reads this and waits rather than swap the file. */
  private checking = 0;
  /** Serialises scanner runs from this service: two tabs opening at once share one queue. */
  private queue: Promise<unknown> = Promise.resolve();
  /**
   * The database watermark, remembered briefly.
   *
   * Grype answers it by running a subprocess -- several seconds on a large database -- and the
   * tab asks on every open, so without this a fully cached answer still cost a scanner start.
   * Dropped the moment a replacement is seen in progress, and short-lived either way, so a new
   * database is picked up within minutes; a check keyed to the old watermark meanwhile is only
   * re-asked later, never trusted wrongly.
   */
  private watermarkCache: { value: Date | null; until: number } | null = null;
  /** The last watermark seen, however long ago: what stored answers are compared to without asking. */
  private lastWatermark: Date | null = null;
  /** Checks started by `walkSoon`, per set of packages. */
  private readonly running = new Map<string, Promise<void>>();
  private readonly finished = new Map<string, number>();

  constructor(
    private readonly deps: {
      db: Database;
      scanner: VulnerabilityScanner;
      /** Which provider is active, so a cached answer from the other one is not reused. */
      provider: () => Promise<string>;
      /** True while databases are being downloaded; which one is current is then asked again. */
      dbUpdating: () => boolean;
      logger: { warn(obj: unknown, msg?: string): void };
      /** The table's packages of a build, so the recommendations name the same versions. */
      packageRows: () => PackageRowsService;
      /** The published versions that are known. Null while their sources are switched off. */
      lists: (purls: ReadonlyArray<string | null>) => Promise<ListsOf | null>;
    },
  ) {}

  async report(
    instanceId: string,
    query: FixRecommendationQuery,
    access: ReadAccess,
  ): Promise<FixRecommendationReport> {
    const apps = await this.deps.db.execute<Row<{ latest_scan_id: string | null }>>(sql`
      SELECT latest_scan_id FROM project_instance a
       WHERE a.id = ${instanceId}::uuid AND ${instanceReadableBy("a", access)}
    `);
    const app = rowsOf(apps)[0];
    if (!app) throw new NotFoundError("Project");

    const empty: FixRecommendationReport = {
      instanceId,
      scanId: app.latest_scan_id,
      scope: query.scope,
      verification: { status: "skipped", message: null, databaseBuiltAt: null },
      summary: { packages: 0, findings: 0, resolvable: 0, withoutFix: 0 },
      recommendations: [],
    };
    if (!app.latest_scan_id) return empty;

    // Accepted risks are left out, exactly as they are from every count.
    const rows = await this.deps.db.execute<Row<ReportFindingRow>>(sql`
      SELECT c.id AS component_id, c.name, c.version, c.ecosystem, c.purl,
             ${SCOPE_GROUP_EXPR} AS origin,
             v.id AS vulnerability_id, v.aliases, cv.severity, v.known_exploited,
             cv.fix_state, cv.fix_versions, cv.fix_boundaries, cv.fix_ranges
        FROM scan_component sc
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        JOIN project_instance a ON a.id = sc.instance_id
       WHERE sc.scan_id = ${app.latest_scan_id}::uuid
         AND ${scopePredicate(query.scope)}
         AND ${NOT_SUPPRESSED}
    `);

    const plans = planPackages(
      rowsOf(rows).map((r) => ({
        componentId: Number(r.component_id),
        name: r.name,
        version: r.version,
        ecosystem: r.ecosystem,
        purl: r.purl,
        origin: r.origin === "os" ? "os" : "app",
        vulnerabilityId: r.vulnerability_id,
        aliases: r.aliases ?? [],
        severity: r.severity,
        knownExploited: r.known_exploited === true,
        fixState: r.fix_state,
        fixVersions: r.fix_versions ?? [],
        fixBoundaries: r.fix_boundaries,
        fixRanges: r.fix_ranges,
      })),
      packageIdentity,
    );

    // Each installed version has its own nearest fix, worked out once for the table, the plan and here.
    const { groups, steps, targets: known } = await this.deps.packageRows().stepsOf(app.latest_scan_id, instanceId, true);
    const groupOf = new Map(groups.flatMap((g) => g.findings.map((f) => [f.componentId, g] as const)));
    const groupsOf = new Map<string, PackageGroup[]>();
    const componentOf = new Map<string, number>();
    for (const r of rowsOf(rows)) {
      const key = packageIdentity(r);
      componentOf.set(`${key}@${r.version ?? ""}`, Number(r.component_id));
      const list = groupsOf.get(key) ?? [];
      const group = groupOf.get(Number(r.component_id));
      if (group && !list.includes(group)) list.push(group);
      groupsOf.set(key, list);
    }

    let verification: FixRecommendationReport["verification"] = {
      status: "skipped",
      message: null,
      databaseBuiltAt: null,
    };
    let walks = new Map<string, ReturnType<typeof walkCandidate>>();
    if (query.verify) {
      const verified = await this.verify(instanceId, startsOf([...new Set([...groupsOf.values()].flat())]));
      verification = verified.verification;
      walks = verified.walks;
    }

    const recommendations = plans.map((plan): FixRecommendation => {
      const counts = { ...EMPTY_SEVERITY_COUNTS };
      for (const advisory of plan.advisories) counts[advisory.severity] += 1;
      const highestSeverity = plan.advisories[0]?.severity ?? "unknown";
      const targets = (groupsOf.get(plan.key) ?? [])
        .map((g): FixRecommendationTarget => {
          const walk = walks.get(g.key);
          const recommendedVersion = walk?.recommendedVersion ?? known.get(g.key)?.version ?? g.nearest;
          return {
            installedVersion: g.version,
            minimumVersion: g.nearest,
            recommendedVersion,
            majorUpgrade: (g.place === "app" || g.place === "program") && isMajorUpgrade(g.version, recommendedVersion),
            status: g.nearest === null ? (known.get(g.key)?.noCommon ? "no_common" : "no_fix") : (walk?.status ?? "unverified"),
            checks: walk?.checks ?? [],
            staysOpen: recommendedVersion === null ? 0 : walk ? stayingOpen(g, recommendedVersion, walked(walk).left).length : (known.get(g.key)?.staysOpen ?? 0),
          };
        })
        .sort((x, y) => compareVersions(x.installedVersion ?? "", y.installedVersion ?? ""));
      const main = targets.filter((t) => t.minimumVersion !== null).pop();
      const own = (groupsOf.get(plan.key) ?? [])[0];

      return {
        key: plan.key,
        name: plan.name,
        ecosystem: plan.ecosystem,
        origin: plan.origin,
        installedVersions: plan.installedVersions,
        findings: plan.advisories.length,
        counts,
        highestSeverity,
        knownExploited: plan.advisories.filter((a) => a.knownExploited).length,
        advisories: plan.advisories.map((a) => {
          const componentId = componentOf.get(`${plan.key}@${a.installedVersion ?? ""}`);
          const step = componentId === undefined ? undefined : steps.get(findingKey(componentId, a.vulnerabilityId));
          return step && step.group !== "fixable" && step.fixedIn ? { ...a, noFix: step.fixedIn } : a;
        }),
        minimumVersion: main?.minimumVersion ?? null,
        resolvedByMinimum: main ? plan.advisories.filter((a) => a.fixedIn !== null).length : 0,
        recommendedVersion: main?.recommendedVersion ?? null,
        status: main?.status ?? (targets.some((t) => t.status === "no_common") ? "no_common" : "no_fix"),
        checks: main?.checks ?? [],
        targets,
        ...(own?.place === "os" ? { fromDistribution: true } : {}),
        ...(own?.tool ? { tool: own.tool } : {}),
      };
    });

    // Something to do first, then worst first, then the upgrades that clear the most, so the
    // top of the list is the afternoon's work. On a base image most rows have no fix at all,
    // and sorting them in by severity would bury the handful that can be acted on.
    recommendations.sort(
      (x, y) =>
        Number(x.minimumVersion === null) - Number(y.minimumVersion === null) ||
        SEVERITY_RANK[y.highestSeverity] - SEVERITY_RANK[x.highestSeverity] ||
        y.resolvedByMinimum - x.resolvedByMinimum ||
        x.name.localeCompare(y.name),
    );

    const findings = recommendations.reduce((sum, r) => sum + r.findings, 0);
    const resolvable = recommendations.reduce((sum, r) => sum + r.resolvedByMinimum, 0);
    return {
      ...empty,
      verification,
      summary: {
        packages: recommendations.length,
        findings,
        resolvable,
        withoutFix: findings - resolvable - recommendations.filter((r) => r.status === "no_common").reduce((sum, r) => sum + r.advisories.filter((a) => a.fixedIn !== null).length, 0),
      },
      recommendations,
    };
  }

  /**
   * Walks every package with a minimum forward through the scanner, in rounds.
   *
   * One scanner run per round for all packages that still need an answer, rather than one per
   * package: a scanner run is dominated by loading its database, so fifty candidates cost about
   * what one does.
   */
  private async verify(
    instanceId: string,
    candidates: readonly WalkStart[],
  ): Promise<{
    verification: FixRecommendationReport["verification"];
    walks: Map<string, ReturnType<typeof walkCandidate>>;
  }> {
    const walks = new Map<string, ReturnType<typeof walkCandidate>>();
    candidates = await this.available(candidates);
    const watermark = await this.currentWatermark();
    if (watermark === null) {
      return {
        verification: {
          status: "unavailable",
          message:
            "The scanner has no usable vulnerability database right now, so the recommended versions could not be checked. They clear what is reported today, but may themselves be affected.",
          databaseBuiltAt: null,
        },
        walks,
      };
    }

    const checked = candidates.slice(0, MAX_VERIFIED_PACKAGES);
    const suppressed = await this.suppressedAdvisories(instanceId);
    const answers = new Map<string, CandidateFinding[]>();
    let failure: string | null = null;

    const byKey = new Map(checked.map((p) => [p.key, p]));
    // Each round asks about every version the walks will need next.
    const targets = new Map<string, string>(checked.map((p) => [p.key, p.start]));
    for (let round = 0; round < MAX_ROUNDS && targets.size > 0 && failure === null; round++) {
      const wanted = [...targets].map(([key, version]) => {
        const plan = byKey.get(key)!;
        return { plan, version, purl: withVersion(plan.purl, version) };
      });
      const result = await this.lookup(
        wanted.filter((w) => w.purl !== null).map((w) => ({ ...w, purl: w.purl! })),
        watermark,
      );
      if (result.failure) failure = result.failure;
      const known = answers.size;
      for (const [purl, found] of result.answers) answers.set(purl, found);
      // A round that learned nothing would ask the same unanswerable questions again -- a
      // package the scanner declines to assess -- so the walk stops where it stands.
      const learned = answers.size > known;

      targets.clear();
      for (const { plan } of wanted) {
        const walk = walkCandidate(
          plan.start,
          (version) => {
            const purl = withVersion(plan.purl, version);
            const found = purl === null ? undefined : answers.get(purl);
            return found?.filter((f) => !suppressed.has(f.vulnerabilityId));
          },
          MAX_ROUNDS,
          plan.lift,
        );
        walks.set(plan.key, walk);
        // Unverified because the next version has not been asked yet: ask in the next round.
        if (learned && walk.status === "unverified" && walk.checks.length < MAX_ROUNDS) {
          targets.set(plan.key, walk.recommendedVersion);
        }
      }
    }

    const partial = candidates.length > checked.length;
    return {
      verification: {
        status: failure !== null ? "unavailable" : partial ? "partial" : "verified",
        message:
          failure ??
          (partial
            ? `Only the first ${MAX_VERIFIED_PACKAGES} packages were checked on this request; open the tab again to check more.`
            : null),
        databaseBuiltAt: watermark.toISOString(),
      },
      walks,
    };
  }

  /**
   * Walks several packages forward from their minimum versions at once, the way the
   * Recommendations tab does for one build: each candidate is put to the scanner, and while it is
   * still affected by something fixed later, the later fix is tried. One scanner run per round for
   * all packages, answers cached by database version.
   *
   * Returns, per key, where the walk ended. Packages it could not check keep their minimum and
   * come back `checked: false`.
   */
  async walkMany(
    packages: readonly WalkStart[],
    ignore: ReadonlySet<string> = NOTHING,
  ): Promise<Map<string, Walked>> {
    const out = new Map<string, Walked>();
    for (const p of packages) out.set(p.key, { version: p.start, checked: false, left: null });
    packages = await this.available(packages);
    const watermark = await this.currentWatermark();
    if (watermark === null || packages.length === 0) return out;

    const answers = new Map<string, CandidateFinding[]>();
    const byKey = new Map(packages.map((p) => [p.key, p]));
    let targets = new Map(packages.map((p) => [p.key, p.start]));
    for (let round = 0; round < MAX_ROUNDS && targets.size > 0; round++) {
      const wanted = [...targets].flatMap(([key, version]) => {
        const p = byKey.get(key)!;
        const purl = withVersion(p.purl, version);
        return purl ? [{ plan: p, version, purl }] : [];
      });
      const result = await this.lookup(wanted, watermark);
      const known = answers.size;
      for (const [purl, found] of result.answers) answers.set(purl, found);
      const learned = answers.size > known;
      const next = new Map<string, string>();
      for (const p of packages) {
        const walk = walkCandidate(
          p.start,
          (version) => {
            const purl = withVersion(p.purl, version);
            return purl === null ? undefined : answers.get(purl)?.filter((f) => !ignore.has(f.vulnerabilityId));
          },
          MAX_ROUNDS,
          p.lift,
        );
        out.set(p.key, walked(walk));
        if (learned && result.failure === null && walk.status === "unverified" && walk.checks.length < MAX_ROUNDS) {
          next.set(p.key, walk.recommendedVersion);
        }
      }
      targets = next;
      if (result.failure) break;
    }
    return out;
  }

  /**
   * The same walk, without waiting for the scanner: a run takes seconds and a walk is up to
   * `MAX_ROUNDS` of them, which kept the action plan blank for a minute after every database
   * update. Answers from what is stored, checks the rest behind the response, and says so in
   * `checking`, so a page can ask again for the final versions.
   */
  async walkSoon(
    packages: readonly WalkStart[],
    ignore: ReadonlySet<string> = NOTHING,
  ): Promise<{ versions: Map<string, Walked>; checking: boolean }> {
    if (packages.length === 0) return { versions: new Map(), checking: false };
    const key = [...packages.map((p) => `${p.purl} ${p.start}`).sort(), ...[...ignore].sort()].join("\n");
    if (!this.running.has(key) && (this.finished.get(key) ?? 0) <= Date.now()) {
      const check = this.walkMany(packages, ignore)
        .then(
          () => undefined,
          (err: unknown) => this.deps.logger.warn({ err, packages: packages.length }, "could not check recommended versions"),
        )
        .finally(() => {
          this.running.delete(key);
          for (const [k, until] of this.finished) if (until <= Date.now()) this.finished.delete(k);
          this.finished.set(key, Date.now() + CHECK_REPEAT_MS);
        });
      this.running.set(key, check);
    }
    const check = this.running.get(key);
    if (check) {
      // When everything is stored the check is a few queries, and one complete answer beats two.
      await Promise.race([check, new Promise((resolve) => setTimeout(resolve, CHECK_GRACE_MS).unref())]);
    }
    const { versions, current } = await this.walkStored(packages, ignore);
    return { versions, checking: this.running.has(key) && !current };
  }

  /** `walkSoon` for one project: a risk accepted for the whole project does not push a version further. */
  async walkForProject(instanceId: string, packages: readonly WalkStart[], cachedOnly = false): Promise<{ versions: Map<string, Walked>; checking: boolean }> {
    if (packages.length === 0) return { versions: new Map(), checking: false };
    const ignore = await this.suppressedAdvisories(instanceId);
    return cachedOnly ? { versions: (await this.walkStored(packages, ignore)).versions, checking: false } : this.walkSoon(packages, ignore);
  }

  /**
   * The same walk as `walkMany`, from stored answers only: no scanner run and no database
   * watermark check (which is itself a subprocess). For summaries over many projects that must
   * answer at once; the answers may predate the latest database, and a package with nothing
   * stored stays at its minimum, unchecked, exactly as a failed scanner run would leave it.
   * A risk accepted for everything does not push a version further.
   */
  async walkCached(packages: readonly WalkStart[]): Promise<Map<string, Walked>> {
    if (packages.length === 0) return new Map();
    return (await this.walkStored(packages, await this.suppressedAdvisories(null))).versions;
  }

  /** `current`: every package was checked, against the database last seen in use. */
  private async walkStored(
    packages: readonly WalkStart[],
    ignore: ReadonlySet<string> = NOTHING,
  ): Promise<{ versions: Map<string, Walked>; current: boolean }> {
    const out = new Map<string, Walked>();
    for (const p of packages) out.set(p.key, { version: p.start, checked: false, left: null });
    if (packages.length === 0) return { versions: out, current: true };
    packages = await this.available(packages);
    let sameDatabase = this.lastWatermark !== null;
    const provider = await this.deps.provider();
    const answers = new Map<string, CandidateFinding[]>();
    const byKey = new Map(packages.map((p) => [p.key, p]));
    let targets = new Map(packages.map((p) => [p.key, p.start]));
    for (let round = 0; round < MAX_ROUNDS && targets.size > 0; round++) {
      const purls = [...new Set([...targets].flatMap(([key, version]) => {
        const p = byKey.get(key)!;
        const purl = withVersion(p.purl, version);
        return purl && !answers.has(purl) ? [purl] : [];
      }))];
      if (purls.length === 0) break;
      const rows = await this.deps.db.execute<Row<{ purl: string; findings: CandidateFinding[]; watermark: Date | string }>>(sql`
        SELECT purl, findings, watermark FROM fix_candidate_check
         WHERE purl = ANY(${sql.param(purls)}::text[]) AND provider = ${provider} AND rules = ${CANDIDATE_RULES}
      `);
      const known = answers.size;
      for (const row of rowsOf(rows)) {
        answers.set(row.purl, storedFindings(row.findings));
        if (new Date(row.watermark).getTime() !== this.lastWatermark?.getTime()) sameDatabase = false;
      }
      if (answers.size === known) break;
      const next = new Map<string, string>();
      for (const p of packages) {
        const walk = walkCandidate(
          p.start,
          (version) => {
            const purl = withVersion(p.purl, version);
            return purl === null ? undefined : answers.get(purl)?.filter((f) => !ignore.has(f.vulnerabilityId));
          },
          MAX_ROUNDS,
          p.lift,
        );
        out.set(p.key, walked(walk));
        if (walk.status === "unverified" && walk.checks.length < MAX_ROUNDS) next.set(p.key, walk.recommendedVersion);
      }
      targets = next;
    }
    return { versions: out, current: sameDatabase && [...out.values()].every((v) => v.checked) };
  }

  /**
   * "Is this version safe to add?" - one package version put to the scanner, exactly as a
   * recommended version is checked, and cached the same way.
   *
   * `not_assessed` when the scanner declines the package (no coordinate it understands), which
   * is reported as such and never as clean.
   */
  async checkVersion(input: { name: string; ecosystem: string; version: string; purl: string }): Promise<
    | { status: "checked"; findings: CandidateFinding[]; databaseBuiltAt: string; answeredBy: string[]; notAnsweredBy: string[] }
    | { status: "not_assessed" | "unavailable"; message: string; databaseBuiltAt: string | null }
  > {
    const watermark = await this.currentWatermark();
    if (watermark === null) {
      return { status: "unavailable", message: "The scanner has no usable vulnerability database right now.", databaseBuiltAt: null };
    }
    const provider = await this.deps.provider();
    const enabled = provider.split("+").filter(Boolean);
    const answer = (findings: CandidateFinding[], answeredBy: string[]) => ({
      status: "checked" as const,
      findings,
      databaseBuiltAt: watermark.toISOString(),
      answeredBy,
      notAnsweredBy: enabled.filter((s) => !answeredBy.includes(s)),
    });
    // Only an answer every scanner had a part in is reused or kept: one that was down may be back.
    const stored = rowsOf(
      await this.deps.db.execute<Row<{ findings: CandidateFinding[]; answered_by: string[] }>>(sql`
        SELECT findings, answered_by FROM fix_candidate_check
         WHERE purl = ${input.purl} AND provider = ${provider} AND rules = ${CANDIDATE_RULES}
           AND watermark = ${watermark.toISOString()}::timestamptz
           AND answered_by @> ${sql.param(enabled)}::text[]
      `),
    )[0];
    if (stored) return answer(storedFindings(stored.findings), stored.answered_by);

    const { scanner } = this.deps;
    const pkg: ScannablePackage = { transient: true, componentId: 1, ...input };
    let result: MatchResult;
    try {
      result = await (scanner.checkOnce ? scanner.checkOnce([pkg]) : scanner.match([pkg]));
    } catch (error) {
      this.deps.logger.warn({ err: error }, "could not check a version somebody asked about");
      return { status: "unavailable", message: "The scanners could not answer just now. Try again in a few minutes.", databaseBuiltAt: watermark.toISOString() };
    }
    if (result.submittedComponentIds.length === 0) {
      return {
        status: "not_assessed",
        message: "No scanner could check this package: they have no data for this kind of package, or did not answer.",
        databaseBuiltAt: watermark.toISOString(),
      };
    }
    const found = result.findings.map(toCandidate);
    const answeredBy = result.answeredBy ?? [];
    if (enabled.every((s) => (answeredBy as string[]).includes(s))) {
      await this.storeCheck(input.purl, provider, watermark, found, answeredBy);
    }
    return answer(found, answeredBy);
  }

  /**
   * Answers for a set of candidate purls: from the cache where it is current, from the scanner
   * otherwise. Never throws - a scanner failure becomes a message, and the recommendations it
   * could not check are reported as unverified.
   */
  private async lookup(
    wanted: ReadonlyArray<{ plan: Pick<PackagePlan, "key" | "name" | "ecosystem">; version: string; purl: string }>,
    watermark: Date,
  ): Promise<{ answers: Map<string, CandidateFinding[]>; failure: string | null }> {
    const answers = new Map<string, CandidateFinding[]>();
    if (wanted.length === 0) return { answers, failure: null };
    const provider = await this.deps.provider();
    const purls = [...new Set(wanted.map((w) => w.purl))];

    const readStored = async (): Promise<void> => {
      const cached = await this.deps.db.execute<Row<{ purl: string; findings: CandidateFinding[] }>>(sql`
        SELECT purl, findings FROM fix_candidate_check
         WHERE purl = ANY(${sql.param(purls)}::text[])
           AND provider = ${provider}
           AND rules = ${CANDIDATE_RULES}
           AND watermark = ${watermark.toISOString()}::timestamptz
      `);
      for (const row of rowsOf(cached)) answers.set(row.purl, storedFindings(row.findings));
    };
    const unanswered = () =>
      wanted.filter((w, i) => !answers.has(w.purl) && wanted.findIndex((o) => o.purl === w.purl) === i);
    await readStored();
    if (unanswered().length === 0) return { answers, failure: null };
    return this.exclusive(async () => {
      // Whoever was ahead in the queue may have asked about the same versions.
      await readStored();
      return this.askScanner(unanswered(), answers, provider, watermark);
    });
  }

  private async askScanner(
    missing: ReadonlyArray<{ plan: Pick<PackagePlan, "key" | "name" | "ecosystem">; version: string; purl: string }>,
    answers: Map<string, CandidateFinding[]>,
    provider: string,
    watermark: Date,
  ): Promise<{ answers: Map<string, CandidateFinding[]>; failure: string | null }> {
    if (missing.length === 0) return { answers, failure: null };

    // bom-ref ids are local to this batch; they only have to map an answer back to its purl.
    // Transient: the scanner keeps no answer for them, and reads none by these ids.
    const packages: ScannablePackage[] = missing.map((w, index) => ({
      transient: true,
      componentId: index + 1,
      name: w.plan.name,
      version: w.version,
      purl: w.purl,
      ecosystem: w.plan.ecosystem,
    }));

    try {
      const result = await this.deps.scanner.match(packages);
      const byId = new Map<number, CandidateFinding[]>();
      for (const finding of result.findings) {
        const list = byId.get(finding.componentId) ?? [];
        list.push(toCandidate(finding));
        byId.set(finding.componentId, list);
      }

      /*
        Only what the scanner actually assessed is recorded. A package it skipped -- Xray with no
        coordinate for that ecosystem -- is left unanswered rather than cached as clean, which
        would turn "could not ask" into "asked and found nothing".
      */
      const assessed = new Set(result.submittedComponentIds);
      for (const pkg of packages) {
        if (!assessed.has(pkg.componentId)) continue;
        const found = byId.get(pkg.componentId) ?? [];
        answers.set(pkg.purl!, found);
        await this.storeCheck(pkg.purl!, provider, watermark, found, result.answeredBy ?? []);
      }
      return { answers, failure: null };
    } catch (error) {
      this.deps.logger.warn({ err: error, packages: packages.length }, "could not check candidate fix versions");
      return {
        answers,
        failure:
          "The scanner could not check the recommended versions just now, so they are shown unverified. The error log has the detail.",
      };
    }
  }

  private async storeCheck(purl: string, provider: string, watermark: Date, found: CandidateFinding[], answeredBy: readonly string[]) {
    await this.deps.db.execute(sql`
      INSERT INTO fix_candidate_check (purl, provider, watermark, findings, answered_by, rules, checked_at)
      VALUES (${purl}, ${provider}, ${watermark.toISOString()}::timestamptz,
              ${JSON.stringify(found)}::jsonb, ${sql.param([...answeredBy])}::text[], ${CANDIDATE_RULES}, now())
      ON CONFLICT (purl) DO UPDATE
         SET provider = EXCLUDED.provider,
             rules = EXCLUDED.rules,
             watermark = EXCLUDED.watermark,
             findings = EXCLUDED.findings,
             answered_by = EXCLUDED.answered_by,
             checked_at = EXCLUDED.checked_at
    `);
  }

  /** The packages with a `lift` that never leads to a version that cannot be downloaded. */
  private async available<T extends WalkStart>(packages: readonly T[]): Promise<readonly T[]> {
    const lists = await this.deps.lists(packages.map((p) => p.purl));
    if (lists === null) return packages;
    return packages.map((p) => {
      const known = publishedOf(p.purl, lists);
      if (known === null) return p;
      const lift = p.lift ?? ((v: string) => v);
      return { ...p, lift: (v: string) => {
        const to = lift(v);
        const looked = to === null ? null : known.look(to);
        return looked === null || looked.missing ? null : looked.spelling;
      } };
    });
  }

  private async currentWatermark(): Promise<Date | null> {
    if (this.deps.dbUpdating()) this.watermarkCache = null;
    if (this.watermarkCache && this.watermarkCache.until > Date.now()) return this.watermarkCache.value;
    const value = await this.deps.scanner.watermark().catch(() => null);
    // A missing database is not remembered: it is the state an administrator is about to fix.
    this.watermarkCache = value === null ? null : { value, until: Date.now() + 5 * 60 * 1000 };
    if (value !== null) {
      // Checks made against the previous database are worth repeating at once.
      if (this.lastWatermark !== null && this.lastWatermark.getTime() !== value.getTime()) this.finished.clear();
      this.lastWatermark = value;
    }
    return value;
  }

  /** Advisories accepted for this project regardless of package version. */
  private async suppressedAdvisories(instanceId: string | null): Promise<Set<string>> {
    const rows = await this.deps.db.execute<Row<{ vulnerability_id: string }>>(sql`
      SELECT DISTINCT vulnerability_id FROM vulnerability_suppression
       WHERE component_id IS NULL
         AND (project_id IS NULL OR project_id = (SELECT project_id FROM project_instance WHERE id = ${instanceId}::uuid))
         AND (expires_at IS NULL OR expires_at > now())
    `);
    return new Set(rowsOf(rows).map((r) => r.vulnerability_id));
  }

  private exclusive<T>(work: () => Promise<T>): Promise<T> {
    const run = this.queue.then(async () => {
      this.checking += 1;
      try {
        return await work();
      } finally {
        this.checking -= 1;
      }
    });
    // The queue carries on whether this run succeeded or not.
    this.queue = run.catch(() => undefined);
    return run;
  }
}
