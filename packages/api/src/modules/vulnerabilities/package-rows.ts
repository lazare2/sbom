import {
  distributionOf,
  EMPTY_SEVERITY_COUNTS,
  describeFixDetails,
  describeStep,
  findingShows,
  isMajorUpgrade,
  hasFixWords,
  NO_COMMON_VERSION,
  NO_TARGET,
  osPackageEcosystems,
  stepGroup,
  stepOf,
  toolFolderOf,
  vulnSeverities,
  type Distribution,
  type FindingShow,
  type FindingSourceDetail,
  type FindingStep,
  type FixAnswer,
  type FixDetails,
  type FixRanges,
  type FixState,
  type FixTarget,
  type NextStepKind,
  type PackageRow,
  type ShowCounts,
  type StepContext,
  type StepPlace,
  type VulnSeverity,
} from "@sbom/shared";
import { mavenGroup, parseDistro, parsePurl, sourcePackage } from "../../services/scanner/trivy-output.js";
import { compareVersions } from "../../services/scanner/versions.js";
import { describeTarget, goneIn, hasFix, isMajorFix, nearestTarget, newerFixes } from "./fix-target.js";

/**
 * A build's findings as rows of one package and one next step.
 *
 * Pure: `PackageRowsService` reads the findings, asks for checked versions and pages the rows. Every
 * finding lands in exactly one row, so the rows add up to the flat list.
 */
export interface RowFinding {
  componentId: number;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  side: "app" | "os";
  inImage: boolean;
  /** The project's lock file lists it. */
  inSource: boolean;
  paths: string[] | null;
  pathCount: number | null;
  pulledInBy: string[];
  vulnerabilityId: string;
  severity: VulnSeverity;
  knownExploited: boolean;
  fixState: FixState;
  fixVersions: string[];
  fixAnswer?: FixAnswer | null;
  /** Only needed where the answer is another package's version. */
  fixDetails?: FixDetails | null;
  fixBoundaries?: string[] | null;
  fixRanges?: FixRanges | null;
  /** Only needed for "won't fix", and where scanners name different versions. */
  sources: Array<Pick<FindingSourceDetail, "scanner" | "fixState" | "fixReason"> & Partial<Pick<FindingSourceDetail, "fixVersions">>>;
  /** An accepted risk. */
  accepted: boolean;
  /** Passes the filters on the page. */
  matches: boolean;
}

/** All findings of one package version, whatever their step: what a version has to clear. */
export interface PackageGroup {
  key: string;
  side: "app" | "os";
  place: StepPlace;
  tool: string | null;
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
  distribution: Distribution | null;
  findings: RowFinding[];
  /** The nearest version that clears everything open. */
  nearest: string | null;
}

/** "1:2.39.3-9ubuntu6+b1" -> "2.39.3-9ubuntu6": epochs and rebuild numbers differ between a source and its packages. */
const joinable = (v: string | null) => (v ?? "").replace(/^\d+:/, "").replace(/\+b\d+$/, "");
const isOsPackage = (ecosystem: string) => (osPackageEcosystems as readonly string[]).includes(ecosystem.toLowerCase());

/** The distribution a package's own address names ("ubuntu-24.04"), or null. */
export function distributionNamed(distro: string | null | undefined, today?: Date): Distribution | null {
  const d = parseDistro(distro ?? undefined);
  return d ? distributionOf(d.family, d.version, today) : null;
}

export function groupPackages(findings: readonly RowFinding[], build: Distribution | null, today?: Date): PackageGroup[] {
  const distributions = new Map<string, Distribution | null>();
  const groups = new Map<string, PackageGroup>();
  // One entry per package: the same purl is not taken apart for each of its vulnerabilities.
  const groupOf = new Map<number, PackageGroup>();

  for (const f of findings) {
    let group = groupOf.get(f.componentId);
    if (!group) {
      const os = isOsPackage(f.ecosystem);
      const purl = os ? parsePurl(f.purl) : null;
      const source = purl ? sourcePackage(purl.type, purl.qualifiers.upstream, f.version) : null;
      const name = source?.name ?? f.name;
      const version = source?.version ?? f.version;
      const tool = f.side === "app" && f.inImage && !f.inSource ? toolFolderOf(f.paths, f.pathCount) : null;
      const maven = mavenGroup(f.purl);
      const key = [
        f.side, f.ecosystem.toLowerCase(), name.toLowerCase(), os ? joinable(version) : (version ?? ""),
        ...(tool ? [tool] : []), ...(maven ? [maven.toLowerCase()] : []),
      ].join("|");
      group = groups.get(key);
      if (!group) {
        const named = purl?.qualifiers.distro;
        if (named && !distributions.has(named)) distributions.set(named, distributionNamed(named, today));
        group = {
          key, side: f.side, place: f.side === "app" ? (tool ? "tool" : "app") : os ? "os" : "program", tool,
          name, version, ecosystem: f.ecosystem, purl: f.purl,
          distribution: os ? ((named ? distributions.get(named) : null) ?? build) : null,
          findings: [], nearest: null,
        };
        groups.set(key, group);
      }
      groupOf.set(f.componentId, group);
    }
    group.findings.push(f);
  }
  for (const g of groups.values()) g.nearest = nearestOf(g);
  return [...groups.values()];
}

/** One finding of a list that is not one build's table: a CVE's projects, a report, an overview. */
export function looseFinding(f: Pick<RowFinding, "componentId" | "name" | "version" | "ecosystem" | "vulnerabilityId" | "fixState"> & Partial<RowFinding>): RowFinding {
  return {
    purl: null, side: isOsPackage(f.ecosystem) ? "os" : "app", inImage: true, inSource: false, paths: null, pathCount: null, pulledInBy: [],
    severity: "unknown", knownExploited: false, fixVersions: [], sources: [], accepted: false, matches: true, ...f,
  };
}

/** The steps of such findings. Versions are the nearest ones the scanners name, not checked further. */
export function looseSteps(findings: readonly RowFinding[], build: Distribution | null): { groups: PackageGroup[]; steps: BuiltRows["steps"] } {
  const groups = groupPackages(findings, build);
  return { groups, steps: buildRows(groups, new Map(), "all").steps };
}

/** What to show as "Fixed in" for one package of a report: a version, or why there is none. */
export function fixOf(groups: readonly PackageGroup[], steps: BuiltRows["steps"]): { versions: string[]; majorUpgrade: boolean; noFix: string | null } {
  const versions = [...new Set(groups.flatMap((g) => g.nearest ?? []))].sort(compareVersions);
  const majorUpgrade = groups.some((g) => (g.place === "app" || g.place === "program") && isMajorUpgrade(g.version, g.nearest));
  if (versions.length > 0) return { versions, majorUpgrade, noFix: null };
  const why = [...new Map([...steps.values()].map((s) => [s.fixedIn, s])).values()];
  const noFix = why.some((s) => s.fixedIn === NO_COMMON_VERSION) ? NO_COMMON_VERSION : why.length === 1 ? why[0]!.fixedIn : why.some((s) => s.group === "decision") ? "Needs a decision" : "No fix yet";
  return { versions, majorUpgrade, noFix };
}

/** What is still to fix. An accepted risk decides nothing, unless everything here was accepted. */
export function openOf(g: PackageGroup): RowFinding[] {
  const open = g.findings.filter((f) => !f.accepted && f.fixState === "fixed");
  return open.length > 0 ? open : g.findings.filter((f) => f.fixState === "fixed");
}

function nearestOf(g: PackageGroup): string | null {
  const open = openOf(g);
  if (g.place !== "os") return nearestTarget(open, g.version);
  // The distribution names one fix for its release, sometimes numbered apart from the package.
  const fixes = open.flatMap((f) => (newerFixes(f, g.version)[0] ?? newerFixes(f, f.version)[0] ?? newerFixes(f, null)[0]) ?? []);
  return nearestTarget(fixes.map((v) => ({ fixState: "fixed", fixVersions: [v] })), null);
}

/**
 * The open findings no version of the package is known to fix. They stay when it is upgraded to `version`,
 * unless that is known not to have them (`goneIn`; `left`: what the scanners still report there).
 */
export function stayingOpen(g: PackageGroup, version: string, left: ReadonlySet<string> | null = null): RowFinding[] {
  return g.findings.filter((f) => !f.accepted && !(g.place === "os" ? f.fixState === "fixed" : hasFix(f, g.version)) && !goneIn(f, version, left));
}

/**
 * Whether two scanners name another nearest fix. Only the nearest counts: Trivy lists the fix of every
 * release line and Grype only one, which is the same answer.
 */
export function scannersDiffer(f: Pick<RowFinding, "fixState" | "version" | "sources">): boolean {
  if (f.fixState !== "fixed") return false;
  const nearest = f.sources.flatMap((s) => newerFixes({ fixState: "fixed", fixVersions: s.fixVersions ?? [] }, f.version)[0] ?? []);
  return nearest.some((v) => compareVersions(v, nearest[0]!) !== 0);
}

const byName = new Intl.Collator("en");
const RANK = (s: VulnSeverity) => vulnSeverities.indexOf(s); // 0 is critical
export const findingKey = (componentId: number, vulnerabilityId: string) => `${componentId}|${vulnerabilityId}`;

export interface BuiltRows {
  /** Rows with at least one finding that passes the filters, in reading order. */
  rows: Array<PackageRow & { covers: RowFinding[] }>;
  /** Findings per filter and side, `show` left out. */
  shows: { app: ShowCounts; os: ShowCounts };
  /** The step of every finding, by `findingKey`. */
  steps: Map<string, FindingStep>;
  /** The version of every group, by its key. */
  targets: Map<string, FixTarget>;
  /** How many findings of one installed package stay open at its target. A row can cover several packages. */
  staysOpen: Map<number, number>;
}

const noShows = (): ShowCounts => Object.fromEntries(findingShows.map((s) => [s, 0])) as ShowCounts;

/** `checked`: per group key, the version the scanner's check ended at. `left`: what it still reports there. */
export function buildRows(groups: readonly PackageGroup[], checked: ReadonlyMap<string, string>, show: FindingShow, left: ReadonlyMap<string, ReadonlySet<string> | null> = new Map()): BuiltRows {
  const rows: BuiltRows["rows"] = [];
  const shows = { app: noShows(), os: noShows() };
  const steps: BuiltRows["steps"] = new Map();
  const targets: BuiltRows["targets"] = new Map();
  const openBy: BuiltRows["staysOpen"] = new Map();

  for (const g of groups) {
    const version = checked.get(g.key) ?? g.nearest;
    // What the image brings is not chosen line by line, so "major upgrade" says nothing there.
    const chosen = g.place === "app" || g.place === "program";
    const named: FixTarget = chosen ? describeTarget(openOf(g), g.version, version) : { ...NO_TARGET, version };
    const open = named.version === null ? [] : stayingOpen(g, named.version, left.get(g.key));
    for (const f of open) openBy.set(f.componentId, (openBy.get(f.componentId) ?? 0) + 1);
    const staysOpen = open.length;
    const target: FixTarget = staysOpen > 0 ? { ...named, staysOpen } : named;
    targets.set(g.key, target);

    const byStep = new Map<NextStepKind, RowFinding[]>();
    for (const f of g.findings) {
      const kind = stepOf({ place: g.place, fixState: f.fixState, knownExploited: f.knownExploited, sources: f.sources, distribution: g.distribution, fixAnswer: f.fixAnswer ?? null });
      const list = byStep.get(kind);
      if (list) list.push(f);
      else byStep.set(kind, [f]);
    }

    for (const [kind, all] of byStep) {
      const fixable = stepGroup(kind) === "fixable";
      // Asked once per finding: comparing versions is most of the work here.
      const ownMajor = new Set(fixable && chosen ? all.filter((f) => isMajorFix(f, g.version)) : []);
      // The check can end in another major version although every nearest fix is in this one.
      const wholeRow = fixable && target.major && ownMajor.size === 0;
      const isMajor = (f: RowFinding) => wholeRow || ownMajor.has(f);
      const words = (list: readonly RowFinding[]) => {
        const known = list.filter((f) => hasFixWords(f.fixAnswer));
        return { fixAnswer: known[0]?.fixAnswer ?? null, elsewhere: [...new Set(known.map((f) => describeFixDetails(f.fixAnswer, f.fixDetails, g.ecosystem).join(" ")))].filter((s) => s !== "") };
      };
      const context: StepContext = {
        kind, place: g.place, distribution: g.distribution, target: fixable ? target : NO_TARGET,
        knownExploited: all.some((f) => f.knownExploited && !f.accepted) || all.every((f) => f.accepted && f.knownExploited),
        broughtInBy: [...new Set(all.flatMap((f) => f.pulledInBy))],
        lockFileOnly: all.every((f) => !f.inImage), tool: g.tool, name: g.name, ecosystem: g.ecosystem, ...words(all),
      };
      const step = describeStep(context);
      // The version to go to is the row's; what is known about another package is each finding's own.
      const own = all.length > 1 && all.some((f) => hasFixWords(f.fixAnswer)) ? (f: RowFinding) => describeStep({ ...context, ...words([f]) }) : () => step;
      for (const f of all) steps.set(findingKey(f.componentId, f.vulnerabilityId), { ...own(f), majorUpgrade: isMajor(f) });

      const matching = all.filter((f) => f.matches);
      const counts = shows[g.side];
      counts.all += matching.length;
      counts[stepGroup(kind)] += matching.length;
      counts.major += matching.filter(isMajor).length;

      const covers = show === "all" || show === stepGroup(kind) ? matching : show === "major" ? matching.filter(isMajor) : [];
      if (covers.length === 0) continue;
      const severities = { ...EMPTY_SEVERITY_COUNTS };
      for (const f of covers) severities[f.severity] += 1;
      const packages = [...new Set(covers.map((f) => f.name))].sort();
      rows.push({
        key: `${g.key}|${kind}`,
        side: g.side, name: g.name, version: g.version, ecosystem: g.ecosystem, mavenGroup: mavenGroup(g.purl),
        packages: packages.slice(0, 50), packageCount: packages.length,
        vulnerabilities: new Set(covers.map((f) => f.vulnerabilityId)).size,
        findings: covers.length,
        accepted: covers.filter((f) => f.accepted).length,
        counts: severities,
        highestSeverity: vulnSeverities.find((s) => severities[s] > 0) ?? "unknown",
        knownExploited: covers.filter((f) => f.knownExploited).length,
        target: fixable ? target : NO_TARGET,
        step,
        scannersDiffer: covers.some(scannersDiffer),
        fromSource: covers.every((f) => !f.inImage),
        covers,
      });
    }
  }

  rows.sort(
    (a, b) =>
      Number(b.knownExploited > 0) - Number(a.knownExploited > 0) ||
      RANK(a.highestSeverity) - RANK(b.highestSeverity) ||
      Number(b.step.group === "fixable") - Number(a.step.group === "fixable") ||
      byName.compare(a.name, b.name) ||
      byName.compare(a.key, b.key),
  );
  return { rows, shows, steps, targets, staysOpen: openBy };
}
