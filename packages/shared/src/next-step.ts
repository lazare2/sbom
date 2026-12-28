import { findCycle, SUPPORT_CYCLES } from "./support.js";
import { normalizeLocationPath } from "./schemas/location.js";
import { FIX_ANSWER_LABELS, hasFixWords, hasOtherRepositories, isUndecidedFix, isUnavailableFix, OTHER_REPOSITORIES, type FixAnswer } from "./fix-answer.js";
import type { FindingSourceDetail, FixState } from "./schemas/vulnerability.js";

/**
 * What to do about a finding, decided once.
 *
 * The table by package, the flat list, the action plan, exports and emails all take the step, its
 * words and its filter from here, so they cannot tell a developer different things.
 *
 * Two parts: `stepOf` decides the kind of step for one finding, and `describeStep` puts it into
 * words for a row of findings that share it. Which version to name is worked out in the API
 * (`vulnerabilities/fix-target.ts`), because comparing versions lives there.
 */

/** Where a package comes from, as far as it changes what somebody can do about it. */
export type StepPlace =
  /** A dependency of the application. */
  | "app"
  /** Inside a tool the image brings along, such as npm's own copy of tar. */
  | "tool"
  /** Installed by the distribution's package manager. */
  | "os"
  /** A program found as a file in the image: nginx, Node.js. The distribution does not fix it. */
  | "program";

export const nextStepKinds = [
  "upgrade",
  "rebuild",
  "newer-image",
  "limit-access",
  "support-ended",
  "will-not-fix",
  "none-planned",
  "package-ended",
  "replace",
  /** The advisory gives the fix only to a renamed or moved package. */
  "other-package",
  /** The advisory gives the fix to a sister package; not proven for this one. */
  "possible-fix",
  /** The version named as fixed was never published, and no later one is known to have the fix. */
  "no-release",
  "not-public",
  /** It is newer than everything published, and was named lately. */
  "not-released",
  "wait",
  "check-advisory",
] as const;
export type NextStepKind = (typeof nextStepKinds)[number];

/** The three answers that never overlap: every finding is in exactly one. */
export type StepGroup = "fixable" | "decision" | "waiting";

const GROUP_OF: Record<NextStepKind, StepGroup> = {
  upgrade: "fixable",
  rebuild: "fixable",
  "newer-image": "fixable",
  "limit-access": "decision",
  "support-ended": "decision",
  "will-not-fix": "decision",
  "none-planned": "decision",
  "package-ended": "decision",
  replace: "decision",
  "other-package": "decision",
  "possible-fix": "decision",
  "no-release": "decision",
  "not-public": "decision",
  "not-released": "waiting",
  wait: "waiting",
  "check-advisory": "waiting",
};
export const stepGroup = (kind: NextStepKind): StepGroup => GROUP_OF[kind];

/** The filters above both views. "Major upgrade" is a part of "Can be fixed now". */
export const findingShows = ["all", "fixable", "major", "decision", "waiting"] as const;
export type FindingShow = (typeof findingShows)[number];
export const FINDING_SHOW_LABELS: Record<FindingShow, string> = {
  all: "All",
  fixable: "Can be fixed now",
  major: "Major upgrade",
  decision: "Needs a decision",
  waiting: "Waiting",
};
export const FINDING_SHOW_HELP: Record<FindingShow, string> = {
  all: "Every vulnerability",
  fixable: "A fixed version exists, major upgrades included",
  major: "The nearest fix is in another major version",
  decision: "It will not be fixed here, support has ended, a fix is named only for another package or cannot be downloaded, or it is a KEV without a known fix",
  waiting: "No fix yet, the fixed version is not released yet, or the scanners do not say whether one exists",
};
export type ShowCounts = Record<FindingShow, number>;

// ---- the distribution ---------------------------------------------------------------------------

export interface Distribution {
  /** The id in the SBOM: "ubuntu". */
  id: string;
  /** "Ubuntu" */
  name: string;
  /** "Ubuntu 24.04" */
  release: string;
  /** The day free updates ended, when they have. Null while supported, and for a release that is not listed. */
  endedOn: string | null;
}

const DISTRIBUTION_NAMES: Record<string, string> = {
  debian: "Debian", ubuntu: "Ubuntu", alpine: "Alpine", rhel: "Red Hat", redhat: "Red Hat", centos: "CentOS", rocky: "Rocky Linux",
  almalinux: "AlmaLinux", alma: "AlmaLinux", ol: "Oracle Linux", oracle: "Oracle Linux", oraclelinux: "Oracle Linux",
  amzn: "Amazon Linux", amazon: "Amazon Linux", amazonlinux: "Amazon Linux", fedora: "Fedora", sles: "SUSE", suse: "SUSE",
  "opensuse-leap": "openSUSE", opensuse: "openSUSE", wolfi: "Wolfi", chainguard: "Chainguard", arch: "Arch Linux",
  mariner: "Azure Linux", azurelinux: "Azure Linux", photon: "Photon OS",
};
/** How many numbers of the version name a release: Debian 12, Alpine 3.20, Ubuntu 24.04. */
const RELEASE_PARTS: Record<string, number> = { debian: 1, rhel: 1, redhat: 1, centos: 1, rocky: 1, almalinux: 1, alma: 1, ol: 1, oracle: 1, oraclelinux: 1 };

/** Null when the build does not say what it is built on. */
export function distributionOf(osName: string | null | undefined, osVersion: string | null | undefined, today: Date = new Date()): Distribution | null {
  const id = osName?.trim().toLowerCase();
  if (!id) return null;
  const name = DISTRIBUTION_NAMES[id] ?? id[0]!.toUpperCase() + id.slice(1);
  const version = osVersion?.trim().split(".").slice(0, RELEASE_PARTS[id] ?? 2).join(".") ?? "";
  const cycle = findCycle(id === "redhat" ? "rhel" : id, osVersion);
  const ended = cycle !== null && new Date(`${cycle.endsOn}T23:59:59Z`).getTime() < today.getTime();
  return { id, name, release: version ? `${name} ${version}` : name, endedOn: ended ? cycle.endsOn : null };
}

/**
 * The releases without updates as a pattern over "ubuntu-20.04", for a query that cannot call
 * `distributionOf`. Both read the same list, so they give the same answer.
 */
export function endedReleasePattern(today: Date = new Date()): string {
  const ended = SUPPORT_CYCLES.filter((c) => c.product in DISTRIBUTION_NAMES && new Date(`${c.endsOn}T23:59:59Z`).getTime() < today.getTime())
    .flatMap((c) => (c.product === "rhel" ? ["rhel", "redhat"] : [c.product]).map((id) => `${id}-${c.cycle}`.replace(/\./g, "\\.")));
  return ended.length > 0 ? `^(${ended.join("|")})([.-]|$)` : "^$";
}

// ---- tools the image brings -----------------------------------------------------------------------

const TOOL_FOLDERS: ReadonlyArray<[RegExp, string]> = [
  [/^\/usr\/(?:local\/)?lib\/node_modules\/npm\//, "npm"],
  [/^\/usr\/share\/nodejs\/npm\//, "npm"],
  [/^\/usr\/(?:local\/)?lib\/node_modules\/corepack\//, "corepack"],
  [/^\/opt\/yarn-v?\d[^/]*\//, "yarn"],
  [/^\/usr\/(?:local\/)?lib\/python3(?:\.\d+)?\/(?:site|dist)-packages\/pip(?:-[^/]*\.dist-info)?\//, "pip"],
];

/**
 * The tool a package belongs to, only when every place it was found is inside that tool's own
 * folder. Not the wider rule behind the "Image" label: /usr/local/lib/python3/site-packages holds
 * what the application installs with pip, and /usr/local/bin may hold the application itself.
 */
export function toolFolderOf(paths: readonly string[] | null, pathCount: number | null): string | null {
  if (!paths || paths.length === 0 || (pathCount ?? paths.length) > paths.length) return null;
  const tools = paths.map((raw) => {
    const path = normalizeLocationPath(raw);
    return path === null ? null : (TOOL_FOLDERS.find(([folder]) => folder.test(path))?.[1] ?? null);
  });
  return tools[0] && tools.every((t) => t === tools[0]) ? tools[0] : null;
}

// ---- one finding ----------------------------------------------------------------------------------

export interface StepFinding {
  place: StepPlace;
  fixState: FixState;
  knownExploited: boolean;
  /** What each scanner said. Only read for "won't fix". */
  sources: readonly Pick<FindingSourceDetail, "scanner" | "fixState" | "fixReason">[];
  distribution: Distribution | null;
  /** Where the fix comes from, when that was decided. */
  fixAnswer?: FixAnswer | null;
}

/**
 * How sure "won't fix" is. The scanners use the word for different things:
 *
 *   Ubuntu   Grype takes it from Ubuntu's status "ignored", and Trivy leaves those out: Grype is enough.
 *   Debian   Grype says it when Debian plans no separate security notice; a fix may come with a point
 *            release. Only Trivy's will_not_fix is Debian's refusal.
 *   Red Hat  Grype says it for "Will not fix", for "Out of support scope", and for releases it only
 *            knows from paid support. Trivy tells them apart.
 *   others   Grype never says it for Alpine, Amazon, Oracle, SUSE, Rocky or Alma. Trivy's word is taken.
 *
 * An answer stored before the reason was kept has none, and gets the softer words until the next check.
 */
function wontFixKind(f: StepFinding): NextStepKind {
  const reasons = f.sources.map((s) => s.fixReason);
  if (reasons.includes("will_not_fix")) return "will-not-fix";
  if (reasons.includes("end_of_life")) return "package-ended";
  if (f.distribution?.id === "ubuntu" && f.sources.some((s) => s.scanner === "grype" && s.fixState === "wont-fix")) return "will-not-fix";
  return "none-planned";
}

export function stepOf(f: StepFinding): NextStepKind {
  if (f.fixState === "fixed") return f.place === "os" || f.place === "tool" ? "rebuild" : f.place === "program" ? "newer-image" : "upgrade";
  if (f.place === "os" && f.distribution?.endedOn) return "support-ended";
  if (f.fixState === "wont-fix") return f.place === "os" ? wontFixKind(f) : "replace";
  if (f.knownExploited) return "limit-access";
  if (isUnavailableFix(f.fixAnswer)) return f.fixAnswer;
  if (isUndecidedFix(f.fixAnswer)) return f.fixAnswer === "possible" ? "possible-fix" : "other-package";
  return f.fixState === "not-fixed" ? "wait" : "check-advisory";
}

/** Whether a fix is in another major version. Never said below 1.0, where the first number says nothing. */
export function isMajorUpgrade(installed: string | null, fix: string | null): boolean {
  const first = (v: string | null) => /^\D*?(?:\d+:)?(\d+)/.exec(v ?? "")?.[1] ?? null;
  const from = first(installed);
  const to = first(fix);
  return from !== null && to !== null && Number(from) !== 0 && Number(from) !== Number(to);
}

// ---- in words -------------------------------------------------------------------------------------

/** The version that clears a row, and what is worth knowing about getting there. */
export interface FixTarget {
  /** Null when a fix exists but no version newer than the installed one is named. */
  version: string | null;
  /** The version is in another major version than the installed one. */
  major: boolean;
  /** "6.x", only when every vulnerability has a named fix and none of them is in the installed major version. */
  noFixIn: string | null;
  /** A version of that line is named all the same: none of them is public, or that is not known. Left out when none is named. */
  noFixInWhy?: "not-public" | "not-checked";
  /** The newest major version that clears everything too, when it is another one than `version`. */
  newestLine: string | null;
  /** A smaller upgrade that already clears a part: "6.9.1 clears 3 of 5". */
  partial: { version: string; clears: number; of: number } | null;
  /** Below 1.0, and the second number changes. */
  belowOne: boolean;
  /** The findings with a fix name different versions, and none is known to clear them all: `version` is null. */
  noCommon?: true;
  /** Findings of this package that `version` does not clear, because no fix is known for them. Left out when none. */
  staysOpen?: number;
}
export const NO_COMMON_VERSION = "No common version";
export const NO_COMMON_TEXT = "Fixes are named, but no single version is known to clear every vulnerability that has one.";

/** A version clears what has a fix. This says how many it leaves: "7 stay open". Null when none. */
export const staysOpenShort = (n: number | null | undefined): string | null => (n ? `${n} ${n === 1 ? "stays" : "stay"} open` : null);
export const staysOpenText = (n: number | null | undefined): string | null =>
  n ? `${n} more ${n === 1 ? "has" : "have"} no fix in this package and ${n === 1 ? "stays" : "stay"} open.` : null;

/** A smaller upgrade than the named one that already clears every critical, high and KEV finding with a fix. */
export interface SmallerStep {
  from: string | null;
  version: string;
  clears: number;
  /** All findings with a fix. */
  of: number;
}
const STEPS_NAMED = 3;
/** "Smaller step: 5.2.17 clears 12 of 14, with every critical, high and KEV one." Null when there is none. */
export function smallerStepsText(steps: readonly SmallerStep[] | undefined, versions = 1): string | null {
  if (!steps || steps.length === 0) return null;
  const named = steps.slice(0, STEPS_NAMED).map((s) => `${versions > 1 && s.from ? `from ${s.from}, ` : ""}${s.version} clears ${s.clears} of ${s.of}`);
  const more = steps.length - named.length;
  return `Smaller step: ${named.join("; ")}${more > 0 ? `; and ${more} more` : ""}, with every critical, high and KEV one that has a fix.`;
}

export const NO_TARGET: FixTarget = { version: null, major: false, noFixIn: null, newestLine: null, partial: null, belowOne: false };

export interface StepContext {
  kind: NextStepKind;
  place: StepPlace;
  distribution: Distribution | null;
  target: FixTarget;
  /** Any of the findings is a KEV. */
  knownExploited: boolean;
  /** Direct dependents, where the SBOM recorded them. */
  broughtInBy: readonly string[];
  ecosystem?: string;
  /** Only the project's lock file lists it. */
  lockFileOnly: boolean;
  /** For `place: "tool"`: npm. */
  tool: string | null;
  /** The program's or package's name. */
  name: string;
  /** What the advisories say about a fix in other packages, one sentence each (`describeFixDetails`). */
  elsewhere?: readonly string[];
  /** The answer behind them. */
  fixAnswer?: FixAnswer | null;
}

export interface NextStep {
  kind: NextStepKind;
  group: StepGroup;
  /** Short, shown in bold. */
  title: string;
  text: string;
  /** What the text does not say, for the hover. */
  help: string | null;
  /** The "Fixed in" words when there is no version, and "Fixed by Ubuntu" when there is. */
  fixedIn: string | null;
}

const capital = (s: string) => s[0]!.toUpperCase() + s.slice(1);
const MAX_PARENTS = 2;

export function describeStep(c: StepContext): NextStep {
  const { distribution: d, target: t } = c;
  const by = d?.name ?? "the distribution";
  const release = d?.release ?? "this distribution";
  const ended = d?.endedOn ? `${d.release} gets no more free updates since ${d.endedOn}.` : null;
  const removeTool = c.tool ? `remove ${c.tool} from the final image` : null;
  const kev = c.knownExploited ? "KEV, and no fix is known. " : "";
  const say = (title: string, text: string, fixedIn: string | null, help: string | null = null): NextStep => ({
    kind: c.kind, group: stepGroup(c.kind), title, text, help, fixedIn,
  });

  /** The versions are different for each finding: said in the finding. */
  const noCommon = () =>
    say("Check the advisories", NO_COMMON_TEXT, NO_COMMON_VERSION, "Open a vulnerability to see its own fixed versions.");
  const open = staysOpenText(t.staysOpen);
  const elsewhere = c.elsewhere?.length === 1 ? c.elsewhere[0]! : null;

  switch (c.kind) {
    case "upgrade": {
      if (t.noCommon) return noCommon();
      if (!t.version) return say("Check the advisory", "A fix exists, but no version newer than the installed one is named.", "Version not named");
      const care = [
        t.noFixIn ? (t.noFixInWhy === "not-public" ? `No public fix exists in ${t.noFixIn}.` : t.noFixInWhy ? `No fix is confirmed in ${t.noFixIn}.` : `No fix exists in ${t.noFixIn}.`) : null,
        t.partial ? `${t.partial.version} clears ${t.partial.clears} of ${t.partial.of}.` : null,
        t.major ? "Check for breaking changes and test." : null,
        t.belowOne ? "Versions below 1.0 can break things in any update. Test it." : null,
      ].filter(Boolean);
      const last = open ? [open] : [];
      if (c.broughtInBy.length > 0) {
        const more = c.broughtInBy.length - MAX_PARENTS;
        const parents = c.broughtInBy.slice(0, MAX_PARENTS).join(", ") + (more > 0 ? ` and ${more} more` : "");
        return say("Upgrade the package that brings it in", [`Brought in by ${parents}.`, ...care, ...last].join(" "), null, `The upgrade has to bring ${c.name} ${t.version} or later.`);
      }
      return say(
        c.lockFileOnly ? "Upgrade the package, or the one that brings it in" : "Upgrade the package",
        [t.major && care.length > 0 ? null : `To ${t.version} or later.`, ...care, ...last].filter(Boolean).join(" "),
        null,
      );
    }
    case "rebuild":
      if (c.place === "tool") {
        return say("Rebuild on the newest image", `The image brings its own ${c.tool}, which contains this. Or ${removeTool}.`, null, `The newest image may still contain the old version. The application does not need ${c.tool} to run in most cases.`);
      }
      return say(
        "Rebuild on the newest image",
        [d ? `Same ${d.release}. No code change.` : "Same distribution release. No code change.", ended ? `${ended} Plan the move to a supported release.` : null, open].filter(Boolean).join(" "),
        `Fixed by ${by}`,
        "The newest image may not contain a fix released yesterday. If it does not, rebuild again in a few days.",
      );
    case "newer-image":
      if (t.noCommon) return noCommon();
      return t.version
        ? say("Use a newer image", `One that contains ${c.name} ${t.version} or later.${t.major ? " Another major version: check for breaking changes and test." : ""}${open ? ` ${open}` : ""}`, null, `${c.name} was found as a file in the image, not as a package of the distribution.`)
        : say("Check the advisory", "A fix exists, but no version newer than the installed one is named.", "Version not named");
    case "limit-access":
      if (isUnavailableFix(c.fixAnswer)) {
        return say(
          "Limit access or replace it",
          `KEV, and no public fix was found. ${elsewhere ?? "The named versions are not in the public repository: open the vulnerability."} Until that changes, limit access, replace it${removeTool ? `, ${removeTool}` : ""}, or accept the risk.`,
          FIX_ANSWER_LABELS[c.fixAnswer],
        );
      }
      if (isUndecidedFix(c.fixAnswer)) {
        return say(
          "Limit access or replace it",
          `KEV, and no fix is confirmed. ${elsewhere ?? "What is known about a fix is not confirmed for this package: open the vulnerability."} Until that is clear, limit access, replace it${removeTool ? `, ${removeTool}` : ""}, or accept the risk.`,
          FIX_ANSWER_LABELS[c.fixAnswer],
        );
      }
      return say("Limit access or replace it", `KEV, and no fix is known. Limit access, replace it${removeTool ? `, ${removeTool}` : ""}, or accept the risk.`, c.place === "os" ? `No fix from ${by} yet` : "No fix known");
    case "support-ended":
      return say("Move to a supported release", `${kev}${ended ?? ""}`.trim(), `No more updates for ${release}`);
    case "will-not-fix":
      return say(
        "Cannot be upgraded here",
        `${kev}${capital(by)} decided not to fix this. Newer versions may exist elsewhere, but not for ${release}. Use another image, remove it, or accept the risk.`,
        `${capital(by)} will not fix`,
      );
    case "none-planned":
      return say(
        "Cannot be upgraded here yet",
        `${kev}A fix may still come with a regular update. Until then, use another image, remove it, or accept the risk.`,
        d?.id === "debian" ? "Debian plans no separate security update" : `No fix planned by ${by}`,
      );
    case "package-ended":
      return say(
        "Cannot be upgraded here",
        `${kev}This package is no longer maintained in ${release}. Use another image, remove it, or accept the risk.`,
        `No longer maintained in ${release}`,
      );
    case "replace":
      return say(
        c.place === "program" ? "Replace the program" : c.place === "tool" ? "Remove it from the image" : "Replace the package",
        `${kev}${c.place === "tool" ? `It will not be fixed. ${capital(removeTool!)}, or accept the risk.` : "It will not be fixed. Use another one, or accept the risk."}`,
        "Will not be fixed",
      );
    case "other-package":
      return say("Check the other package", `${elsewhere ?? "The advisories name other packages as fixed. Open a vulnerability to see them, and check who publishes them before you switch."}`, FIX_ANSWER_LABELS["other-package"]);
    case "possible-fix":
      return say("Check the possible fix", elsewhere ?? "Fixed versions are named, but not confirmed for this package. Open a vulnerability to see them.", FIX_ANSWER_LABELS.possible);
    case "not-released":
      return say("Wait for the release", elsewhere ?? "The fixed versions do not seem to be released yet. Open a vulnerability to see them.", FIX_ANSWER_LABELS["not-released"]);
    case "no-release":
      return say("Replace the package", elsewhere ?? `No public release with the fixes was found.${hasOtherRepositories(c.ecosystem) ? ` ${OTHER_REPOSITORIES}` : ""} Open a vulnerability to see what is named.`, FIX_ANSWER_LABELS["no-release"], "Or limit how it can be reached, or accept the risk.");
    case "not-public":
      return say("Check where the fix is published", elsewhere ?? "The fixed versions are not in the public repository. Open a vulnerability to see them.", FIX_ANSWER_LABELS["not-public"], "They may not be released yet, or only for paying customers.");
    case "wait":
      if (c.place === "os") return say(`Wait for ${by}`, "Rebuild when a fix is released.", `No fix from ${by} yet`);
      return say(
        "Wait for a fix",
        c.place === "tool" ? `Or ${removeTool}.` : c.place === "program" ? "Or limit how it can be reached, or replace the program." : "Or limit how it can be reached, or replace the package.",
        "No fix yet",
      );
    case "check-advisory":
      return say("Check the advisory", "The scanners do not say whether a fix exists.", "Fix unknown");
  }
}

// ---- what the API sends ---------------------------------------------------------------------------

/** The step of one finding, on each finding of a list. */
export interface FindingStep extends NextStep {
  /** The nearest fix for this one finding is in another major version. */
  majorUpgrade: boolean;
}

/** The step in one line, for exports: "Rebuild on the newest image. Same Ubuntu 24.04. No code change." */
export const stepInWords = (step: Pick<NextStep, "title" | "text">): string => `${step.title}. ${step.text}`.trim();
