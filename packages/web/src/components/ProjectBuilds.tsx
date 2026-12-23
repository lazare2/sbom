import { Link } from "react-router";
import type { MatrixSeverityCounts, ProjectMatrixCell } from "@sbom/shared";
import { formatDateTime, shortSha, formatDayMonthYearTime } from "../lib/format.ts";
import { Badge } from "./ui.tsx";

/*
  One build of a project in one environment, as the Environments overview and the project
  page show it: version, deployment state against the stage before, findings split by side,
  age and commit.
*/

/** The version to show for a build: the image tag, else the build number, else the commit. */
export function versionOf(cell: ProjectMatrixCell | null): string {
  const build = cell?.build;
  if (!build) return "no build";
  const ref = build.imageRef ?? "";
  const tag = ref.lastIndexOf(":") > ref.lastIndexOf("/") ? ref.slice(ref.lastIndexOf(":") + 1) : "";
  if (tag) return tag;
  if (build.buildNumber) return `#${build.buildNumber}`;
  if (build.commitSha) return shortSha(build.commitSha);
  return "unlabelled";
}

export function BuildCell({
  cell,
  previous,
  previousName,
  projectId,
  scanning,
  onOpen,
}: {
  cell: ProjectMatrixCell;
  previous: ProjectMatrixCell | null;
  previousName: string;
  /** Makes the badge a link to what deploying the previous stage's build here would change. */
  projectId?: string;
  scanning: boolean;
  onOpen: () => void;
}) {
  const sha = cell.build?.commitSha ? shortSha(cell.build.commitSha) : null;
  return (
    // The whole cell opens the build for a mouse; the version is the control for the keyboard, so
    // the promotion badge's own link is never nested inside another interactive element.
    <div
      data-no-row-open=""
      onClick={onOpen}
      className="block w-full cursor-pointer rounded px-2 py-1.5 text-left hover:bg-bg-subtle focus:bg-bg-subtle focus:outline-none"
      title="Open this build's project page in its environment"
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onOpen();
          }}
          className="rounded font-mono text-xs font-medium text-text-base hover:text-accent focus-visible:ring-2 focus-visible:ring-accent"
        >
          {versionOf(cell)}
        </button>
        <PromotionBadge cell={cell} previous={previous} previousName={previousName} projectId={projectId} />
        {cell.status === "inactive" ? <Badge tone="neutral">inactive</Badge> : null}
      </div>
      {scanning ? <Findings counts={cell.vulnerabilities} /> : null}
      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] empty:hidden">
        {cell.maliciousOpen > 0 ? (
          <Badge tone="danger" title="Packages matching a known-malicious report, not yet acknowledged">
            {cell.maliciousOpen} malicious
          </Badge>
        ) : null}
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-text-faint">
        <span title={cell.lastScanAt ? formatDateTime(cell.lastScanAt) : undefined}>{cell.lastScanAt ? `built ${formatDayMonthYearTime(cell.lastScanAt)}` : "never scanned"}</span>
        {sha ? <span className="font-mono">{sha}</span> : null}
        {cell.stale && cell.status !== "inactive" ? <Badge tone="warn">stale</Badge> : null}
      </div>
    </div>
  );
}

export function PromotionBadge({
  cell,
  previous,
  previousName,
  projectId,
}: {
  cell: ProjectMatrixCell;
  previous: ProjectMatrixCell | null;
  previousName: string;
  projectId?: string | undefined;
}) {
  const badge = promotionBadge(cell, previous, previousName);
  if (!badge || !projectId || !cell.previousEnvironmentId || cell.promotion === "same") return badge;
  // A different (or unknown) build: the badge opens what promoting the previous stage would change.
  return (
    <Link
      to={promotionPath(projectId, cell.previousEnvironmentId, cell.environmentId)}
      onClick={(e) => e.stopPropagation()}
      className="rounded hover:ring-2 hover:ring-warn/40 focus-visible:ring-2"
      title={`What deploying ${previousName}'s build here would change`}
    >
      {badge}
    </Link>
  );
}

export function promotionPath(projectId: string, from: string, to: string): string {
  return `/projects/${projectId}/deploy?from=${from}&to=${to}`;
}

function promotionBadge(cell: ProjectMatrixCell, previous: ProjectMatrixCell | null, previousName: string) {
  switch (cell.promotion) {
    case "same":
      return (
        <Badge tone="ok" title={`The same build runs in ${previousName}: deployed from there.`}>
          = {previousName}
        </Badge>
      );
    case "different":
      return (
        <Badge tone="warn" title={`${previousName} runs ${versionOf(previous)}; this environment runs a different build.`}>
          ≠ {previousName}
        </Badge>
      );
    case "unknown":
      return (
        <Badge tone="neutral" title={`Cannot compare with ${previousName}: a build did not report its commit or image.`}>
          ? {previousName}
        </Badge>
      );
    default:
      return null;
  }
}

const SEVERITY_CLASSES: Array<{ key: "critical" | "high" | "medium" | "low"; letter: string; dot: string }> = [
  { key: "critical", letter: "C", dot: "bg-sev-critical" },
  { key: "high", letter: "H", dot: "bg-sev-high" },
  { key: "medium", letter: "M", dot: "bg-sev-medium" },
  { key: "low", letter: "L", dot: "bg-sev-low" },
];

/**
 * A build's findings in two lines: the application's own dependencies, then its runtime image.
 * They are fixed differently (a lockfile change against a rebuild), so they are never summed here.
 */
export function Findings({ counts }: { counts: ProjectMatrixCell["vulnerabilities"] }) {
  if (!counts) return <div className="mt-1 text-[11px] text-text-faint">not assessed yet</div>;
  return (
    <div className="mt-1.5 space-y-1 rounded border border-border-base/70 bg-bg-subtle/50 px-1.5 py-1 text-[11px]">
      {/* In a narrow column the numbers go under the name instead of breaking apart. */}
      <div className="flex flex-wrap items-center gap-x-1.5">
        <span className="min-w-[74px] text-text-muted" title="Dependencies the application chose: fixed in its lockfile">
          Application
        </span>
        <Severities counts={counts.app} />
      </div>
      <div className="flex flex-wrap items-center gap-x-1.5">
        <span className="min-w-[74px] text-text-muted" title="Runtime-image packages: fixed by rebuilding on a newer image">
          Runtime image
        </span>
        <Severities counts={counts.image} />
      </div>
    </div>
  );
}

export function Severities({ counts }: { counts: MatrixSeverityCounts }) {
  const total = counts.critical + counts.high + counts.medium + counts.low;
  if (total === 0) return <span className="text-ok">no findings</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 nums" title="Findings by severity: critical, high, medium, low">
      {SEVERITY_CLASSES.map(({ key, letter, dot }) => (
        <span key={key} className={`inline-flex items-center gap-1 whitespace-nowrap ${counts[key] === 0 ? "text-text-faint" : "text-text-base"}`}>
          <span className={`inline-block size-1.5 rounded-full ${counts[key] === 0 ? "bg-border-strong" : dot}`} aria-hidden="true" />
          {letter} {counts[key]}
        </span>
      ))}
    </span>
  );
}

export function Legend() {
  return (
    <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-text-muted">
      <span className="inline-flex items-center gap-1.5">
        <Badge tone="ok">= test</Badge> same build as the stage before
      </span>
      <span className="inline-flex items-center gap-1.5">
        <Badge tone="warn">≠ test</Badge> a different build from the stage before
      </span>
      <span className="inline-flex items-center gap-1.5">
        <Badge tone="neutral">? test</Badge> cannot tell: no commit or image reported
      </span>
      <span className="inline-flex items-center gap-1.5">
        <Badge tone="warn">stale</Badge> not rebuilt within the staleness threshold
      </span>
    </div>
  );
}
