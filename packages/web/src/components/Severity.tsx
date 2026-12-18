import type { ReactNode } from "react";
import { DEFAULT_SEVERITY_DISPLAY, shownSeverities, type SeverityCounts, type VulnSeverity } from "@sbom/shared";
import { useVulnStatus } from "../lib/queries.ts";
import { Badge, Td, Th, type DetailSide } from "./ui.tsx";

/**
 * Severity presentation, in one place.
 *
 * Colour is doing real work here, unlike most badges in this app: a reader scans a
 * hundred-row findings table by colour and only then reads the words. So the mapping has
 * to be consistent everywhere, which means it lives here rather than being chosen per
 * page.
 *
 * `unknown` is grey rather than being hidden or promoted to low. Plenty of advisories
 * carry no severity rating, and both alternatives misrepresent that - hiding loses a real
 * finding, and colouring it as low invents an assessment nobody made.
 */

const SEVERITY_TONE: Record<VulnSeverity, "danger" | "warn" | "info" | "neutral"> = {
  critical: "danger",
  high: "danger",
  medium: "warn",
  low: "info",
  negligible: "neutral",
  unknown: "neutral",
};

const SEVERITY_LABEL: Record<VulnSeverity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  negligible: "Negligible",
  unknown: "Unknown",
};

/** Highest first - the order every list and legend here is read in. */
export const SEVERITY_ORDER: VulnSeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "negligible",
  "unknown",
];

export function SeverityBadge({ severity }: { severity: VulnSeverity }) {
  return (
    <Badge
      tone={SEVERITY_TONE[severity]}
      title={
        severity === "unknown"
          ? "The advisory carries no severity rating. Not an absence of risk - an absence of assessment."
          : undefined
      }
    >
      {SEVERITY_LABEL[severity]}
    </Badge>
  );
}

/**
 * A severity distribution as a single stacked bar.
 *
 * Compact enough to sit in a table row, which matters because the alternative - six
 * numbers per row - is unreadable at a glance across twenty projects. Zero-width
 * segments are omitted rather than rendered as slivers.
 */
export function SeverityBar({
  counts,
  total,
  className = "",
}: {
  counts: SeverityCounts;
  /** Scale reference, so several bars can be compared against each other. */
  total?: number;
  className?: string;
}) {
  const sum = SEVERITY_ORDER.reduce((acc, key) => acc + counts[key], 0);
  const scale = total && total > 0 ? total : sum;
  if (sum === 0 || scale === 0) {
    return <span className={`text-xs text-text-faint ${className}`}>none</span>;
  }

  // One colour per severity, shared with the analytics report. Negligible and unrated get a
  // grey of their own: drawn in the track's colour they were invisible.
  const fill: Record<VulnSeverity, string> = {
    critical: "bg-sev-critical",
    high: "bg-sev-high",
    medium: "bg-sev-medium",
    low: "bg-sev-low",
    negligible: "bg-sev-other",
    unknown: "bg-sev-other",
  };

  return (
    <span
      className={`inline-flex h-2 w-full gap-0.5 overflow-hidden rounded-full bg-neutral-subtle ${className}`}
      role="img"
      aria-label={SEVERITY_ORDER.filter((k) => counts[k] > 0)
        .map((k) => `${counts[k]} ${SEVERITY_LABEL[k].toLowerCase()}`)
        .join(", ")}
      title={SEVERITY_ORDER.filter((k) => counts[k] > 0)
        .map((k) => `${SEVERITY_LABEL[k]}: ${counts[k]}`)
        .join(" · ")}
    >
      {SEVERITY_ORDER.map((key) =>
        counts[key] > 0 ? (
          <span key={key} className={fill[key]} style={{ width: `${(counts[key] / scale) * 100}%` }} />
        ) : null,
      )}
    </span>
  );
}

/**
 * Just the critical and high counts, for places too narrow for a full breakdown.
 *
 * Lives here rather than at the call site so the tones stay governed by `SEVERITY_TONE` -
 * both are `danger`, which is deliberate: a reader scanning a column by colour should see one
 * signal for "act on this", and the letter distinguishes which. Splitting them into two
 * colours here would quietly contradict every other severity display in the app.
 *
 * A zero is omitted rather than shown as "0 critical". The row already carries the total, so
 * an empty space means "none of these" without spending width to say it.
 */
export function CriticalHighBadges({ critical, high }: { critical: number; high: number }) {
  if (critical === 0 && high === 0) return null;
  return (
    <span className="inline-flex gap-1">
      {critical > 0 ? (
        <Badge tone={SEVERITY_TONE.critical} title={`${critical} critical`}>
          {critical}C
        </Badge>
      ) : null}
      {high > 0 ? (
        <Badge tone={SEVERITY_TONE.high} title={`${high} high`}>
          {high}H
        </Badge>
      ) : null}
    </span>
  );
}

/** Inline "C 3 · H 11" summary for cards, following the same shown-severities setting as the columns. */
export function SeverityCountsInline({ counts }: { counts: SeverityCounts }) {
  const shown = useShownSeverities();
  const present = shown.filter((k) => counts[k] > 0);
  if (present.length === 0) return <span className="text-text-faint">none</span>;
  return (
    <span className="nums whitespace-nowrap text-xs text-text-muted">
      {present.map((key, i) => (
        <span key={key}>
          {i > 0 ? " · " : ""}
          <span className={key === "critical" || key === "high" ? "font-medium text-text-base" : ""}>
            {SEVERITY_LABEL[key][0]} {counts[key]}
          </span>
        </span>
      ))}
    </span>
  );
}

/**
 * The state to render when scanning is switched off.
 *
 * Exists so no page has to decide for itself how to represent "not assessed", and so no
 * page can accidentally represent it as zero. That distinction is the single most
 * important thing about this feature's UI: an empty findings list means the packages were
 * checked and are clean, and this means nothing was checked at all.
 */
export function ScanningDisabledNotice({
  what,
  isAdmin,
  children,
}: {
  /** What is unavailable, e.g. "Vulnerability findings". */
  what: string;
  isAdmin?: boolean;
  children?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-border-base bg-bg-subtle px-4 py-6 text-center">
      <p className="text-sm font-medium text-text-base">{what} are not available</p>
      <p className="mx-auto mt-1 max-w-xl text-xs text-text-muted">
        Vulnerability scanning is switched off, so no package here has been matched against a
        vulnerability database.{" "}
        <strong className="font-semibold">This is not a clean result - nothing has been checked.</strong>
      </p>
      {isAdmin ? (
        <p className="mt-3 text-xs text-text-muted">
          Enable it under{" "}
          <a href="/admin/scanners/vulnerabilities" className="text-accent hover:underline">
            Admin → Security → Vulnerability Scanning
          </a>
          .
        </p>
      ) : (
        <p className="mt-3 text-xs text-text-faint">An administrator can enable it.</p>
      )}
      {children}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Severity columns: the standard way a table shows findings, one column per severity.
// ---------------------------------------------------------------------------

/** A severity that can be a column. Negligible and unknown never are. */
export type ColumnSeverity = "critical" | "high" | "medium" | "low";

/**
 * The severities tables show, highest first: Critical and High, plus Medium and Low when an
 * administrator has switched them on (Admin > Security > Fix Rules).
 */
export function useShownSeverities(): ColumnSeverity[] {
  const status = useVulnStatus();
  return shownSeverities(status.data?.severities ?? DEFAULT_SEVERITY_DISPLAY);
}

const COLUMN_SHORT: Record<ColumnSeverity, string> = { critical: "Crit", high: "High", medium: "Med", low: "Low" };

/** Text colour for a non-zero count: the same tones as the severity badges. */
const COUNT_TONE: Record<ColumnSeverity, string> = {
  critical: "font-semibold text-danger",
  high: "font-semibold text-danger",
  medium: "font-medium text-warn",
  low: "font-medium text-info",
};

/**
 * One heading per shown severity. `narrow` uses the single letters C, H, M, L for tables short
 * of width; either way the full name is on hover. `first` styles the first heading, for a
 * rule that opens the group.
 */
export function SeverityHeads({
  severities,
  narrow = false,
  full = false,
  width,
  first = "",
  onSort,
  sorted,
}: {
  severities: ColumnSeverity[];
  narrow?: boolean;
  /** The severity spelled out (Critical, not Crit), for tables with room for it. */
  full?: boolean;
  /** A wider column for tables whose counts run to thousands. */
  width?: string;
  first?: string;
  onSort?: (severity: ColumnSeverity) => void;
  sorted?: (severity: ColumnSeverity) => "asc" | "desc" | false;
}) {
  return (
    <>
      {severities.map((severity, i) => (
        <Th
          key={severity}
          align="right"
          width={width ?? (narrow ? "52px" : full ? "72px" : "56px")}
          className={i === 0 ? first : ""}
          onSort={onSort ? () => onSort(severity) : undefined}
          sorted={sorted?.(severity)}
        >
          <span title={SEVERITY_LABEL[severity]}>{narrow ? SEVERITY_LABEL[severity][0] : full ? SEVERITY_LABEL[severity] : COLUMN_SHORT[severity]}</span>
        </Th>
      ))}
    </>
  );
}

/**
 * One cell per shown severity. Null counts render "-" (not assessed), never zero; a zero is
 * faint so the non-zero counts carry the colour.
 */
export function SeverityCells({
  severities,
  counts,
  title,
  first = "",
  detail,
}: {
  severities: ColumnSeverity[];
  counts: Partial<Record<ColumnSeverity, number>> | null | undefined;
  /** Hover text for every cell, e.g. where the figures came from. */
  title?: string;
  first?: string;
  /** Where the cells go in the row popup ("skip" when the row carries its own summary). */
  detail?: DetailSide;
}) {
  return (
    <>
      {severities.map((severity, i) => {
        const n = counts?.[severity];
        return (
          <Td
            key={severity}
            align="right"
            detail={detail}
            title={title ?? (n === undefined ? undefined : `${n} ${SEVERITY_LABEL[severity].toLowerCase()}`)}
            className={`nums ${title ? "cursor-help" : ""} ${n ? COUNT_TONE[severity] : "text-text-faint"} ${i === 0 ? first : ""}`}
          >
            {n === undefined ? "-" : n.toLocaleString()}
          </Td>
        );
      })}
    </>
  );
}

const ALL_SEVERITIES: ColumnSeverity[] = ["critical", "high", "medium", "low"];

/**
 * Counts by severity, one line each, for a row popup:
 *
 *   Findings - n    Fixable - n
 *   ----------------------------
 *   Critical - n    Fixable - n
 *
 * The Fixable column and the totals line appear only when given.
 */
export function SeverityBreakdown({
  counts,
  fixable,
  total,
  note,
}: {
  counts: Partial<Record<ColumnSeverity, number>>;
  fixable?: Partial<Record<ColumnSeverity, number>>;
  total?: { findings: number; fixable: number };
  note?: ReactNode;
}) {
  const cols = fixable ? "grid-cols-[auto_auto_auto_auto]" : "grid-cols-[auto_auto]";
  const num = (n: number | undefined, tone = "") => (
    <span className={`nums text-right ${n ? tone : "text-text-faint"}`}>{(n ?? 0).toLocaleString()}</span>
  );
  return (
    <span className="block">
      <span className={`grid ${cols} items-baseline justify-start gap-x-4 gap-y-1`}>
        {total ? (
          <>
            <span className="text-text-muted">Findings</span>
            {num(total.findings, "font-semibold")}
            {fixable ? (
              <>
                <span className="text-text-muted">Fixable</span>
                {num(total.fixable, "font-semibold")}
              </>
            ) : null}
            <span className="col-span-full my-0.5 border-t border-border-base" />
          </>
        ) : null}
        {ALL_SEVERITIES.map((sev) => (
          <SeverityLine key={sev} sev={sev} n={counts[sev]} fix={fixable ? (fixable[sev] ?? 0) : undefined} num={num} />
        ))}
      </span>
      {note ? <span className="mt-1.5 block text-[11px] font-normal text-text-faint">{note}</span> : null}
    </span>
  );
}

function SeverityLine({
  sev,
  n,
  fix,
  num,
}: {
  sev: ColumnSeverity;
  n: number | undefined;
  fix: number | undefined;
  num: (n: number | undefined, tone?: string) => ReactNode;
}) {
  return (
    <>
      <span>{SEVERITY_LABEL[sev]}</span>
      {num(n, COUNT_TONE[sev])}
      {fix === undefined ? null : (
        <>
          <span className="text-text-muted">Fixable</span>
          {num(fix)}
        </>
      )}
    </>
  );
}
