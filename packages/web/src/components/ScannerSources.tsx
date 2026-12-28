import type { FindingSourceDetail, FindingStep, FixAnswer, FixState, VulnScanner } from "@sbom/shared";
import { FIX_ANSWER_LABELS, hasFixWords, isMajorUpgrade, isUndecidedFix, osPackageEcosystems, VULN_SCANNER_LABELS } from "@sbom/shared";
import { Badge, Mono } from "./ui.tsx";

/**
 * Which scanners reported a finding, and what each said about fixing it.
 *
 * Findings are merged across scanners (see the API's `mergeFindings`), so a fix shown here
 * may come from one scanner while another reports none. Both facts are kept: the cell shows
 * the merged answer and the hover text says who said what.
 */

/** The scanners behind a finding, as quiet inline text rather than badges - it is provenance. */
export function FoundBy({ scanners }: { scanners: readonly VulnScanner[] }) {
  if (scanners.length === 0) return null;
  return (
    <span className="text-[10px] text-text-faint" title="The scanners that reported this. Their findings are merged.">
      found by {scanners.map((s) => VULN_SCANNER_LABELS[s]).join(" · ")}
    </span>
  );
}

/** The fix is in another major version: a real answer, and a migration rather than a patch. */
export function MajorUpgradeBadge() {
  return (
    <Badge tone="warn" title="The nearest fix is in another major version. Check for breaking changes and test.">
      Major upgrade
    </Badge>
  );
}

const REASONS: Record<NonNullable<FindingSourceDetail["fixReason"]>, string> = {
  will_not_fix: "won't be fixed",
  end_of_life: "no longer maintained",
  fix_deferred: "fix postponed",
  under_investigation: "still being looked into",
};

/** What one scanner said, in one line. */
export function describeSource(s: FindingSourceDetail): string {
  const fix =
    s.fixVersions.length > 0
      ? `fixed in ${s.fixVersions.join(", ")}`
      : s.fixReason
        ? REASONS[s.fixReason]
      : s.fixState === "wont-fix"
        ? "won't be fixed"
        : s.fixState === "not-fixed"
          ? "no fix"
          : "fix unknown";
  const range = s.affectedRange && s.affectedRange !== "none" ? ` (affects ${s.affectedRange})` : "";
  const id = ` as ${s.advisoryId}`;
  return `${VULN_SCANNER_LABELS[s.scanner]}: ${fix}${range}${id}`;
}

/**
 * The fix column.
 *
 * Three different "no version" answers, kept apart because they call for different actions:
 * a scanner that says *not fixed* has checked and found nothing; one whose data has no fix
 * information at all (*unknown*) has not said either way - worth a look elsewhere; and *won't
 * fix* is a vendor decision. They used to render identically as "no fix yet".
 *
 * With `step` (a finding of one build) the words are the ones of the table by package: "Ubuntu will
 * not fix". A fix on a different major version is labelled as such: for spring-webflux 6.2.0 the only
 * open-source fix is 7.0.9, which is a real answer and also a migration, not a patch.
 */
export function FixCell({
  fixState,
  fixVersions,
  installed,
  sources,
  step,
  ecosystem,
  answer,
}: {
  /** Where the fix comes from. Absent until the package was checked with 0.18.0. */
  answer?: FixAnswer;
  step?: FindingStep;
  /** Where there is no `step`: a distribution's versions are never "major". */
  ecosystem?: string;
  fixState: FixState;
  fixVersions: readonly string[];
  installed: string | null;
  sources: readonly FindingSourceDetail[];
}) {
  const detail = sources.length > 0 ? sources.map(describeSource).join("\n") : undefined;
  // No scanner named this version: it was read from the advisory's own text.
  const fromText = answer ? answer === "description" : sources.length > 0 && sources.every((s) => s.fixVersions.length === 0);

  if (fixVersions.length > 0) {
    const first = fixVersions[0]!;
    const major = step ? step.majorUpgrade : !(osPackageEcosystems as readonly string[]).includes(ecosystem ?? "") && isMajorUpgrade(installed, first);
    return (
      <span className="flex flex-col items-start gap-0.5" title={detail ?? fixVersions.join(", ")}>
        {step?.fixedIn ? <span className="text-[11px] text-text-muted">{step.fixedIn}</span> : null}
        <Mono>{first}</Mono>
        {major ? <MajorUpgradeBadge /> : null}
        {fromText ? (
          <span className="text-[10px] text-text-faint" title="No scanner states a fix. The advisory's description says to upgrade to this version.">
            from the description
          </span>
        ) : null}
        {fixVersions.length > 1 ? (
          <span className="text-[10px] text-text-faint">or {fixVersions.slice(1, 3).join(", ")}</span>
        ) : null}
      </span>
    );
  }
  if (step?.fixedIn) {
    return (
      <span className={`text-xs ${step.group === "decision" ? "text-warn" : "text-text-faint"}`} title={detail ?? step.text}>
        {step.fixedIn}
      </span>
    );
  }
  if (hasFixWords(answer)) {
    return <span className={`text-xs ${isUndecidedFix(answer) ? "text-warn" : "text-text-faint"}`} title={detail}>{FIX_ANSWER_LABELS[answer!]}</span>;
  }
  if (fixState === "wont-fix") {
    return (
      <span className="text-xs text-warn" title={detail ?? "Upstream will not fix this."}>
        won't fix
      </span>
    );
  }
  if (fixState === "not-fixed") {
    return (
      <span className="text-xs text-text-faint" title={detail ?? "The scanners checked and know of no fixed version."}>
        no fix yet
      </span>
    );
  }
  return (
    <span
      className="text-xs text-text-faint"
      title={detail ?? "The data this was matched against carries no fix information either way. Check the advisory's references."}
    >
      fix unknown
    </span>
  );
}
