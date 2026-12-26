import { AdvisoryId } from "./AdvisoryId.tsx";
import { NO_COMMON_TEXT, staysOpenShort, NO_COMMON_VERSION, shownId } from "@sbom/shared";
import { ExportTableButton, exportList, severityColumns } from "./ExportTable.tsx";
import { Fragment, useMemo, useState } from "react";
import { Link } from "react-router";
import type { FixRecommendation, FixRecommendationReport, FixRecommendationTarget } from "@sbom/shared";
import { MajorUpgradeBadge } from "./ScannerSources.tsx";
import { useFixRecommendations } from "../lib/queries.ts";
import { formatDate, formatNumber } from "../lib/format.ts";
import { FINDINGS_SCOPE_OPTIONS, type FindingsFilters } from "./Findings.tsx";
import { KevBadge, SeverityBadge, SeverityCells, SeverityHeads, useShownSeverities, type ColumnSeverity } from "./Severity.tsx";
import {
  Badge,
  Card,
  CardHeader,
  Checkbox,
  FilterButton,
  EcosystemBadge,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Mono,
  Select,
  Spinner,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "./ui.tsx";
import { PackageVulnerabilities } from "./VulnerabilitySides.tsx";

/**
 * One upgrade per vulnerable package, instead of one "fixed in" per advisory.
 *
 * The findings table lists every advisory with its own fix version, so a package with five of
 * them offers five versions and leaves the reader to work out which one clears them all. This
 * view does that sum, for each installed version on its own: the lowest version clearing everything with a fix, and then that version
 * checked against the vulnerability database and moved forward while it is still affected.
 *
 * Drawn in two passes. The first is answered from stored findings and arrives at once; the
 * second checks the recommended versions with the scanner, which the first time can take a
 * while on a large base image. The table is usable throughout, and says which it is showing.
 */
const STATUS_EXPORT_LABELS: Record<FixRecommendation["status"], string> = {
  clean: "No known vulnerabilities in this version",
  residual: "Leaves advisories with no fix",
  unverified: "Not verified",
  no_fix: "No fix published",
  no_common: "No version clears all that have a fix",
};

/** One per installed version with a fix. */
function targetsOf(rec: FixRecommendation): FixRecommendationTarget[] {
  return (rec.targets ?? []).filter((t) => t.recommendedVersion !== null);
}

/** Findings the recommended versions leave, because no fix is known. */
const staysOpenOf = (rec: FixRecommendation): number => targetsOf(rec).reduce((n, t) => n + t.staysOpen, 0);

function whatToDo(rec: FixRecommendation): string {
  const targets = targetsOf(rec);
  if (rec.status === "no_common") return `${NO_COMMON_TEXT} Check the advisories.`;
  if (targets.length === 0) return [...new Set(rec.advisories.flatMap((a) => a.noFix ?? []))].join("; ") || "No fix yet";
  if (rec.tool) return `Rebuild on the newest image, or remove ${rec.tool} from the final image.`;
  if (rec.fromDistribution) return "Rebuild on the newest image.";
  if (rec.origin === "os") return `Use a newer image with ${rec.name} ${rec.recommendedVersion} or later.`;
  return `Upgrade ${targets.map((t) => `${targets.length > 1 ? `${t.installedVersion} ` : ""}to ${t.recommendedVersion} or later`).join("; ")}.`;
}

export function FixRecommendationsCard({
  projectId,
  scope,
  onScopeChange,
}: {
  projectId: string;
  scope: FindingsFilters["scope"];
  onScopeChange: (scope: FindingsFilters["scope"]) => void;
}) {
  const report = useFixRecommendations(projectId, scope);
  /*
    Packages with no fix are hidden by default. On a runtime image they are routinely the large
    majority, and a list of things nobody can act on pushes the handful that can be off the
    first screen. The count stays visible on the toggle, so hiding them is never silent.
  */
  const [showNoFix, setShowNoFix] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);
  const severities = useShownSeverities();

  const data = report.data;
  const all = data?.recommendations ?? [];
  const noFix = all.filter((r) => r.status === "no_fix").length;
  const rows = showNoFix ? all : all.filter((r) => r.status !== "no_fix");

  return (
    <Card>
      <CardHeader
        title="Recommended Upgrades"
        hint="The nearest version for each installed one: the lowest that clears every advisory with a fix, then checked against the vulnerability database and moved forward if that version is itself affected."
        actions={
          <>
            <FilterButton
              label="Recommendation filters"
              active={(scope !== "all" ? 1 : 0) + (showNoFix ? 1 : 0)}
              onClear={() => {
                onScopeChange("all");
                setShowNoFix(false);
              }}
            >
              <label className="block space-y-1 text-xs text-text-muted">
                <span>Packages</span>
                <Select
                  value={scope}
                  onChange={(value) => onScopeChange(value)}
                  ariaLabel="Package scope"
                  options={FINDINGS_SCOPE_OPTIONS}
                />
              </label>
              <div className="border-t border-border-base pt-3">
                <Checkbox
                  checked={showNoFix}
                  onChange={setShowNoFix}
                  label={`Show packages with no fix (${formatNumber(noFix)})`}
                />
              </div>
            </FilterButton>
            <ExportTableButton
              title="Recommended upgrades"
              filename="recommended-upgrades"
              rows={rows}
              columns={[
                { header: "Package", value: (r) => r.name, width: 32 },
                { header: "Ecosystem", value: (r) => r.ecosystem, width: 12 },
                { header: "Origin", value: (r) => (r.origin === "app" ? "Application" : "Runtime image"), width: 12 },
                { header: "Installed", value: (r) => exportList(r.installedVersions), width: 18 },
                { header: "Vulnerabilities", value: (r) => r.findings, width: 10 },
                ...severityColumns<FixRecommendation>("", (r) => r.counts),
                { header: "Highest Severity", value: (r) => r.highestSeverity, width: 15 },
                { header: "KEV", value: (r) => r.knownExploited, width: 14 },
                { header: "Minimum Fix", value: (r) => r.minimumVersion, width: 16 },
                { header: "Upgrade To", value: (r) => r.recommendedVersion, width: 16 },
                { header: "Stay Open", value: (r) => (r.recommendedVersion === null ? null : staysOpenOf(r)), width: 11 },
                { header: "Status", value: (r) => STATUS_EXPORT_LABELS[r.status], width: 24 },
                {
                  header: "Advisories",
                  value: (r) =>
                    exportList(r.advisories.map((a) => `${shownId(a)} (${a.severity}${a.fixedIn ? `, fixed in ${a.fixedIn}` : ", no fix"})`)),
                  width: 60,
                },
                { header: "Major upgrade", value: (r) => (targetsOf(r).some((t) => t.majorUpgrade) ? "yes" : "no"), width: 14 },
                { header: "What to do", value: whatToDo, width: 50 },
              ]}
            />
          </>
        }
      />

      {report.error ? (
        <div className="p-4">
          <ErrorBanner error={report.error} onRetry={report.refetch} />
        </div>
      ) : report.isLoading || !data ? (
        <LoadingBlock label="Working out upgrades" />
      ) : (
        <>
          <Summary report={data} verifying={report.verifying} verifyError={report.verifyError} />
          {rows.length === 0 ? (
            <EmptyState
              title={all.length === 0 ? "Nothing to upgrade" : "No package has a fix yet"}
              hint={
                all.length === 0
                  ? "No vulnerabilities are reported against the packages in this scope."
                  : "None of these can be fixed by an upgrade now. Tick “Show packages with no fix” to see them."
              }
            />
          ) : (
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th>Package</Th>
                    <Th width="200px">Installed</Th>
                    <Th width="130px">Vulnerabilities</Th>
                    <SeverityHeads severities={severities} />
                    <Th width="220px">Upgrade To</Th>
                    <Th width="200px">Checked</Th>
                    <Th width="80px" />
                  </tr>
                </thead>
                <tbody>
                  {rows.map((rec) => (
                    <Fragment key={rec.key}>
                      <RecommendationRow
                        rec={rec}
                        verifying={report.verifying}
                        severities={severities}
                        open={expanded === rec.key}
                        onToggle={() => setExpanded(expanded === rec.key ? null : rec.key)}
                      />
                      {expanded === rec.key ? (
                        <tr>
                          <td colSpan={6 + severities.length} className="border-b border-border-base bg-bg-subtle px-4 py-3">
                            <RecommendationDetail rec={rec} />
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
          )}
        </>
      )}
    </Card>
  );
}

function Summary({
  report,
  verifying,
  verifyError,
}: {
  report: FixRecommendationReport;
  verifying: boolean;
  verifyError: unknown;
}) {
  const { summary, verification } = report;
  const actionable = report.recommendations.filter((r) => r.recommendedVersion !== null).length;

  return (
    <div className="space-y-1.5 border-b border-border-base px-4 py-3 text-xs text-text-muted">
      <p>
        Upgrading <strong className="text-text-base">{formatNumber(actionable)}</strong>{" "}
        {actionable === 1 ? "package" : "packages"} clears{" "}
        <strong className="text-text-base">{formatNumber(summary.resolvable)}</strong> of{" "}
        {formatNumber(summary.findings)} {summary.findings === 1 ? "finding" : "findings"}.
        {summary.withoutFix > 0 ? (
          <>
            {" "}
            <span className="text-warn">
              {formatNumber(summary.withoutFix)} have no fix now. The action plan says which need a decision.
            </span>
          </>
        ) : null}
      </p>
      {/*
        Which pass is on screen, always. An unverified recommendation clears what is reported
        today but may itself be affected, and a reader has to be able to tell the two apart
        before acting on a version.
      */}
      {verifying ? (
        <Spinner label="Checking the recommended versions against the vulnerability database…" />
      ) : verifyError ? (
        <p className="text-warn">
          The recommended versions could not be checked just now, so they are shown unverified.
        </p>
      ) : verification.status === "verified" ? (
        <p>
          Recommended versions were checked against the vulnerability database
          {verification.databaseBuiltAt ? ` built ${formatDate(verification.databaseBuiltAt)}` : ""}.
        </p>
      ) : verification.message ? (
        <p className="text-warn">{verification.message}</p>
      ) : null}
    </div>
  );
}

function RecommendationRow({
  rec,
  verifying,
  severities,
  open,
  onToggle,
}: {
  rec: FixRecommendation;
  verifying: boolean;
  severities: ColumnSeverity[];
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <Tr>
      <Td>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to={`/search?name=${encodeURIComponent(rec.name)}&match=exact`}
            className="font-medium text-accent hover:underline"
            title={`Find every project using ${rec.name}`}
          >
            {rec.name}
          </Link>
          <EcosystemBadge ecosystem={rec.ecosystem} />
          {rec.origin === "os" ? (
            <Badge
              tone="neutral"
              title="Part of the runtime image: fixed by rebuilding on a newer image, not by changing a dependency."
            >
              runtime image
            </Badge>
          ) : null}
        </div>
      </Td>
      <Td>
        <div className="flex flex-col gap-0.5">
          {rec.installedVersions.map((v, i) => (
            <Mono key={v}>{i < rec.installedVersions.length - 1 ? `${v}, ` : v}</Mono>
          ))}
        </div>
      </Td>
      <Td detail="skip">
        <span className="flex items-center gap-1.5">
          <SeverityBadge severity={rec.highestSeverity} />
          <span className="nums text-xs text-text-muted">{formatNumber(rec.findings)}</span>
        </span>
      </Td>
      <SeverityCells severities={severities} counts={rec.counts} detail="skip" />
      <Td detail="skip">
        <UpgradeTo rec={rec} />
      </Td>
      <Td detail="skip">
        <StatusBadge rec={rec} verifying={verifying} />
        {/*
          Popup only: the findings with their severities in one tile at the top right; the
          version to take, with what its check found, on the left under Installed.
        */}
        <span data-detail-part="right" data-detail-label="Vulnerabilities" hidden>
          <span className="mb-2 flex items-center gap-1.5">
            <SeverityBadge severity={rec.highestSeverity} />
            <span className="text-xs font-normal text-text-muted">highest</span>
          </span>
          <PackageVulnerabilities what="Findings" all={rec.findings} counts={rec.counts} kev={rec.knownExploited} />
        </span>
        <span data-detail-part="left" data-detail-label="Upgrade To" hidden>
          <UpgradeTo rec={rec} />
          <span className="mt-2 block">
            <StatusBadge rec={rec} verifying={verifying} />
          </span>
          <span className="mt-1 block text-xs font-normal text-text-muted">{checkedInWords(rec, verifying)}</span>
        </span>
      </Td>
      <Td align="right">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={open}
          className="text-xs text-accent hover:underline"
        >
          {open ? "Hide" : "Why"}
        </button>
      </Td>
    </Tr>
  );
}

/** The version to take: a version, a newer runtime image, or no fix yet. */
function UpgradeTo({ rec }: { rec: FixRecommendation }) {
  const targets = targetsOf(rec);
  return rec.recommendedVersion === null ? (
      <span className="text-xs text-text-faint">{rec.status === "no_common" ? NO_COMMON_VERSION : [...new Set(rec.advisories.flatMap((a) => a.noFix ?? []))].join(", ") || "no fix available"}</span>
    ) : rec.origin === "os" ? (
      /* Not a version to install by hand: it arrives with a newer release of the runtime image. */
      <span
        className="flex flex-col gap-0.5"
        title={`Fixed in ${rec.recommendedVersion}. Take a newer release of the runtime image and rebuild the application on it; do not upgrade this package inside the image.`}
      >
        <span className="text-xs font-medium text-text-base">Newer runtime image</span>
        <span className="text-[11px] text-text-faint">with {rec.recommendedVersion} or later{staysOpenOf(rec) > 0 ? `, ${staysOpenShort(staysOpenOf(rec))}` : ""}</span>
      </span>
    ) : (
      <div className="flex flex-col gap-0.5">
        {targets.map((t) => (
          <Fragment key={t.installedVersion ?? ""}>
          <span className="flex flex-wrap items-center gap-1.5">
            <Mono>{t.recommendedVersion}</Mono>
            {targets.length > 1 ? <span className="text-[11px] text-text-muted">from {t.installedVersion}</span> : null}
            {t.majorUpgrade ? <MajorUpgradeBadge /> : null}
          </span>
        {/*
          The case this view exists for: the version that clears today's findings is
          itself affected, so the answer is a later one. Said on the row, because a
          reader who stops at the minimum is the one this protects.
        */}
        {t.minimumVersion !== null && t.recommendedVersion !== t.minimumVersion ? (
          <span className="text-[11px] text-warn">
            not {t.minimumVersion} - it is affected too
          </span>
        ) : null}
          </Fragment>
        ))}
        {(rec.targets ?? []).filter((t) => t.status === "no_common").map((t) => (
          <span key={t.installedVersion ?? ""} className="text-[11px] text-warn">
            {t.installedVersion}: no single version clears all that have a fix
          </span>
        ))}
        {rec.tool ? <span className="text-[11px] text-text-muted">or remove {rec.tool} from the final image</span> : null}
        {rec.resolvedByMinimum < rec.findings ? (
          <span className="text-[11px] text-text-faint">
            clears {rec.resolvedByMinimum} of {rec.findings}{staysOpenOf(rec) > 0 ? `, ${staysOpenShort(staysOpenOf(rec))}` : ""}
          </span>
        ) : null}
      </div>
    );
}

/** What the check of the recommended version found, in a sentence, for the popup. */
function checkedInWords(rec: FixRecommendation, verifying: boolean): string {
  switch (rec.status) {
    case "clean":
      return "Checked: the scanners report nothing against this version.";
    case "residual":
      return "Checked: the best version available still has advisories with no fix yet.";
    case "no_common":
      return NO_COMMON_TEXT;
    case "no_fix":
      return "No version fixes these yet.";
    default:
      return verifying ? "Being checked now." : "Not checked: it clears what is reported today, but was not itself checked.";
  }
}

function StatusBadge({ rec, verifying }: { rec: FixRecommendation; verifying: boolean }) {
  switch (rec.status) {
    case "clean":
      return (
        <Badge tone="ok" title="The scanner reports nothing against this version.">
          no known vulnerabilities
        </Badge>
      );
    case "residual": {
      const remaining = rec.checks[rec.checks.length - 1]?.advisories.length ?? 0;
      return (
        <Badge
          tone="warn"
          title="What the scanners report against the recommended version itself. It can include vulnerabilities the installed version does not have."
        >
          {remaining} unfixed remain
        </Badge>
      );
    }
    case "no_common":
      return <Badge tone="warn" title={NO_COMMON_TEXT}>no version clears all</Badge>;
    case "no_fix":
      return <Badge tone="neutral">no fix published</Badge>;
    case "unverified":
    default:
      return verifying ? (
        <span className="text-xs text-text-faint">checking…</span>
      ) : (
        <Badge tone="neutral" title="This version clears what is reported today, but was not itself checked.">
          not checked
        </Badge>
      );
  }
}

/** How many advisories the detail lists before offering the rest. */
const ADVISORY_LIST_CAP = 25;

/** The reasoning behind one row: what each advisory needs, and what each checked version had. */
function RecommendationDetail({ rec }: { rec: FixRecommendation }) {
  const [showAll, setShowAll] = useState(false);

  /*
    One line per advisory, not per advisory per installed version. A package shipped at two
    versions reports most advisories twice, and listing both doubled a ninety-line list for no
    information beyond "on both" -- which the line now says itself.
  */
  const merged = useMemo(() => {
    const byId = new Map<
      string,
      FixRecommendation["advisories"][number] & { on: string[]; fixes: string[] }
    >();
    for (const advisory of rec.advisories) {
      const existing = byId.get(advisory.vulnerabilityId);
      if (!existing) {
        byId.set(advisory.vulnerabilityId, {
          ...advisory,
          on: advisory.installedVersion ? [advisory.installedVersion] : [],
          fixes: advisory.fixedIn ? [advisory.fixedIn] : [],
        });
        continue;
      }
      if (advisory.installedVersion) existing.on.push(advisory.installedVersion);
      // Listed rather than reduced to one: ordering versions is the server's job, and the
      // two installed versions can sit on different release lines with different fixes.
      if (advisory.fixedIn && !existing.fixes.includes(advisory.fixedIn)) {
        existing.fixes.push(advisory.fixedIn);
      }
    }
    return [...byId.values()];
  }, [rec.advisories]);
  const visible = showAll ? merged : merged.slice(0, ADVISORY_LIST_CAP);

  return (
    <div className="grid gap-4 text-xs lg:grid-cols-2">
      <div>
        <h4 className="mb-1.5 font-medium text-text-muted">
          {merged.length} {merged.length === 1 ? "advisory" : "advisories"} reported against the
          installed {rec.installedVersions.length === 1 ? "version" : "versions"}
        </h4>
        <ul className="divide-y divide-border-base rounded-md border border-border-base bg-bg-raised">
          {visible.map((advisory) => (
            <li
              key={advisory.vulnerabilityId}
              className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5"
            >
              <span className="flex items-center gap-2">
                <SeverityBadge severity={advisory.severity} />
                <AdvisoryId id={advisory.vulnerabilityId} aliases={advisory.aliases} />
                {advisory.knownExploited ? <KevBadge /> : null}
                {rec.installedVersions.length > 1 && advisory.on.length > 0 ? (
                  <span className="text-text-faint">
                    {advisory.on.length === rec.installedVersions.length
                      ? rec.installedVersions.length === 2
                        ? "on both"
                        : "on all"
                      : `on ${advisory.on.join(", ")}`}
                  </span>
                ) : null}
              </span>
              <span className="text-text-muted">
                {advisory.fixes.length > 0 ? (
                  <>
                    fixed in <Mono>{advisory.fixes.join(" / ")}</Mono>
                  </>
                ) : advisory.noFix ? (
                  <span className={advisory.fixState === "wont-fix" ? "text-warn" : "text-text-faint"}>{advisory.noFix}</span>
                ) : advisory.fixState === "wont-fix" ? (
                  <span className="text-warn">won't fix</span>
                ) : (
                  <span className="text-text-faint">no fix yet</span>
                )}
              </span>
            </li>
          ))}
        </ul>
        {merged.length > ADVISORY_LIST_CAP ? (
          <button
            type="button"
            onClick={() => setShowAll(!showAll)}
            className="mt-1.5 text-accent hover:underline"
          >
            {showAll ? "Show fewer" : `Show all ${merged.length}`}
          </button>
        ) : null}
      </div>

      <div>
        <h4 className="mb-1.5 font-medium text-text-muted">How the target was chosen</h4>
        <ol className="space-y-2">
          {rec.minimumVersion !== null ? (
            <li className="text-text-muted">
              {targetsOf(rec).length > 1 ? (
                <>
                  Each installed version goes to the lowest one that clears every advisory with a fix against it:{" "}
                  {targetsOf(rec).map((t, i) => (
                    <Fragment key={t.installedVersion ?? ""}>
                      {i > 0 ? ", " : ""}
                      <Mono>{t.installedVersion}</Mono> to <Mono>{t.minimumVersion}</Mono>
                    </Fragment>
                  ))}
                </>
              ) : (
                <>
                  <Mono>{rec.minimumVersion}</Mono> is the lowest version that clears every advisory above that has a fix
                </>
              )}
              {rec.resolvedByMinimum < rec.findings
                ? ` (${rec.resolvedByMinimum} of ${rec.findings}; the rest have none)`
                : ""}
              .
            </li>
          ) : (
            <li className="text-text-muted">
              {rec.status === "no_common"
                ? "The advisories above name different versions, and none of them is known to clear all that have a fix. A version that clears one can still be affected by another, so none is recommended."
                : "None of the advisories above has a published fix, so there is no version to move to yet."}
            </li>
          )}
          {[...new Map((rec.targets ?? []).flatMap((t) => t.checks).concat(rec.checks).map((c) => [c.version, c])).values()].map((check) => (
            <li key={check.version} className="text-text-muted">
              Checked <Mono>{check.version}</Mono>:{" "}
              {check.advisories.length === 0 ? (
                <span className="font-medium text-ok">no known vulnerabilities.</span>
              ) : (
                <>
                  still affected by {check.advisories.length}{" "}
                  {check.advisories.length === 1 ? "advisory" : "advisories"}
                  <ul className="mt-1 ml-4 list-disc space-y-0.5">
                    {check.advisories.slice(0, 8).map((advisory) => (
                      <li key={advisory.vulnerabilityId}>
                        <span className="font-mono">{shownId(advisory)}</span> (
                        {advisory.severity}) -{" "}
                        {advisory.fixedIn ? (
                          <>
                            fixed in <Mono>{advisory.fixedIn}</Mono>
                          </>
                        ) : (
                          "no fix yet"
                        )}
                      </li>
                    ))}
                    {check.advisories.length > 8 ? (
                      <li className="text-text-faint">and {check.advisories.length - 8} more</li>
                    ) : null}
                  </ul>
                </>
              )}
            </li>
          ))}
          {rec.status === "unverified" && rec.minimumVersion !== null ? (
            <li className="text-text-faint">
              Not checked against the database on this load. It clears what is reported today,
              but may itself be affected.
            </li>
          ) : null}
        </ol>
      </div>
    </div>
  );
}
