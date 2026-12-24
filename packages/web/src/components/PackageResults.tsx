import { seenInLabel } from "@sbom/shared";
import { FromSourceBadge, SourceSinceNote } from "./SourcePackages.tsx";
import { projectHref } from "../lib/projectPaths.ts";
import { Fragment, useState, type ReactNode } from "react";
import { Link } from "react-router";
import type {
  PackageAdvisoryCounts,
  PackageAdvisoryRef,
  PackageProjectEntry,
  PackageSearchRow,
  PackageVersionEntry,
  packageSearchSort,
  VulnSeverity,
} from "@sbom/shared";
import { usePackageDetail } from "../lib/queries.ts";
import { formatNumber } from "../lib/format.ts";
import type { SortControl } from "../lib/useSort.ts";
import { useClientSort } from "../lib/useSort.ts";
import { exportDate, ExportTableButton, type ExportColumn } from "./ExportTable.tsx";
import { PackageRowDialog } from "./PackageRowDialog.tsx";
import { KevBadge, SeverityBadge, SeverityCells, SeverityHeads, useShownSeverities } from "./Severity.tsx";
import {
  Badge,
  EcosystemBadge,
  ErrorBanner,
  LoadingBlock,
  StatusBadge,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "./ui.tsx";
import { PackageVulnerabilities } from "./VulnerabilitySides.tsx";
import { LastSeen } from "./LastSeen.tsx";
import { TeamCell, TeamNames } from "./TeamCell.tsx";

type PackageSortField = (typeof packageSearchSort)["fields"][number];

const rowKey = (r: PackageSearchRow) => `${r.environmentId}|${r.name.toLowerCase()}|${r.ecosystem}`;

function versionsText(versions: Array<string | null>): string {
  return versions.map((v) => v ?? "unknown").join(", ");
}

/** Export columns for the package table. */
export const PACKAGE_EXPORT_COLUMNS: ExportColumn<PackageSearchRow>[] = [
  { header: "Package", value: (r) => r.name, width: 32 },
  { header: "Ecosystem", value: (r) => r.ecosystem, width: 12 },
  { header: "Kind", value: (r) => r.kind, width: 10 },
  { header: "Environment", value: (r) => r.environmentName, width: 14 },
  { header: "Projects Using It Now", value: (r) => r.currentProjects, width: 14 },
  { header: "Versions In Use", value: (r) => r.versionsInUse, width: 10 },
  { header: "Versions Ever Used", value: (r) => r.versionsEver, width: 10 },
  { header: "Version List", value: (r) => r.versionSample.join(", "), width: 40 },
  { header: "Advisories (Current Use)", value: (r) => (r.vulnerabilities?.assessed ? r.vulnerabilities.advisories : null), width: 12 },
  { header: "Critical", value: (r) => (r.vulnerabilities?.assessed ? r.vulnerabilities.critical : null), width: 10 },
  { header: "High", value: (r) => (r.vulnerabilities?.assessed ? r.vulnerabilities.high : null), width: 10 },
  { header: "KEV", value: (r) => (r.vulnerabilities?.assessed ? r.vulnerabilities.knownExploited : null), width: 10 },
  {
    header: "Vulnerable Projects",
    value: (r) => (r.vulnerabilities?.assessed ? r.vulnerabilities.vulnerableProjects : null),
    width: 12,
  },
];

/**
 * One row per package; a row opens into where it is used.
 *
 * Usage first and vulnerabilities after, because that is the question this page answers:
 * which projects ship this package. The advisory columns are context for that answer -
 * a package with nothing against it is still listed, and still drills down to every
 * project that uses it.
 */
export function PackagesTable<R extends PackageSearchRow>({
  rows,
  sort,
  showEnvironment,
  showVulns,
  includeInactive,
  initiallyOpen,
  lead,
  gaps = [],
  keyOf = rowKey,
}: {
  rows: readonly R[];
  /**
   * Columns before Package, for the list search: the line number and what was asked. `cells`
   * renders them for a row; `count` is how many there are.
   */
  lead?: {
    heads: ReactNode;
    /** The lead cells of a group's first row, spanning `span` table rows (its open dropdowns included). */
    cells: (row: R, index: number, span: number) => ReactNode;
    count: number;
    /** Rows with the same group share one set of lead cells. Default: every row its own. */
    groupOf?: (index: number) => string;
  };
  /** Rows with no package, placed before `rows[at]`: a list line that matched nothing. */
  gaps?: ReadonlyArray<{ key: string; at: number; cells: ReactNode; text: ReactNode }>;
  /** A row's identity; the list search can hold one package twice, under two lines. */
  keyOf?: (row: R, index: number) => string;
  sort: SortControl<PackageSortField>;
  showEnvironment: boolean;
  showVulns: boolean;
  includeInactive: boolean;
  /** Opens the only row of a one-package result, which is what the reader came for. */
  initiallyOpen: boolean;
}) {
  const [open, setOpen] = useState<Set<string>>(
    () => new Set(initiallyOpen && rows.length === 1 ? [keyOf(rows[0]!, 0)] : []),
  );
  const toggle = (key: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const severities = useShownSeverities();
  const columnCount = (lead?.count ?? 0) + 3 + (showEnvironment ? 1 : 0) + (showVulns ? 2 + severities.length : 0);
  // Where each group of rows starts, and how many table rows it covers (an open dropdown is one more).
  const groupOf = lead?.groupOf ?? ((i: number) => String(i));
  const spanAt = new Map<number, number>();
  let start = -1;
  rows.forEach((row, i) => {
    if (i === 0 || groupOf(i) !== groupOf(i - 1) || gaps.some((g) => g.at === i)) start = i;
    spanAt.set(start, (spanAt.get(start) ?? 0) + 1 + (open.has(keyOf(row, i)) ? 1 : 0));
  });
  const gapRow = (g: { key: string; cells: ReactNode; text: ReactNode }) => (
    <tr key={g.key}>
      {g.cells}
      <td colSpan={columnCount - (lead?.count ?? 0)} className="border-b border-border-base px-3 py-2 text-xs text-text-muted">
        {g.text}
      </td>
    </tr>
  );
  const [popup, setPopup] = useState<PackageSearchRow | null>(null);

  return (
    <TableWrap>
      {popup ? (
        <PackageRowDialog row={popup} showEnvironment={showEnvironment} showVulns={showVulns} onClose={() => setPopup(null)} />
      ) : null}
      {/* Its own popup (PackageRowDialog): the lists in it are whole and have a filter. */}
      <Table rowPopup={false}>
        <thead>
          <tr>
            {lead?.heads}
            <Th onSort={() => sort.toggle("name")} sorted={sort.stateOf("name")}>
              Package
            </Th>
            <Th width="110px" onSort={() => sort.toggle("ecosystem")} sorted={sort.stateOf("ecosystem")}>
              Ecosystem
            </Th>
            {showEnvironment ? (
              <Th width="130px" onSort={() => sort.toggle("environment")} sorted={sort.stateOf("environment")}>
                Environment
              </Th>
            ) : null}
            <Th width="200px" onSort={() => sort.toggle("versionsInUse")} sorted={sort.stateOf("versionsInUse")}>
              Versions In Use
            </Th>
            {showVulns ? (
              <>
                <Th width="170px" onSort={() => sort.toggle("advisories")} sorted={sort.stateOf("advisories")}>
                  Advisories
                </Th>
                <SeverityHeads severities={severities} />
                <Th
                  align="right"
                  width="120px"
                  onSort={() => sort.toggle("vulnerableProjects")}
                  sorted={sort.stateOf("vulnerableProjects")}
                >
                  Vulnerable Projects
                </Th>
              </>
            ) : null}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => {
            const key = keyOf(row, index);
            const isOpen = open.has(key);
            const v = row.vulnerabilities;
            return (
              <Fragment key={key}>
                {gaps.filter((g) => g.at === index).map(gapRow)}
                <tr
                  className="cursor-pointer hover:bg-bg-subtle"
                  onClick={(e) => {
                    // The name opens the dropdown and links go where they say; the rest of the row opens the popup.
                    if ((e.target as HTMLElement).closest("a,button,input")) return;
                    setPopup(row);
                  }}
                >
                  {lead && spanAt.has(index) ? lead.cells(row, index, spanAt.get(index)!) : null}
                  <Td>
                    <button
                      type="button"
                      onClick={() => toggle(key)}
                      aria-expanded={isOpen}
                      className="inline-flex items-center gap-1.5 text-left font-medium text-accent hover:underline"
                      title={isOpen ? "Hide where it is used" : "Show the projects that use it"}
                    >
                      <span aria-hidden="true" data-detail-hide="" className="w-3 text-text-faint">
                        {isOpen ? "▾" : "▸"}
                      </span>
                      {row.name}
                    </button>
                    {row.kind !== "library" ? (
                      <span className="ml-1.5">
                        <Badge tone="info" title="Part of the runtime image rather than an application dependency.">
                          {row.kind === "os" ? "operating system" : "runtime"}
                        </Badge>
                      </span>
                    ) : null}
                  </Td>
                  <Td>
                    <EcosystemBadge ecosystem={row.ecosystem} />
                  </Td>
                  {showEnvironment ? (
                    <Td className="text-xs text-text-muted">
                      {row.environmentName}
                    </Td>
                  ) : null}
                  <Td className="text-xs" title={row.versionSample.join(", ")}>
                    {row.versionsInUse > 0 ? (
                      <>
                        <span className="nums font-medium">{formatNumber(row.versionsInUse)}</span>
                        <span className="ml-1.5 font-mono text-text-faint">
                          {row.versionSample.slice(0, 2).join(", ")}
                          {row.versionsInUse > 2 ? ", …" : ""}
                        </span>
                      </>
                    ) : (
                      <span className="text-text-faint">none now · {formatNumber(row.versionsEver)} before</span>
                    )}
                  </Td>
                  {showVulns ? (
                    <>
                      <Td>
                        <AdvisoryCell summary={v} inUse={row.currentProjects > 0} />
                      </Td>
                      <SeverityCells severities={severities} counts={v && v.assessed && row.currentProjects > 0 ? v : null} />
                      <Td align="right" className="nums">
                        {v && v.assessed && row.currentProjects > 0 ? (
                          <span className={v.vulnerableProjects > 0 ? "font-medium" : "text-text-faint"}>
                            {formatNumber(v.vulnerableProjects)} of {formatNumber(row.currentProjects)}
                          </span>
                        ) : (
                          <span className="text-text-faint">-</span>
                        )}
                      </Td>
                    </>
                  ) : null}
                </tr>
                {isOpen ? (
                  // Holds a table of its own, so a click around it is not a click on this row.
                  <tr data-row-action="">
                    {/* The lead cells of its group span this row too, so it starts after them. */}
                    <td colSpan={columnCount - (lead?.count ?? 0)} className="border-b border-border-base bg-bg-subtle px-3 py-3">
                      <PackageDetailPanel
                        name={row.name}
                        ecosystem={row.ecosystem}
                        environmentId={row.environmentId}
                        environmentName={row.environmentName}
                        includeInactive={includeInactive}
                      />
                    </td>
                  </tr>
                ) : null}
              </Fragment>
            );
          })}
          {gaps.filter((g) => g.at >= rows.length).map(gapRow)}
        </tbody>
      </Table>
    </TableWrap>
  );
}

function AdvisoryCell({
  summary,
  inUse,
}: {
  summary: PackageSearchRow["vulnerabilities"];
  inUse: boolean;
}) {
  if (!summary || !inUse) return <span className="text-text-faint">-</span>;
  if (!summary.assessed) {
    return (
      <span className="text-xs text-text-faint" title="The versions in use have not been matched against the vulnerability database yet.">
        not assessed yet
      </span>
    );
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <AdvisoryCounts counts={summary} />
      {summary.unassessedVersions > 0 ? (
        <span className="text-[11px] text-text-faint" title="Some versions in use are still waiting for the scanner.">
          +{summary.unassessedVersions} unassessed
        </span>
      ) : null}
    </span>
  );
}

function AdvisoryCounts({ counts }: { counts: PackageAdvisoryCounts }) {
  if (counts.advisories === 0) {
    return <span className="text-xs text-text-faint">none known</span>;
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <span className="nums font-medium" title="Distinct advisories">
        {formatNumber(counts.advisories)}
      </span>
      {counts.knownExploited > 0 ? (
        <KevBadge count={counts.knownExploited} />
      ) : null}
    </span>
  );
}

/** One advisory in a row popup's list: its CVE, severity, and whether it is known exploited. */
function advisoryEntry(a: PackageAdvisoryRef) {
  return (
    <span key={a.display} className="inline-flex items-center gap-2">
      <Link to={`/vulnerabilities/${encodeURIComponent(a.id)}`} className="font-mono text-xs text-accent hover:underline">
        {a.display}
      </Link>
      <SeverityBadge severity={a.severity as VulnSeverity} />
      {a.knownExploited ? <KevBadge /> : null}
    </span>
  );
}

const APP_EXPORT_COLUMNS: ExportColumn<PackageProjectEntry>[] = [
  { header: "Project", value: (a) => a.projectName, width: 36 },
  {
    header: "Status",
    value: (a) => (a.projectStatus === "pending_confirmation" ? "Unconfirmed" : a.projectStatus === "active" ? "Active" : "Inactive"),
    width: 14,
  },
  { header: "Squad", value: (a) => a.squads.join(", "), width: 24 },
  { header: "Tribe", value: (a) => a.tribes.join(", "), width: 24 },
  { header: "Dropped It", value: (a) => (a.usage !== "historical" ? "" : a.sourceNotChecked ? "Source not checked" : "Yes"), width: 18 },
  { header: "Seen In", value: (a) => seenInLabel[a.seenIn], width: 16 },
  { header: "Versions", value: (a) => versionsText(a.versions), width: 30 },
  { header: "Critical", value: (a) => a.vulnerabilities?.critical ?? null, width: 10 },
  { header: "High", value: (a) => a.vulnerabilities?.high ?? null, width: 10 },
  { header: "KEV", value: (a) => a.vulnerabilities?.knownExploited ?? null, width: 10 },
  { header: "Last Seen In Build", value: (a) => a.lastSeenBuildNumber, width: 14 },
  { header: "Last Seen", value: (a) => exportDate(a.lastSeenAt), width: 18 },
];

/**
 * Where one package is used, in one estate.
 *
 * Fetched when the row opens, not with the search: a search for a common substring can list
 * hundreds of packages, and nobody opens more than a few.
 */
export function PackageDetailPanel({
  name,
  ecosystem,
  environmentId,
  environmentName,
  includeInactive,
  showVersions = false,
}: {
  name: string;
  ecosystem: string;
  environmentId: string;
  environmentName: string;
  includeInactive: boolean;
  /** Adds the per-version table, on the package's own page. */
  showVersions?: boolean;
}) {
  const severities = useShownSeverities();
  const { data, isLoading, error, refetch } = usePackageDetail({
    name,
    ecosystem,
    environment: environmentId,
    includeInactive: includeInactive || undefined,
  });

  const versionSort = useClientSort(
    data?.versions,
    { version: "text", currentProjects: "number", historicalProjects: "number", advisories: "number" } as const,
    { sortBy: "currentProjects" },
    (v, f) =>
      f === "version"
        ? v.version
        : f === "currentProjects"
          ? v.currentProjects
          : f === "historicalProjects"
            ? v.historicalProjects
            : (v.vulnerabilities?.advisories ?? null),
    (v) => v.version ?? "",
  );
  const appSort = useClientSort(
    data?.projects,
    { projectName: "text", usage: "text", versions: "text", lastSeenAt: "date" } as const,
    { sortBy: "usage", sortDir: "asc" },
    (a, f) =>
      f === "projectName"
        ? a.projectName
        : f === "usage"
          ? a.usage
          : f === "versions"
            ? versionsText(a.versions)
            : new Date(a.lastSeenAt),
    (a) => a.projectName.toLowerCase(),
  );

  if (isLoading) return <LoadingBlock label="Loading where it is used" />;
  if (error) return <ErrorBanner error={error} onRetry={() => void refetch()} />;
  if (!data) return null;

  const slug = `${name}-${environmentName}`.replace(/[^A-Za-z0-9._-]+/g, "-");
  const showVulns = data.vulnScanningEnabled;

  return (
    <div className={showVersions ? "grid gap-3 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]" : undefined}>
      {showVersions ? (
      <section className="min-w-0 rounded-md border border-border-base bg-bg-raised">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-base px-3 py-2">
          <h3 className="text-xs font-semibold text-text-base">
            Versions <span className="font-normal text-text-faint">· {data.versions.length}</span>
          </h3>
          <ExportTableButton
            title={`${name} versions`}
            filename={`versions-${slug}`}
            rows={versionSort.rows}
            columns={[
              { header: "Version", value: (v: PackageVersionEntry) => v.version, width: 22 },
              { header: "Projects Using It Now", value: (v) => v.currentProjects, width: 14 },
              { header: "Projects That Moved Off It", value: (v) => v.historicalProjects, width: 14 },
              { header: "Advisories", value: (v) => v.vulnerabilities?.advisories ?? null, width: 12 },
              { header: "Critical", value: (v) => v.vulnerabilities?.critical ?? null, width: 10 },
              { header: "High", value: (v) => v.vulnerabilities?.high ?? null, width: 10 },
            ]}
          />
        </div>
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => versionSort.toggle("version")} sorted={versionSort.stateOf("version")}>
                  Version
                </Th>
                <Th
                  align="right"
                  width="90px"
                  onSort={() => versionSort.toggle("currentProjects")}
                  sorted={versionSort.stateOf("currentProjects")}
                >
                  Now
                </Th>
                <Th
                  align="right"
                  width="100px"
                  onSort={() => versionSort.toggle("historicalProjects")}
                  sorted={versionSort.stateOf("historicalProjects")}
                >
                  Moved Off
                </Th>
                {showVulns ? (
                  <>
                    <Th width="110px" onSort={() => versionSort.toggle("advisories")} sorted={versionSort.stateOf("advisories")}>
                      Advisories
                    </Th>
                    <SeverityHeads severities={severities} full />
                  </>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {versionSort.rows.map((v) => (
                <Tr key={v.version ?? "\u0000"}>
                  <Td className="nums font-mono text-xs">{v.version ?? <span className="text-text-faint">unknown</span>}</Td>
                  <Td align="right" className="nums">
                    {v.currentProjects > 0 ? (
                      <span className="font-medium">{v.currentProjects}</span>
                    ) : (
                      <Badge tone="neutral" title="No project ships this version any more.">
                        removed
                      </Badge>
                    )}
                  </Td>
                  <Td align="right" className="nums text-text-muted">
                    {v.historicalProjects}
                  </Td>
                  {showVulns ? (
                    <>
                      <Td>
                        {v.vulnerabilities ? (
                          <AdvisoryCounts counts={v.vulnerabilities} />
                        ) : v.currentProjects > 0 && !v.assessed ? (
                          <span className="text-xs text-text-faint">not assessed yet</span>
                        ) : (
                          <span className="text-text-faint">-</span>
                        )}
                      </Td>
                      <SeverityCells severities={severities} counts={v.vulnerabilities} />
                    </>
                  ) : null}
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      </section>
      ) : null}

      <section className="min-w-0 rounded-md border border-border-base bg-bg-raised">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-base px-3 py-2">
          <h3 className="text-xs font-semibold text-text-base">
            Projects{" "}
            <span className="font-normal text-text-faint">
              · {data.projects.filter((a) => a.usage === "current").length} now,{" "}
              {data.projects.filter((a) => a.usage === "historical").length} dropped
            </span>
          </h3>
          <ExportTableButton
            title={`${name} projects`}
            filename={`projects-${slug}`}
            rows={appSort.rows}
            columns={APP_EXPORT_COLUMNS}
          />
        </div>
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th
                  onSort={() => appSort.toggle("projectName")}
                  sorted={appSort.stateOf("projectName")}
                >
                  Project
                </Th>
                <Th>Squad</Th>
                <Th>Tribe</Th>
                <Th onSort={() => appSort.toggle("versions")} sorted={appSort.stateOf("versions")}>
                  Version
                </Th>
                {showVulns ? (
                  <>
                    <SeverityHeads severities={severities} full />
                  </>
                ) : null}
                <Th width="170px" onSort={() => appSort.toggle("lastSeenAt")} sorted={appSort.stateOf("lastSeenAt")}>
                  Last Seen In
                </Th>
              </tr>
            </thead>
            <tbody>
              {appSort.rows.map((a) => (
                <Tr key={a.instanceId}>
                  <Td>
                    <Link to={projectHref(a)} className="font-medium text-accent hover:underline">
                      {a.projectName}
                    </Link>
                    {a.projectStatus !== "active" ? (
                      <span className="ml-1.5">
                        <StatusBadge status={a.projectStatus} />
                      </span>
                    ) : null}
                    {a.seenIn === "source" ? (
                      <span className="ml-1.5">
                        <FromSourceBadge />
                      </span>
                    ) : null}
                    {a.usage === "historical" && a.sourceNotChecked ? (
                      <span className="ml-1.5">
                        <SourceSinceNote />
                      </span>
                    ) : a.usage === "historical" ? (
                      <span className="ml-1.5">
                        <Badge tone="neutral" title="An earlier build shipped it; the latest ships no version of it.">
                          dropped
                        </Badge>
                      </span>
                    ) : null}
                    {/* Popup only: squad · tribe under the project's name. */}
                    <span data-detail-subtitle="" hidden>
                      <TeamNames names={a.squads} kind="squad" /> · <TeamNames names={a.tribes} kind="tribe" />
                    </span>
                    {/* Popup only: the advisories, then usage under them; the package and version, then severities, on the right. */}
                    {a.vulnerabilities ? (
                      <span data-detail-part="left" data-detail-label="Advisories" data-detail-columns="" hidden>
                        {a.advisoryList.length > 0 ? (
                          <span className="grid grid-cols-[repeat(auto-fill,minmax(190px,1fr))] items-center gap-x-4 gap-y-1.5">
                            {a.advisoryList.map(advisoryEntry)}
                          </span>
                        ) : (
                          <span className="font-normal text-text-faint">None known</span>
                        )}
                      </span>
                    ) : null}
                    <span data-detail-part="left" data-detail-label="Last Seen In" hidden>
                      <LastSeen scanId={a.lastSeenScanId} buildNumber={a.lastSeenBuildNumber} at={a.lastSeenAt} />
                    </span>
                    <span data-detail-part="right" data-detail-label="Package" hidden>
                      <span className="font-mono">
                        {name} <span className="text-text-muted">{versionsText(a.versions)}</span>
                      </span>
                    </span>
                    {a.vulnerabilities ? (
                      <span data-detail-part="right" data-detail-label="Vulnerabilities" hidden>
                        <PackageVulnerabilities
                          what="Advisories"
                          all={a.vulnerabilities.advisories}
                          counts={a.vulnerabilities}
                          kev={a.vulnerabilities.knownExploited}
                        />
                      </span>
                    ) : null}
                  </Td>
                  <TeamCell names={a.squads} kind="squad" detail="skip" />
                  <TeamCell names={a.tribes} kind="tribe" detail="skip" />
                  <Td className="nums font-mono text-xs text-text-muted" detail="skip">
                    {/* One per line and unbroken: a distro version wraps at its hyphens into nonsense. */}
                    {a.versions.map((v) => (
                      <span key={v ?? "\u0000"} className="block whitespace-nowrap">
                        {v ?? "unknown"}
                      </span>
                    ))}
                  </Td>
                  {showVulns ? <SeverityCells severities={severities} counts={a.vulnerabilities} detail="skip" /> : null}
                  <Td detail="skip">
                    <LastSeen scanId={a.lastSeenScanId} buildNumber={a.lastSeenBuildNumber} at={a.lastSeenAt} />
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      </section>
    </div>
  );
}
