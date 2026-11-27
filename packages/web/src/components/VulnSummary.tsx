import { ExportTableButton, exportList } from "./ExportTable.tsx";
import { Link } from "react-router";
import {
  bucketize,
  dashboardSeverityBuckets,
  SEVERITY_BUCKET_LABELS,
  totalOf,
  type DashboardSeverityBucket,
  type SeverityCounts,
  type VulnerabilityReport,
  type VulnerableApplicationSide,
  type VulnScopeTotals,
} from "@sbom/shared";
import { SEVERITY_ORDER } from "@sbom/shared";
import { formatNumber, formatRelative } from "../lib/format.ts";
import { useAdvisorySearch } from "../lib/queries.ts";
import { useClientSort } from "../lib/useSort.ts";
import { usePaged } from "../lib/usePaged.ts";
import {
  AdvisoryApplicationsCell,
  AdvisoryPackagesCell,
  ApplicationsCell,
} from "./ExpandableCounts.tsx";
import { SeverityBar, SeverityBadge } from "./Severity.tsx";
import {
  Badge,
  Card,
  CardHeader,
  EmptyState,
  LoadingBlock,
  Mono,
  PageNumbers,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
  NAME_COLUMN_MIN_WIDTH,
} from "./ui.tsx";

/**
 * Vulnerability summary blocks shared by the overview page and the analytics page.
 *
 * Shared because they are the same figures, and a headline count that differed between the
 * two would make both suspect. The analytics page adds the period selector and the PDF
 * around them; the overview shows them as a compact strip.
 */

/** Only the four named severities link anywhere - `other` is two severities at once. */
const BUCKET_SEVERITY_PARAM: Record<DashboardSeverityBucket, string | null> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  other: null,
};

/** The colour of each severity, the same in the bar and in the square beside its label. */
const BUCKET_SWATCH: Record<DashboardSeverityBucket, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  other: "bg-sev-other",
};

/**
 * One half of the split, with its own severity breakdown.
 *
 * The two halves are the headline figures and the combined total above them is deliberately
 * smaller. Both are here because a combined total is what gets asked for and what gets
 * quoted - but measured on a realistic container SBOM, base-image packages were 2,817 of
 * 2,845 findings, so a single number is mostly a statement about base-image age. Giving the
 * split the visual weight is what keeps the quotable number from being the misleading one.
 */
function ScopePanel({
  label,
  hint,
  totals,
  scopeParam,
  scale,
  excluded,
}: {
  label: string;
  hint: string;
  totals: VulnScopeTotals | null;
  scopeParam: "app" | "os";
  /** Shared scale so the two bars are comparable rather than each filling its own width. */
  scale: number;
  excluded: boolean;
}) {
  /*
   * Excluded by the filter is not the same as counted and found nothing, so it never
   * renders as 0 - the same rule that makes the whole report null rather than zero-filled
   * when scanning is off, applied one level down.
   */
  if (totals === null) {
    return (
      <div className="rounded-lg border border-dashed border-border-base bg-bg-subtle px-4 py-3">
        <p className="text-xs font-medium text-text-muted">{label}</p>
        <p className="mt-1 text-sm text-text-faint">
          {excluded ? "Excluded by the current filter" : "Not counted"}
        </p>
        <p className="mt-0.5 text-[11px] text-text-faint">
          Nothing here was counted, so this is not a statement that there are none.
        </p>
      </div>
    );
  }

  const sum = totalOf(totals.counts);
  const buckets = bucketize(totals.counts);

  return (
    <div className="rounded-lg border border-border-base bg-bg-raised px-4 py-3">
      <div className="flex items-baseline justify-between gap-2">
        <Link
          to={`/vulnerabilities?scope=${scopeParam}`}
          className="text-xs font-medium text-text-muted hover:text-accent hover:underline"
        >
          {label}
        </Link>
        <p className="nums text-2xl font-semibold text-text-base">{formatNumber(sum)}</p>
      </div>

      <SeverityBar counts={totals.counts} total={scale} className="mt-2" />

      <div className="mt-2.5 grid grid-cols-5 gap-1">
        {dashboardSeverityBuckets.map((bucket) => {
          const severity = BUCKET_SEVERITY_PARAM[bucket];
          const body = (
            <>
              <span className="flex items-center gap-1.5 text-[10px] font-medium tracking-wide text-text-faint uppercase">
                <span aria-hidden="true" className={`inline-block size-2 shrink-0 rounded-[2px] ${BUCKET_SWATCH[bucket]}`} />
                {SEVERITY_BUCKET_LABELS[bucket]}
              </span>
              <span className="nums block text-sm font-semibold text-text-base">
                {formatNumber(buckets[bucket])}
              </span>
            </>
          );
          return severity === null ? (
            <span
              key={bucket}
              className="block rounded px-1 py-0.5"
              title="Negligible, plus advisories no upstream feed has rated. Unrated is a real answer, not a gap."
            >
              {body}
            </span>
          ) : (
            <Link
              key={bucket}
              to={`/vulnerabilities?scope=${scopeParam}&severity=${severity}`}
              className="block rounded px-1 py-0.5 transition-colors hover:bg-bg-subtle"
            >
              {body}
            </Link>
          );
        })}
      </div>

      <p className="mt-2.5 text-xs text-text-muted">
        {formatNumber(totals.fixable)} with a fix available
        {totals.knownExploited > 0 ? (
          <>
            {" · "}
            <span className="font-medium text-danger">
              {formatNumber(totals.knownExploited)} used in real attacks
            </span>
          </>
        ) : null}
      </p>
      <p className="mt-0.5 text-[11px] text-text-faint">
        across {formatNumber(totals.affectedPackages)} package
        {totals.affectedPackages === 1 ? "" : "s"} · {hint}
      </p>
    </div>
  );
}

/**
 * The totals block: one combined figure, then the split that explains it.
 *
 * Replaces the older tile strip. Tiles could only carry one number each, which meant the
 * severity split had to live in a separate card further down the page - and a reader who
 * saw "38 critical" in a tile had no way to tell whether that was the estate's dependency
 * problem or its base image without scrolling.
 */
export function VulnBreakdownBlock({ report }: { report: VulnerabilityReport }) {
  const appTotal = report.app === null ? null : totalOf(report.app.counts);
  const osTotal = report.baseImage === null ? null : totalOf(report.baseImage.counts);
  const grandTotal = (appTotal ?? 0) + (osTotal ?? 0);
  const scale = Math.max(appTotal ?? 0, osTotal ?? 0, 1);

  return (
    <>
      <div className="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <p className="text-sm text-text-muted">
          <span className="nums text-lg font-semibold text-text-base">{formatNumber(grandTotal)}</span>{" "}
          {grandTotal === 1 ? "vulnerability finding" : "vulnerability findings"} in total
        </p>
        {report.dbBuiltAt ? (
          <span className="text-xs text-text-faint">
            database built {formatRelative(report.dbBuiltAt)}
          </span>
        ) : null}
        <span className="text-xs text-text-faint">
          {formatNumber(report.applicationsAffected)} application
          {report.applicationsAffected === 1 ? "" : "s"} affected
        </span>
        {report.applicationsPending > 0 ? (
          // A partially-swept estate's totals are a floor, and saying so stops someone
          // reading a catch-up in progress as an improvement.
          <Badge tone="info" title="A sweep is still running, so these counts may rise.">
            {formatNumber(report.applicationsPending)} not matched yet
          </Badge>
        ) : null}
      </div>

      <div className="grid gap-3 lg:grid-cols-2">
        <ScopePanel
          label="Your libraries"
          hint="fixed by changing a version"
          totals={report.app}
          scopeParam="app"
          scale={scale}
          excluded={report.filter.scope === "os"}
        />
        <ScopePanel
          label="Base image and runtimes"
          hint="fixed by rebuilding on a newer image"
          totals={report.baseImage}
          scopeParam="os"
          scale={scale}
          excluded={report.filter.scope === "app"}
        />
      </div>

      {report.unfiltered ? <UnfilteredReference unfiltered={report.unfiltered} /> : null}
    </>
  );
}

/**
 * What the figures above were narrowed from.
 *
 * Small and out of the way, but present whenever a filter is active. Without it a filtered
 * dashboard gives no sense of scale - "12 critical" could be all of them or a twentieth,
 * and those call for different reactions.
 */
function UnfilteredReference({
  unfiltered,
}: {
  unfiltered: { app: SeverityCounts; baseImage: SeverityCounts };
}) {
  const rows: Array<[string, SeverityCounts]> = [
    ["Your libraries", unfiltered.app],
    ["Base image and runtimes", unfiltered.baseImage],
  ];
  return (
    <div className="mt-3 rounded-lg border border-border-base bg-bg-subtle px-3 py-2">
      <p className="text-[11px] font-medium tracking-wide text-text-faint uppercase">
        Unfiltered, for reference
      </p>
      <div className="mt-1 flex flex-wrap gap-x-6 gap-y-1">
        {rows.map(([label, counts]) => (
          <p key={label} className="text-xs text-text-muted">
            {label}{" "}
            <span className="nums font-semibold text-text-base">{formatNumber(totalOf(counts))}</span>
            <span className="text-text-faint">
              {" ("}
              {dashboardSeverityBuckets
                .map((bucket) => `${SEVERITY_BUCKET_LABELS[bucket]} ${bucketize(counts)[bucket]}`)
                .join(" · ")}
              {")"}
            </span>
          </p>
        ))}
      </div>
    </div>
  );
}

/**
 * The advisories reaching the most applications.
 *
 * Fetches its own slice rather than taking it from the report prop, because it asks a
 * different question from the cards around it: those rank applications and packages, this
 * ranks the advisories themselves. It is the estate advisory table from the vulnerabilities
 * tab, held to its widest-reaching ten.
 *
 * Scoped to application dependencies in a current build. Unscoped, the list would be base-image
 * OS packages to the last row -- measured on a realistic container SBOM, 2,817 of 2,845 findings
 * came from the base image -- and a "top advisories" card that never shows a dependency anyone
 * chose is a card nobody can act on.
 */
export function TopAdvisoriesCard() {
  const query = useAdvisorySearch({
    page: 1,
    pageSize: 10,
    // Blast radius first: this surface answers "where are we most exposed", which is the
    // question a glance is for. The full table on the vulnerabilities tab stays
    // severity-first, because triage reads in a different order.
    sortBy: "applications",
    sortDir: "desc",
    scope: "app",
    currentOnly: "true",
  });
  const rows = query.data?.items ?? [];
  /* Same capped-ranking caveat as the cards above -- see the note there. */
  const capNote =
    rows.length > 0
      ? ` Sorting reorders these ${rows.length} rows; it does not rank every advisory.`
      : "";
  const sort = useClientSort(
    rows,
    { severity: "number", advisory: "text", packages: "number", applications: "number" } as const,
    { sortBy: "applications" },
    (row, field) =>
      field === "severity"
        ? // Ranked, not alphabetical: "critical" must not sort between "high" and "low".
          SEVERITY_ORDER[row.severity]
        : field === "advisory"
          ? row.vulnerabilityId
          : field === "packages"
            ? row.affectedPackages
            : row.currentApplications,
    (row) => row.vulnerabilityId,
  );

  return (
    <Card>
      <CardHeader
        title={`Vulnerabilities${rows.length > 0 ? ` · top ${rows.length}` : ""}`}
        subtitle={`Advisories against application dependencies in some current build, by how many applications they reach. Expand a package count to see the versions behind it.${capNote}`}
        actions={
          <ExportTableButton
            title="Top vulnerabilities"
            filename="top-vulnerabilities"
            rows={sort.rows}
            columns={[
              { header: "Severity", value: (a) => a.severity, width: 10 },
              { header: "Advisory", value: (a) => a.vulnerabilityId, width: 22 },
              { header: "Aliases", value: (a) => exportList(a.aliases), width: 22 },
              { header: "Used in real attacks", value: (a) => (a.knownExploited ? "yes" : "no"), width: 14 },
              { header: "Packages", value: (a) => a.affectedPackages, width: 10 },
              { header: "Package versions", value: (a) => exportList(a.affectedPackageList), width: 40 },
              { header: "Applications", value: (a) => a.currentApplications, width: 12 },
              { header: "Application names", value: (a) => exportList(a.currentApplicationList), width: 40 },
            ]}
          />
        }
      />
      {query.isLoading ? (
        <LoadingBlock />
      ) : rows.length === 0 ? (
        <EmptyState
          title="No advisory affects an application dependency"
          hint="Base-image findings are reported separately."
        />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th
                  onSort={() => sort.toggle("severity")}
                  sorted={sort.stateOf("severity")}
                  width="105px"
                >
                  Severity
                </Th>
                <Th
                  onSort={() => sort.toggle("advisory")}
                  sorted={sort.stateOf("advisory")}
                  width="190px"
                >
                  Advisory
                </Th>
                <Th
                  onSort={() => sort.toggle("packages")}
                  sorted={sort.stateOf("packages")}
                  align="right"
                  width="100px"
                >
                  Packages
                </Th>
                <Th
                  onSort={() => sort.toggle("applications")}
                  sorted={sort.stateOf("applications")}
                  align="right"
                  width="90px"
                >
                  Apps
                </Th>
              </tr>
            </thead>
            <tbody>
              {sort.rows.map((advisory) => (
                <Tr key={advisory.vulnerabilityId}>
                  <Td>
                    <SeverityBadge severity={advisory.severity} />
                  </Td>
                  <Td>
                    <Link
                      to={`/vulnerabilities/${encodeURIComponent(advisory.vulnerabilityId)}`}
                      className="font-mono text-xs text-accent hover:underline"
                    >
                      {advisory.vulnerabilityId}
                    </Link>
                    {advisory.knownExploited ? (
                      <Badge tone="danger" title="On CISA's Known Exploited Vulnerabilities list.">
                        used in attacks
                      </Badge>
                    ) : null}
                  </Td>
                  <AdvisoryPackagesCell advisory={advisory} />
                  <AdvisoryApplicationsCell advisory={advisory} />
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
    </Card>
  );
}

/** The worst applications by findings, sortable within that ranked set. */
export function TopVulnerableApplicationsCard({ report }: { report: VulnerabilityReport }) {
  const rows = report.topVulnerableApplications;
  const rankedByRuntime = rows[0]?.rankedBy === "os";
  // The server's order, kept as the tiebreak so equal values stay in its ranking.
  const rank = new Map(rows.map((row, i) => [row.applicationId, i]));
  const sort = useClientSort(
    rows,
    VULNERABLE_APP_COLUMNS,
    { sortBy: rankedByRuntime ? "imageCriticalHigh" : "appCriticalHigh" },
    (row, field) => {
      switch (field) {
        case "application":
          return row.name;
        case "appPackages":
          return row.app?.vulnerablePackages ?? null;
        case "appCriticalHigh":
          return row.app?.criticalHigh ?? null;
        case "appExploited":
          return row.app?.exploited ?? null;
        case "imagePackages":
          return row.runtimeImage?.vulnerablePackages ?? null;
        case "imageCriticalHigh":
          return row.runtimeImage?.criticalHigh ?? null;
        default:
          return row.runtimeImage?.exploited ?? null;
      }
    },
    (row) => rank.get(row.applicationId) ?? 0,
  );
  const paged = usePaged(sort.rows, 10);

  const groupHead =
    "border-b border-l border-border-base bg-bg-subtle px-3 pt-2 pb-1 text-center text-[11px] font-semibold tracking-wide text-text-base uppercase";
  const side = (prefix: "app" | "image") => {
    const packages = `${prefix}Packages` as const;
    const criticalHigh = `${prefix}CriticalHigh` as const;
    const exploited = `${prefix}Exploited` as const;
    return (
      <>
        <Th align="right" className="border-l" onSort={() => sort.toggle(packages)} sorted={sort.stateOf(packages)}>
          Packages
        </Th>
        <Th align="right" onSort={() => sort.toggle(criticalHigh)} sorted={sort.stateOf(criticalHigh)}>
          Crit + high
        </Th>
        <Th align="right" onSort={() => sort.toggle(exploited)} sorted={sort.stateOf(exploited)}>
          Exploited
        </Th>
      </>
    );
  };

  return (
    <Card>
      <CardHeader
        title={`Vulnerable applications${rows.length > 0 ? ` · ${rows.length}` : ""}`}
        subtitle={
          rankedByRuntime
            ? "Every application with a finding, ranked by critical + high in its runtime image, because the filter excluded application dependencies."
            : "Every application with a finding, ranked by critical + high in its own packages, then in its runtime image."
        }
        actions={
          <ExportTableButton
            title="Vulnerable applications"
            filename="vulnerable-applications"
            rows={sort.rows}
            columns={[
              { header: "Application", value: (r) => r.name, width: 36 },
              { header: "App: vulnerable packages", value: (r) => r.app?.vulnerablePackages ?? null, width: 14 },
              { header: "App: packages", value: (r) => r.app?.packages ?? null, width: 12 },
              { header: "App: critical + high", value: (r) => r.app?.criticalHigh ?? null, width: 14 },
              { header: "App: findings", value: (r) => r.app?.findings ?? null, width: 12 },
              { header: "App: exploited", value: (r) => r.app?.exploited ?? null, width: 12 },
              { header: "Runtime image: vulnerable packages", value: (r) => r.runtimeImage?.vulnerablePackages ?? null, width: 16 },
              { header: "Runtime image: packages", value: (r) => r.runtimeImage?.packages ?? null, width: 14 },
              { header: "Runtime image: critical + high", value: (r) => r.runtimeImage?.criticalHigh ?? null, width: 16 },
              { header: "Runtime image: findings", value: (r) => r.runtimeImage?.findings ?? null, width: 14 },
              { header: "Runtime image: exploited", value: (r) => r.runtimeImage?.exploited ?? null, width: 14 },
            ]}
          />
        }
      />
      {rows.length === 0 ? (
        <EmptyState
          title={
            report.applicationsScanned === 0
              ? "Nothing matched yet"
              : report.filter.active
                ? "No application has a finding matching this filter"
                : "No application has a known vulnerability"
          }
        />
      ) : (
        <>
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <th colSpan={2} className="border-b border-border-base bg-bg-subtle" />
                  <th colSpan={3} className={groupHead} title="The application's own dependencies">
                    App
                  </th>
                  <th colSpan={3} className={groupHead} title="The runtime (base) image the application is built on">
                    Runtime image
                  </th>
                </tr>
                <tr>
                  <Th width="48px">#</Th>
                  <Th minWidth="200px" onSort={() => sort.toggle("application")} sorted={sort.stateOf("application")}>
                    Application
                  </Th>
                  {side("app")}
                  {side("image")}
                </tr>
              </thead>
              <tbody>
                {paged.pageRows.map((row, i) => (
                  <Tr key={row.applicationId}>
                    <Td className="nums text-xs text-text-faint">{paged.offset + i + 1}</Td>
                    <Td>
                      <Link
                        to={`/applications/${row.applicationId}?tab=vulnerabilities`}
                        className="font-medium text-accent hover:underline"
                      >
                        {row.name}
                      </Link>
                    </Td>
                    <SideCells side={row.app} />
                    <SideCells side={row.runtimeImage} />
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
          <PageNumbers
            page={paged.page}
            pageSize={paged.pageSize}
            total={paged.total}
            onPageChange={paged.setPage}
            label="Vulnerable applications pages"
          />
        </>
      )}
    </Card>
  );
}

const VULNERABLE_APP_COLUMNS = {
  application: "text",
  appPackages: "number",
  appCriticalHigh: "number",
  appExploited: "number",
  imagePackages: "number",
  imageCriticalHigh: "number",
  imageExploited: "number",
} as const;

function OfTotal({ value, total, title }: { value: number; total: number; title: string }) {
  return (
    <span className="nums whitespace-nowrap" title={title}>
      <span className="font-medium text-text-base">{formatNumber(value)}</span>
      <span className="text-text-faint"> of {formatNumber(total)}</span>
    </span>
  );
}

/** Packages, critical + high and exploited for one half; the first cell rules the group off. */
function SideCells({ side }: { side: VulnerableApplicationSide | null }) {
  if (side === null) {
    return (
      <>
        <Td align="right" className="border-l text-text-faint" title="Excluded by the current filter">
          –
        </Td>
        <Td align="right" className="text-text-faint">
          –
        </Td>
        <Td align="right" className="text-text-faint">
          –
        </Td>
      </>
    );
  }
  return (
    <>
      <Td align="right" className="border-l">
        <OfTotal value={side.vulnerablePackages} total={side.packages} title="Packages with a finding, of all packages" />
      </Td>
      <Td align="right">
        <OfTotal value={side.criticalHigh} total={side.findings} title="Critical + high, of all findings" />
      </Td>
      <Td align="right" className={`nums ${side.exploited > 0 ? "font-semibold text-danger" : "text-text-faint"}`}>
        {formatNumber(side.exploited)}
      </Td>
    </>
  );
}

/** The worst packages in current use by advisory count, sortable within that ranked set. */
export function TopVulnerablePackagesCard({ report }: { report: VulnerabilityReport }) {
  const rows = report.topVulnerablePackages;
  const baseImageList = rows[0]?.baseImage === true;
  /* Same capped-ranking caveat as the applications card above. */
  const capNote =
    rows.length > 0
      ? ` Sorting reorders these ${rows.length} rows; it does not rank every package in use.`
      : "";
  const sort = useClientSort(
    rows,
    {
      package: "text",
      version: "text",
      findings: "number",
      critical: "number",
      applications: "number",
      fixedIn: "text",
    } as const,
    // Advisory count descending - the order the server ranked by.
    { sortBy: "findings" },
    (row, field) =>
      field === "package"
        ? row.name
        : field === "version"
          ? row.version
          : field === "findings"
            ? row.findings
            : field === "critical"
              ? row.critical
              : field === "applications"
                ? row.applications
                : // Undefined when there is no published fix, which sorts last in both
                  // directions - so this column answers "what can we actually fix" rather
                  // than burying the fixable rows among the ones with nowhere to go.
                  row.fixVersions[0],
    (row) => row.componentId,
  );

  return (
    <Card>
      <CardHeader
        title={`Vulnerable Packages${rows.length > 0 ? ` · top ${rows.length}` : ""}`}
        subtitle={`${
          baseImageList
            ? "Base-image packages present in some current build"
            : "Application dependencies present in some current build"
        }, by number of distinct advisories against that exact version. The application count is the blast radius of fixing it.${capNote}`}
        actions={
          <ExportTableButton
            title="Vulnerable packages"
            filename="vulnerable-packages"
            rows={sort.rows}
            columns={[
              { header: "Package", value: (r) => r.name, width: 32 },
              { header: "Version", value: (r) => r.version, width: 16 },
              { header: "Advisories", value: (r) => r.findings, width: 11 },
              { header: "Critical", value: (r) => r.critical, width: 10 },
              { header: "Used in real attacks", value: (r) => r.knownExploited, width: 14 },
              { header: "Applications", value: (r) => r.applications, width: 12 },
              { header: "Application names", value: (r) => exportList(r.applicationList), width: 40 },
              { header: "Fixed in", value: (r) => exportList(r.fixVersions), width: 20 },
            ]}
          />
        }
      />
      {rows.length === 0 ? (
        <EmptyState
          title={
            report.filter.active
              ? "No package in current use has a finding matching this filter"
              : "No package in current use has a known vulnerability"
          }
        />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("package")} sorted={sort.stateOf("package")}>
                  Package
                </Th>
                <Th onSort={() => sort.toggle("version")} sorted={sort.stateOf("version")} width="150px">
                  Version
                </Th>
                <Th
                  onSort={() => sort.toggle("findings")}
                  sorted={sort.stateOf("findings")}
                  align="right"
                  width="100px"
                >
                  Advisories
                </Th>
                <Th
                  onSort={() => sort.toggle("critical")}
                  sorted={sort.stateOf("critical")}
                  align="right"
                  width="70px"
                >
                  Crit
                </Th>
                <Th
                  onSort={() => sort.toggle("applications")}
                  sorted={sort.stateOf("applications")}
                  align="right"
                  width="80px"
                >
                  Apps
                </Th>
                <Th onSort={() => sort.toggle("fixedIn")} sorted={sort.stateOf("fixedIn")} width="150px">
                  Fixed in
                </Th>
              </tr>
            </thead>
            <tbody>
              {sort.rows.map((row) => (
                <Tr key={row.componentId}>
                  <Td>
                    <Link
                      to={`/search?name=${encodeURIComponent(row.name)}&match=exact`}
                      className="font-medium text-accent hover:underline"
                    >
                      {row.name}
                    </Link>
                    {row.knownExploited > 0 ? (
                      <Badge tone="danger" title="Has an advisory on CISA's known-exploited list.">
                        used in attacks
                      </Badge>
                    ) : null}
                  </Td>
                  <Td>
                    <Mono>{row.version ?? "unknown"}</Mono>
                  </Td>
                  <Td align="right" className="nums font-medium text-text-base">
                    {formatNumber(row.findings)}
                  </Td>
                  <Td
                    align="right"
                    className={`nums ${row.critical > 0 ? "text-danger" : "text-text-muted"}`}
                  >
                    {formatNumber(row.critical)}
                  </Td>
                  <ApplicationsCell
                    count={row.applications}
                    names={row.applicationList}
                    what="ship this package version"
                  />
                  <Td>
                    {row.fixVersions.length > 0 ? (
                      <Mono title={row.fixVersions.join(", ")}>{row.fixVersions[0]}</Mono>
                    ) : (
                      <span className="text-xs text-text-faint">
                        {row.fixAvailable ? "yes" : "no fix"}
                      </span>
                    )}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
    </Card>
  );
}

/**
 * Base-image exposure, grouped by distribution.
 *
 * Grouped by image rather than by application because that is the unit of work: twelve
 * services on one old base image are a single upgrade, not twelve tasks.
 *
 * Renders nothing when the filter excluded base-image packages. An empty table would read
 * as "no base image has a vulnerability", which is a far stronger claim than "we did not
 * look" - the section is dropped and the filter banner explains why.
 */
export function BaseImageExposureCard({ report }: { report: VulnerabilityReport }) {
  const rows = report.baseImageExposure;
  if (rows === null) return null;

  return (
    <Card>
      <CardHeader
        title="Base image exposure"
        subtitle="Findings from distribution packages and language runtimes. Usually the largest number here, and usually fixed by rebuilding on a newer image rather than by changing any dependency."
        actions={
          <ExportTableButton
            title="Base image exposure"
            filename="base-image-exposure"
            rows={rows}
            columns={[
              { header: "Base image", value: (r) => [r.osName ?? "unknown", r.osVersion].filter(Boolean).join(" "), width: 28 },
              { header: "Applications", value: (r) => r.applications, width: 12 },
              { header: "Vulnerabilities", value: (r) => r.findings, width: 10 },
              { header: "Critical", value: (r) => r.critical, width: 10 },
              { header: "High", value: (r) => r.high, width: 10 },
            ]}
          />
        }
      />
      {rows.length === 0 ? (
        <EmptyState
          title={
            report.filter.active
              ? "No base-image package has a finding matching this filter"
              : "No base-image package has a known vulnerability"
          }
        />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th>Base image</Th>
                <Th align="right" width="120px">
                  Applications
                </Th>
                <Th align="right" width="110px">
                  Findings
                </Th>
                <Th align="right" width="90px">
                  Crit
                </Th>
                <Th align="right" width="90px">
                  High
                </Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <Tr key={`${row.osName ?? "unknown"}-${row.osVersion ?? ""}`}>
                  <Td>
                    <Link
                      to={`/applications?os=${encodeURIComponent(row.osName ?? "")}${
                        row.osVersion ? `&osVersion=${encodeURIComponent(row.osVersion)}` : ""
                      }`}
                      className="font-medium text-accent hover:underline"
                    >
                      {[row.osName ?? "unknown", row.osVersion].filter(Boolean).join(" ")}
                    </Link>
                  </Td>
                  <Td align="right" className="nums text-text-muted">
                    {formatNumber(row.applications)}
                  </Td>
                  <Td align="right" className="nums text-text-base">
                    {formatNumber(row.findings)}
                  </Td>
                  <Td
                    align="right"
                    className={`nums ${row.critical > 0 ? "text-danger" : "text-text-muted"}`}
                  >
                    {formatNumber(row.critical)}
                  </Td>
                  <Td align="right" className="nums text-text-muted">
                    {formatNumber(row.high)}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
    </Card>
  );
}
