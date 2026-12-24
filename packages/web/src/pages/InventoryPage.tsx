import { projectHref } from "../lib/projectPaths.ts";
import { api, toQueryString } from "../lib/api.ts";
import { PageNumbers, usePage } from "../lib/usePage.tsx";
import { Link } from "react-router";
import type {
  EcosystemBreakdownEntry,
  FragmentationEntry,
  InventoryOsEntry,
  InventoryPackageEntry,
  InventoryReport,
  InventoryRuntimeEntry,
  TopProjectEntry,
} from "@sbom/shared";
import { ProjectsCell } from "../components/ExpandableCounts.tsx";
import { ExportTableButton, exportDate, exportList, FullListsProvider, type ExportColumn } from "../components/ExportTable.tsx";
import { osLabel, runtimeLabel } from "../components/Platform.tsx";
import { KevBadge, ScanningDisabledNotice, SeverityCells, SeverityHeads, useShownSeverities } from "../components/Severity.tsx";
import { ShareBar, StatTile } from "../components/StatTile.tsx";
import { EnvironmentMultiPicker } from "../components/EnvironmentMultiPicker.tsx";
import {
  readTeamFilterParams,
  TEAM_FILTER_URL_DEFAULTS,
  TeamFilterBanner,
  TeamFilterBar,
  teamFilterQuery,
} from "../components/TeamFilter.tsx";
import { useAuth } from "../auth/AuthProvider.tsx";
import { useEnvironment, useOnEnvironmentSwitch } from "../environments/EnvironmentProvider.tsx";
import { formatDateTime, formatNumber } from "../lib/format.ts";
import { useInventoryReport } from "../lib/queries.ts";
import { useClientSort } from "../lib/useSort.ts";
import { useUrlState } from "../lib/useUrlState.ts";
import {
    Card,
  CardHeader,
  EcosystemBadge,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Mono,
  PageHeader,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "../components/ui.tsx";
import { PackageVulnerabilities } from "../components/VulnerabilitySides.tsx";
import { CoverageNote } from "../components/SourcePackages.tsx";

/**
 * What the estate is made of.
 *
 * Which packages, distributions and runtimes are in use, and what is known against them -
 * always over what the reader can see, in the selected environment, optionally narrowed to some
 * squads, tribes or groups. The progress questions (what got fixed, who needs attention) are
 * Analytics; this page is the state of things as they stand.
 */

const urlSpec = {
  /** `envs`: ticked environment ids, comma-separated. Empty: the one selected in the header. */
  defaults: { envs: "", ...TEAM_FILTER_URL_DEFAULTS },
  parse: (params: URLSearchParams) => ({ envs: params.get("envs") ?? "", ...readTeamFilterParams(params) }),
};

const searchHref = (name: string, ecosystem: string) =>
  `/search?name=${encodeURIComponent(name)}&match=exact&ecosystem=${encodeURIComponent(ecosystem)}`;

export function InventoryPage() {
  const { state, setState } = useUrlState(urlSpec);
  const { envs, ...filter } = state;
  const { isAdmin } = useAuth();
  const { environments, current } = useEnvironment();
  // Switching the header's environment brings the page back to it.
  useOnEnvironmentSwitch(() => setState({ envs: "" }));
  // Ticked environments, in stage order; none ticked in the address means the header's selection.
  const ticked = envs ? environments.filter((e) => envs.split(",").includes(e.id)).map((e) => e.id) : [];
  const selected = ticked.length > 0 ? ticked : [current.id];
  // The rankings page 20 rows at a time, so the page asks for far more than one screen.
  const reportParams = { ...teamFilterQuery(filter), environments: selected, limit: 500 };
  const query = useInventoryReport(reportParams);

  return (
    <FullListsProvider fetchFull={() => api.getFull(`/inventory/report${toQueryString(reportParams)}`)}>
    <>
      <PageHeader
        title="Inventory"
        subtitle={
          query.data ? (
            <>
              What {query.data.environmentName} is made of: the packages, runtime images and language runtimes in each
              project's current build, and what is known against them. Built {formatDateTime(query.data.generatedAt)}
              {query.isFetching ? <span className="ml-2 text-text-faint">updating…</span> : null}
            </>
          ) : (
            "What the estate is made of, and what is known against it."
          )
        }
      />

      {/* Which environments the whole page covers: its own row, apart from the filters that narrow it. */}
      {environments.length >= 2 ? (
        <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="w-[100px] text-sm font-medium text-text-base">Environments</span>
          <EnvironmentMultiPicker
            environments={environments}
            selected={selected}
            onChange={(ids) => setState({ envs: ids.join(",") })}
          />
          <span className="text-xs text-text-faint">A project counts once, however many of the selected environments run it.</span>
        </div>
      ) : null}

      <Card className="mb-4">
        <div className="flex flex-col gap-3 p-3">
          <TeamFilterBar filter={filter} onChange={(next) => setState(next)} />
        </div>
      </Card>

      {query.isLoading ? (
        <LoadingBlock label="Building inventory" />
      ) : query.error ? (
        <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />
      ) : query.data ? (
        <InventoryBody report={query.data} isAdmin={isAdmin} />
      ) : null}
    </>
    </FullListsProvider>
  );
}

function InventoryBody({ report, isAdmin }: { report: InventoryReport; isAdmin: boolean }) {
  const { totals } = report;
  return (
    <>
      <TeamFilterBanner label={report.filterLabel} />
      <CoverageNote coverage={report.sourceCoverage} className="mb-3" />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Projects" value={totals.projects} hint="With a current build" to="/projects" />
        <StatTile label="Packages In Use" value={totals.packages} hint="Application dependencies, by name" />
        <StatTile label="Runtime Images" value={totals.operatingSystems} hint="Distribution and version pairs" />
        <StatTile
          label="Runtimes"
          value={totals.runtimes}
          hint={
            totals.unknownPlatform > 0
              ? `${formatNumber(totals.unknownPlatform)} project${totals.unknownPlatform === 1 ? "" : "s"} with no platform detected`
              : "Runtime and version pairs"
          }
        />
      </div>

      {!report.vulnScanningEnabled ? (
        <div className="mt-4">
          <ScanningDisabledNotice what="Vulnerability columns" isAdmin={isAdmin} />
        </div>
      ) : null}

      {/* Side by side on wide screens: what is used most, and what is most at risk. */}
      <div
        className={`mt-4 grid grid-cols-[minmax(0,1fr)] items-start gap-4 ${report.vulnScanningEnabled ? "xl:grid-cols-2" : ""}`}
      >
        <PackagesCard
          variant="usage"
          title="Most used packages"
          subtitle="Application dependencies in the most projects' current builds - the blast radius if one turns out to be a problem. Runtime-image packages are counted under runtime images below."
          filename="most-used-packages"
          rows={report.mostUsedPackages}
          initialSort="projects"
          empty="No application dependencies in current builds."
        />
        {report.vulnScanningEnabled ? (
          <PackagesCard
            variant="risk"
            title="Most vulnerable packages"
            subtitle="Application dependencies with the most critical, then high, advisories against the versions in current builds. Distinct advisories, accepted risks left out - one upgrade here usually clears several projects."
            filename="most-vulnerable-packages"
            rows={report.mostVulnerablePackages}
            initialSort="critical"
            empty="No advisories against any application dependency in current builds."
          />
        ) : null}
      </div>

      <div className="mt-4">
        <OperatingSystemsCard rows={report.operatingSystems} showVulns={report.vulnScanningEnabled} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <RuntimesCard rows={report.runtimes} />
        <EcosystemCard rows={report.ecosystems} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <FragmentationCard rows={report.fragmentation} />
        <LargestProjectsCard rows={report.largestProjects} />
      </div>
    </>
  );
}

/** Size, not risk: a big image costs more to review and patch, but is not automatically worse. */
function LargestProjectsCard({ rows }: { rows: TopProjectEntry[] }) {
  // Reduced over every row, not read off the first: the headers are sortable.
  const sort = useClientSort(
    rows,
    { project: "text", platform: "text", packages: "number" } as const,
    { sortBy: "packages" },
    (r, f) => (f === "project" ? r.name : f === "platform" ? r.platform : r.packages),
    (r) => r.instanceId,
  );
  const paged = usePage(sort.rows);
  return (
    <Card>
      <CardHeader
        title="Largest Projects"
        subtitle="Most packages in the current build. A size ranking, not a risk ranking - a big image costs more to review and patch, but is not automatically in worse shape."
        actions={
          <ExportTableButton
            title="Largest projects"
            filename="largest-projects"
            rows={sort.rows}
            columns={[
              { header: "Project", value: (p) => p.name, width: 36 },
              { header: "Runs On", value: (p) => p.platform, width: 32 },
              { header: "Packages", value: (p) => p.packages, width: 10 },
              { header: "Build Received", value: (p) => exportDate(p.scanAt), width: 18 },
            ]}
          />
        }
      />
      {rows.length === 0 ? (
        <EmptyState title="No builds yet" hint="Projects appear here once they report an SBOM." />
      ) : (
        <>
<TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("project")} sorted={sort.stateOf("project")}>
                  Project
                </Th>
                <Th onSort={() => sort.toggle("platform")} sorted={sort.stateOf("platform")}>
                  Runs On
                </Th>
                <Th onSort={() => sort.toggle("packages")} sorted={sort.stateOf("packages")} align="right">
                  <span title="Packages" className="normal-case">PKGs</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {paged.rows.map((p) => (
                <Tr key={p.instanceId}>
                  <Td>
                    <Link to={projectHref(p)} className="font-medium text-accent hover:underline">
                      {p.name}
                    </Link>
                  </Td>
                  <Td>
                    <Mono>{p.platform ?? "not detected"}</Mono>
                  </Td>
                  <Td align="right" className="nums">
                    {formatNumber(p.packages)}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
          <PageNumbers paged={paged} />
</>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------------------
// packages
// ---------------------------------------------------------------------------

type PackageSortField = "name" | "ecosystem" | "projects" | "versions" | "advisories" | "critical" | "high" | "medium" | "low" | "vulnerableProjects";

/**
 * One of the two package tables. "usage": how widely each package is used (provider, apps,
 * versions in use). "risk": what is wrong with it (advisories, critical / high, vulnerable apps).
 */
function PackagesCard({
  variant,
  title,
  subtitle,
  filename,
  rows,
  initialSort,
  empty,
}: {
  variant: "usage" | "risk";
  title: string;
  subtitle: string;
  filename: string;
  rows: InventoryPackageEntry[];
  initialSort: PackageSortField;
  empty: string;
}) {
  const v = (r: InventoryPackageEntry) => (r.vulnerabilities?.assessed ? r.vulnerabilities : null);
  const severities = useShownSeverities();
  const sort = useClientSort(
    rows,
    {
      name: "text",
      ecosystem: "text",
      projects: "number",
      versions: "number",
      advisories: "number",
      critical: "number",
      high: "number",
      medium: "number",
      low: "number",
      vulnerableProjects: "number",
    } as const,
    { sortBy: initialSort },
    (r, f) =>
      f === "name"
        ? r.name
        : f === "ecosystem"
          ? r.ecosystem
          : f === "projects"
            ? r.projects
            : f === "versions"
              ? r.versions
              : f === "advisories"
                ? (v(r)?.advisories ?? null)
                : f === "critical" || f === "high" || f === "medium" || f === "low"
                  ? (v(r)?.[f] ?? null)
                  : (v(r)?.vulnerableProjects ?? null),
    (r) => `${r.name}|${r.ecosystem}`,
  );
  // Ten rows a page, so the two tables side by side stay short and line up.
  const paged = usePage(sort.rows, 10);

  const columns: ExportColumn<InventoryPackageEntry>[] =
    variant === "usage"
      ? [
          { header: "Package", value: (r) => r.name, width: 32 },
          { header: "Provider", value: (r) => r.ecosystem, width: 12 },
          { header: "Projects", value: (r) => r.projects, width: 12 },
          { header: "Project Names", value: (r) => exportList(r.projectList), width: 40 },
          { header: "Versions In Use", value: (r) => r.versions, width: 10 },
          { header: "Sample Versions", value: (r) => exportList(r.versionSample), width: 30 },
        ]
      : [
          { header: "Package", value: (r) => r.name, width: 32 },
          { header: "Provider", value: (r) => r.ecosystem, width: 12 },
          ...severities.map((sev) => ({ header: sev[0]!.toUpperCase() + sev.slice(1), value: (r: InventoryPackageEntry) => v(r)?.[sev] ?? null, width: 10 })),
          { header: "KEV", value: (r) => v(r)?.knownExploited ?? null, width: 10 },
          { header: "Vulnerable Projects", value: (r) => v(r)?.vulnerableProjects ?? null, width: 12 },
          { header: "Projects", value: (r) => r.projects, width: 12 },
        ];

  return (
    <Card>
      <CardHeader
        title={title}
        subtitle={subtitle}
        actions={<ExportTableButton title={title} filename={filename} rows={sort.rows} columns={columns} />}
      />
      {rows.length === 0 ? (
        <EmptyState title="Nothing to list" hint={empty} />
      ) : (
        <>
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th onSort={() => sort.toggle("name")} sorted={sort.stateOf("name")}>
                    Package
                  </Th>
                  {variant === "usage" ? (
                    <>
                      <Th width="100px" onSort={() => sort.toggle("ecosystem")} sorted={sort.stateOf("ecosystem")}>
                        Provider
                      </Th>
                      <Th
                        align="right"
                        width="70px"
                        onSort={() => sort.toggle("projects")}
                        sorted={sort.stateOf("projects")}
                      >
                        Projects
                      </Th>
                      <Th width="190px" onSort={() => sort.toggle("versions")} sorted={sort.stateOf("versions")}>
                        Versions In Use
                      </Th>
                    </>
                  ) : (
                    <>
                      <SeverityHeads
                        severities={severities}
                        narrow
                        onSort={(sev) => sort.toggle(sev)}
                        sorted={(sev) => sort.stateOf(sev)}
                      />
                      <Th
                        width="120px"
                        align="right"
                        onSort={() => sort.toggle("vulnerableProjects")}
                        sorted={sort.stateOf("vulnerableProjects")}
                      >
                        Vulnerable Projects
                      </Th>
                    </>
                  )}
                </tr>
              </thead>
              <tbody>
                {paged.rows.map((r) => {
                  const vulns = v(r);
                  return (
                    <Tr key={`${r.name}|${r.ecosystem}`}>
                      <Td>
                        <Link to={searchHref(r.name, r.ecosystem)} className="font-medium text-accent hover:underline">
                          {r.name}
                        </Link>
                        {variant === "risk" ? (
                          <>
                            {" "}
                            <EcosystemBadge ecosystem={r.ecosystem} />
                            {vulns && vulns.knownExploited > 0 ? (
                              <>
                                {" "}
                                <KevBadge count={vulns.knownExploited} />
                              </>
                            ) : null}
                            {/* Popup only: every severity in one tile, on the right. */}
                            {vulns ? (
                              <span data-detail-part="right" data-detail-label="Vulnerabilities" hidden>
                                <PackageVulnerabilities what="Advisories" all={vulns.advisories} counts={vulns} kev={vulns.knownExploited} />
                              </span>
                            ) : null}
                          </>
                        ) : null}
                      </Td>
                      {variant === "usage" ? (
                        <>
                          <Td detail="right">
                            <EcosystemBadge ecosystem={r.ecosystem} />
                          </Td>
                          <ProjectsCell count={r.projects} names={r.projectList} what="ship this package" detail="left" />
                          <Td detail="right">
                            <span data-detail-hide="">
                              <span className="nums mr-1.5 font-medium">{formatNumber(r.versions)}</span>
                              <Mono>
                                {r.versionSample.slice(0, 3).join(", ")}
                                {r.versions > 3 ? ", …" : ""}
                              </Mono>
                            </span>
                            <VersionList count={r.versions} versions={r.versionSample} />
                          </Td>
                        </>
                      ) : vulns ? (
                        <>
                          <SeverityCells severities={severities} counts={vulns} detail="skip" />
                          <Td align="right" className="nums" detail="left">
                            {formatNumber(vulns.vulnerableProjects)} of {formatNumber(r.projects)}
                            <ProjectNames names={vulns.vulnerableProjectList} />
                          </Td>
                        </>
                      ) : (
                        <>
                          {/* Across the severity columns: one note instead of a row of blanks. */}
                          <td colSpan={severities.length} className="h-10 border-b border-border-base px-3 py-2 text-right text-xs whitespace-nowrap text-text-faint">
                            <span title="The versions in use have not been matched against the vulnerability database yet.">
                              not assessed yet
                            </span>
                          </td>
                          <Td>{""}</Td>
                        </>
                      )}
                    </Tr>
                  );
                })}
              </tbody>
            </Table>
          </TableWrap>
          <PageNumbers paged={paged} />
        </>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------------------
// base images
// ---------------------------------------------------------------------------

function osHref(r: InventoryOsEntry): string {
  return `/projects?os=${encodeURIComponent(r.name)}${r.version ? `&osVersion=${encodeURIComponent(r.version)}` : ""}`;
}

function OperatingSystemsCard({ rows, showVulns }: { rows: InventoryOsEntry[]; showVulns: boolean }) {
  // Assessable is a property of the active database, not of one row: every row carries
  // figures or none does.
  const withVulns = showVulns && rows.some((r) => r.vulnerabilities !== null);
  const severities = useShownSeverities();
  const sort = useClientSort(
    rows,
    {
      os: "text",
      projects: "number",
      findings: "number",
      average: "number",
      critical: "number",
      high: "number",
      medium: "number",
      low: "number",
      fixable: "number",
    } as const,
    { sortBy: "projects" },
    (r, f) =>
      f === "os"
        ? `${osLabel(r.name)} ${r.version ?? ""}`
        : f === "projects"
          ? r.projects
          : f === "findings"
            ? (r.vulnerabilities?.findings ?? null)
            : f === "average"
              ? (r.vulnerabilities?.averageFindings ?? null)
              : f === "critical" || f === "high" || f === "medium" || f === "low"
                ? (r.vulnerabilities?.[f] ?? null)
                : (r.vulnerabilities?.fixable ?? null),
    (r) => `${r.name}|${r.version ?? ""}`,
  );
  const paged = usePage(sort.rows);

  return (
    <Card>
      <CardHeader
        title="Runtime Images"
        subtitle={
          withVulns
            ? "Distributions in current builds, by how many projects run them, with the runtime-image findings of those projects. Findings are package and advisory pairs per project, so the average per project is the figure to compare - twelve services on one old distribution are one runtime-image upgrade."
            : "Distributions in current builds, by how many projects run them."
        }
        actions={
          <ExportTableButton
            title="Runtime images"
            filename="runtime-images"
            rows={sort.rows}
            columns={[
              { header: "Distribution", value: (r) => osLabel(r.name), width: 18 },
              { header: "Version", value: (r) => r.version, width: 12 },
              { header: "Release", value: (r) => r.pretty, width: 30 },
              { header: "Projects", value: (r) => r.projects, width: 12 },
              { header: "Project Names", value: (r) => exportList(r.projectList), width: 40 },
              ...(withVulns
                ? [
                    { header: "Assessed Projects", value: (r: InventoryOsEntry) => r.vulnerabilities?.assessedProjects ?? null, width: 12 },
                    { header: "Vulnerabilities", value: (r: InventoryOsEntry) => r.vulnerabilities?.findings ?? null, width: 10 },
                    ...severities.map((sev) => ({ header: sev[0]!.toUpperCase() + sev.slice(1), value: (r: InventoryOsEntry) => r.vulnerabilities?.[sev] ?? null, width: 10 })),
                    { header: "Fixable", value: (r: InventoryOsEntry) => r.vulnerabilities?.fixable ?? null, width: 10 },
                    { header: "KEV", value: (r: InventoryOsEntry) => r.vulnerabilities?.knownExploited ?? null, width: 10 },
                  ]
                : []),
            ]}
          />
        }
      />
      {showVulns && !withVulns && rows.length > 0 ? (
        <p className="border-b border-border-base px-4 py-2 text-[11px] text-text-faint">
          The active vulnerability database holds no data for operating-system packages, so runtime-image findings are not
          shown rather than shown as zero.
        </p>
      ) : null}
      {rows.length === 0 ? (
        <EmptyState title="No distribution detected" hint="Scratch and distroless images report no operating system." />
      ) : (
        <>
<TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("os")} sorted={sort.stateOf("os")}>
                  Distribution
                </Th>
                <Th align="right" width="90px" onSort={() => sort.toggle("projects")} sorted={sort.stateOf("projects")}>
                  Projects
                </Th>
                {withVulns ? (
                  <>
                    <Th align="right" width="100px" onSort={() => sort.toggle("findings")} sorted={sort.stateOf("findings")}>
                      Findings
                    </Th>
                    <SeverityHeads
                      severities={severities}
                      width="72px"
                      onSort={(sev) => sort.toggle(sev)}
                      sorted={(sev) => sort.stateOf(sev)}
                    />
                    <Th align="right" width="100px" onSort={() => sort.toggle("fixable")} sorted={sort.stateOf("fixable")}>
                      Fixable
                    </Th>
                  </>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {paged.rows.map((r) => {
                const vulns = r.vulnerabilities;
                const partial = vulns !== null && vulns.assessedProjects < r.projects;
                return (
                  <Tr key={`${r.name}|${r.version ?? ""}`}>
                    <Td>
                      <Link to={osHref(r)} className="font-medium text-accent hover:underline" title={r.pretty ?? undefined}>
                        {osLabel(r.name)}
                      </Link>{" "}
                      {r.version ? <Mono>{r.version}</Mono> : null}
                      {/* Popup only: findings and what is fixable, by severity, on the right. */}
                      {withVulns && vulns && vulns.assessedProjects > 0 ? (
                        <span data-detail-part="right" data-detail-label="Vulnerabilities" hidden>
                          <PackageVulnerabilities
                            what="Findings"
                            all={vulns.findings}
                            counts={vulns}
                            kev={vulns.knownExploited}
                            fixable={{ all: vulns.fixable, counts: vulns.fixableBySeverity }}
                            note={partial ? `Counted over the ${vulns.assessedProjects} of ${r.projects} projects already matched.` : undefined}
                          />
                        </span>
                      ) : null}
                    </Td>
                    <ProjectsCell count={r.projects} names={r.projectList} what="run this distribution" detail="left" />
                    {withVulns ? (
                      vulns && vulns.assessedProjects > 0 ? (
                        <>
                          <Td align="right" className="nums" detail="skip">
                            {formatNumber(vulns.findings)}
                            {partial ? (
                              <span
                                className="ml-1 text-[11px] text-text-faint"
                                title={`Counted over the ${vulns.assessedProjects} project(s) already matched.`}
                              >
                                ({vulns.assessedProjects} of {r.projects})
                              </span>
                            ) : null}
                          </Td>
                          <SeverityCells severities={severities} counts={vulns} detail="skip" />
                          <Td align="right" className="nums text-text-muted" detail="skip">
                            {formatNumber(vulns.fixable)}
                          </Td>
                        </>
                      ) : (
                        <>
                          <Td align="right" className="text-xs text-text-faint">
                            not assessed yet
                          </Td>
                          {severities.map((sev) => (
                            <Td key={sev}>{""}</Td>
                          ))}
                          <Td>{""}</Td>
                        </>
                      )
                    ) : null}
                  </Tr>
                );
              })}
            </tbody>
          </Table>
        </TableWrap>
          <PageNumbers paged={paged} />
</>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------------------
// runtimes, ecosystems, fragmentation - moved here from Analytics
// ---------------------------------------------------------------------------

function RuntimesCard({ rows }: { rows: InventoryRuntimeEntry[] }) {
  const sort = useClientSort(
    rows,
    { runtime: "text", projects: "number" } as const,
    { sortBy: "projects" },
    (r, f) => (f === "runtime" ? `${runtimeLabel(r.name)} ${r.version ?? ""}` : r.projects),
    (r) => `${r.name}|${r.version ?? ""}`,
  );
  const paged = usePage(sort.rows);
  return (
    <Card>
      <CardHeader
        title="Language Runtimes"
        subtitle="Observed in each project's current build. A project appears once per runtime it ships."
        actions={
          <ExportTableButton
            title="Language runtimes"
            filename="runtimes"
            rows={sort.rows}
            columns={[
              { header: "Runtime", value: (r) => runtimeLabel(r.name), width: 18 },
              { header: "Version", value: (r) => r.version, width: 14 },
              { header: "Projects", value: (r) => r.projects, width: 12 },
              { header: "Project Names", value: (r) => exportList(r.projectList), width: 40 },
            ]}
          />
        }
      />
      {rows.length === 0 ? (
        <EmptyState title="No runtime detected" />
      ) : (
        <>
<TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("runtime")} sorted={sort.stateOf("runtime")}>
                  Runtime
                </Th>
                <Th align="right" width="90px" onSort={() => sort.toggle("projects")} sorted={sort.stateOf("projects")}>
                  Projects
                </Th>
              </tr>
            </thead>
            <tbody>
              {paged.rows.map((r) => (
                <Tr key={`${r.name}|${r.version ?? ""}`}>
                  <Td>
                    <Link
                      to={`/projects?runtime=${encodeURIComponent(r.name)}${r.version ? `&runtimeVersion=${encodeURIComponent(r.version)}` : ""}`}
                      className="font-medium text-accent hover:underline"
                    >
                      {runtimeLabel(r.name)}
                    </Link>{" "}
                    {r.version ? <Mono>{r.version}</Mono> : null}
                  </Td>
                  <ProjectsCell count={r.projects} names={r.projectList} what="ship this runtime" />
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
          <PageNumbers paged={paged} />
</>
      )}
    </Card>
  );
}

function EcosystemCard({ rows: all }: { rows: EcosystemBreakdownEntry[] }) {
  const rows = all.slice(0, 12);
  // Reduced over every row, not read off the first: the headers are sortable.
  const max = rows.reduce((m, r) => Math.max(m, r.components), 0);
  const sort = useClientSort(
    rows,
    { ecosystem: "text", components: "number", projects: "number" } as const,
    { sortBy: "components" },
    (r, f) => (f === "ecosystem" ? r.ecosystem : f === "components" ? r.components : r.projects),
    (r) => r.ecosystem,
  );
  const paged = usePage(sort.rows);
  return (
    <Card>
      <CardHeader
        title="Ecosystem Mix"
        subtitle="Distinct application dependencies in current builds, by package manager. Runtime-image packages are counted under runtime images."
        actions={
          <ExportTableButton
            title="Ecosystem mix"
            filename="ecosystem-mix"
            rows={sort.rows}
            columns={[
              { header: "Ecosystem", value: (e) => e.ecosystem, width: 14 },
              { header: "Packages", value: (e) => e.components, width: 10 },
              { header: "Projects", value: (e) => e.projects, width: 12 },
              { header: "Project Names", value: (e) => exportList(e.projectList), width: 40 },
            ]}
          />
        }
      />
      {rows.length === 0 ? (
        <EmptyState title="No components yet" />
      ) : (
        <>
<TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("ecosystem")} sorted={sort.stateOf("ecosystem")}>
                  Ecosystem
                </Th>
                <Th onSort={() => sort.toggle("components")} sorted={sort.stateOf("components")} align="right">
                  <span title="Packages" className="normal-case">PKGs</span>
                </Th>
                <Th onSort={() => sort.toggle("projects")} sorted={sort.stateOf("projects")} align="right">
                  Projects
                </Th>
                <Th width="152px">Share</Th>
              </tr>
            </thead>
            <tbody>
              {paged.rows.map((e) => (
                <Tr key={e.ecosystem}>
                  <Td>
                    <Link to={`/search?ecosystem=${encodeURIComponent(e.ecosystem)}`} className="hover:underline">
                      <EcosystemBadge ecosystem={e.ecosystem} />
                    </Link>
                  </Td>
                  <Td align="right" className="nums" detail="right">
                    {formatNumber(e.components)}
                  </Td>
                  <ProjectsCell count={e.projects} names={e.projectList} what="ship a package from this ecosystem" detail="left" />
                  <Td detail="right">
                    <ShareBar value={e.components} max={max} />
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
          <PageNumbers paged={paged} />
</>
      )}
    </Card>
  );
}

function FragmentationCard({ rows }: { rows: FragmentationEntry[] }) {
  const sort = useClientSort(
    rows,
    { package: "text", count: "number", projects: "number" } as const,
    { sortBy: "count" },
    (r, f) => (f === "package" ? r.name : f === "count" ? r.versions : r.projects),
    (r) => `${r.name}|${r.ecosystem}`,
  );
  const paged = usePage(sort.rows);
  return (
    <Card>
      <CardHeader
        title="Version Fragmentation"
        subtitle="Packages run in several versions at once. Each extra version multiplies the cost of the next upgrade - work that can actually be finished."
        actions={
          <ExportTableButton
            title="Version fragmentation"
            filename="version-fragmentation"
            rows={sort.rows}
            columns={[
              { header: "Package", value: (r) => r.name, width: 32 },
              { header: "Ecosystem", value: (r) => r.ecosystem, width: 12 },
              { header: "Versions In Use", value: (r) => r.versions, width: 14 },
              { header: "Example Versions", value: (r) => exportList(r.examples), width: 40 },
              { header: "Projects", value: (r) => r.projects, width: 12 },
              { header: "Project Names", value: (r) => exportList(r.projectList), width: 40 },
            ]}
          />
        }
      />
      {rows.length === 0 ? (
        <EmptyState title="No fragmentation" hint="Every deployed package is on a single version." />
      ) : (
        <>
<TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("package")} sorted={sort.stateOf("package")}>
                  Package
                </Th>
                <Th onSort={() => sort.toggle("count")} sorted={sort.stateOf("count")}>
                  Versions In Use
                </Th>
                <Th onSort={() => sort.toggle("projects")} sorted={sort.stateOf("projects")} align="right" width="100px">
                  Projects
                </Th>
              </tr>
            </thead>
            <tbody>
              {paged.rows.map((f) => (
                <Tr key={`${f.name}|${f.ecosystem}`}>
                  <Td>
                    <Link to={searchHref(f.name, f.ecosystem)} className="font-medium text-accent hover:underline">
                      {f.name}
                    </Link>{" "}
                    <EcosystemBadge ecosystem={f.ecosystem} />
                  </Td>
                  <Td detail="right" detailLabel="Versions">
                    <span data-detail-hide="">
                      <Mono>
                        {f.examples.slice(0, 6).join(", ")}
                        {f.versions > 6 ? ", …" : ""}
                      </Mono>
                    </span>
                    <VersionList count={f.versions} versions={f.examples} />
                  </Td>
                  <ProjectsCell
                    count={f.projects}
                    names={f.projectList}
                    what="ship a version of it"
                    className="nums"
                    detail="left"
                    detailLabel={`Projects · ${formatNumber(f.projects)}`}
                  />
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
          <PageNumbers paged={paged} />
</>
      )}
    </Card>
  );
}

/** Popup only: how many versions, then each one. */
function VersionList({ count, versions }: { count: number; versions: string[] }) {
  return (
    <span data-detail-only="" hidden className="flex flex-col gap-1">
      <span className="text-xs font-semibold">
        {formatNumber(count)} version{count === 1 ? "" : "s"}
      </span>
      {versions.map((v) => (
        <span key={v} className="font-mono text-xs font-normal">
          {v}
        </span>
      ))}
      {count > versions.length ? (
        <span className="text-[11px] font-normal text-text-faint">and {formatNumber(count - versions.length)} more</span>
      ) : null}
    </span>
  );
}

/** Popup only: the projects behind a count, listed in its place. */
function ProjectNames({ names }: { names: string[] }) {
  return (
    <span data-detail-list="" hidden>
      {names.map((n) => (
        <Link key={n} to={`/projects?search=${encodeURIComponent(n)}`} className="font-mono text-xs text-accent hover:underline">
          {n}
        </Link>
      ))}
    </span>
  );
}
