import { ScanDate } from "../components/ScanDate.tsx";
import { projectHref } from "../lib/projectPaths.ts";
import { api, toQueryString } from "../lib/api.ts";
import { Link } from "react-router";
import { useAuth } from "../auth/AuthProvider.tsx";
import { useClientSort } from "../lib/useSort.ts";
import { usePaged } from "../lib/usePaged.ts";
import { TopVulnerableProjectsCard, VulnBreakdownBlock } from "../components/VulnSummary.tsx";
import { MaliciousAlert } from "../components/MaliciousAlert.tsx";
import {
  fromVulnFilter,
  readVulnFilterParams,
  toVulnFilter,
  VULN_FILTER_URL_DEFAULTS,
  VulnFilterBanner,
  VulnFilterControl,
  vulnFilterQuery,
} from "../components/VulnFilter.tsx";
import { useUrlState } from "../lib/useUrlState.ts";
import { ExportTableButton, exportDate, FullListsProvider } from "../components/ExportTable.tsx";
import { formatDate, formatDateTime, formatDayMonthYear, formatNumber, formatDayMonthYearTime } from "../lib/format.ts";
import {
  useCoverageGaps,
  useDashboardStats,
  useDashboardVulnerabilities,
  useRecentScans,
  useVulnStatus,
} from "../lib/queries.ts";
import {
  Badge,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  LoadingSection,
  PageHeader,
  PageNumbers,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "../components/ui.tsx";

/**
 * A tile whose whole surface is a link into a pre-filtered list.
 *
 * The number is not the point - "14 stale projects" is only useful if the
 * next click shows you which fourteen. Every counter here that can be filtered
 * for is a link, and the ones that cannot be are rendered plainly rather than
 * as dead links that look clickable.
 */
function StatTile({
  label,
  value,
  hint,
  to,
  tone,
}: {
  label: string;
  value: number | string;
  hint?: string;
  to?: string;
  tone?: "warn" | "danger" | "ok";
}) {
  const toneClass =
    tone === "danger" ? "text-danger" : tone === "warn" ? "text-warn" : tone === "ok" ? "text-ok" : "text-text-base";

  const body = (
    <>
      <p className="text-[11px] font-medium uppercase tracking-wide text-text-faint">{label}</p>
      <p className={`nums mt-1 text-2xl font-semibold ${toneClass}`}>
        {typeof value === "number" ? formatNumber(value) : value}
      </p>
      {hint ? <p className="mt-0.5 text-xs text-text-muted">{hint}</p> : null}
    </>
  );

  if (!to) {
    return <div className="rounded-lg border border-border-base bg-bg-raised px-4 py-3">{body}</div>;
  }

  return (
    <Link
      to={to}
      className="block rounded-lg border border-border-base bg-bg-raised px-4 py-3 transition-colors hover:border-border-strong hover:bg-bg-subtle"
    >
      {body}
    </Link>
  );
}

/** Horizontal proportion bar. Cheaper and more legible than a chart library. */
function ShareBar({ value, total }: { value: number; total: number }) {
  const pct = total > 0 ? Math.max(1, Math.round((value / total) * 100)) : 0;
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-neutral-subtle">
        <div className="h-full rounded-full bg-accent" style={{ width: `${pct}%` }} />
      </div>
      <span className="nums w-9 text-right text-xs text-text-muted">{pct}%</span>
    </div>
  );
}


/*
 * The overview had no URL state before the vulnerability filter existed. It has some now
 * for the same reason every other filtered view here does: a narrowed dashboard is exactly
 * the kind of thing someone pastes into a ticket, and state held in React would open on an
 * unfiltered page and make the message meaningless.
 */
const urlSpec = {
  defaults: VULN_FILTER_URL_DEFAULTS,
  parse: readVulnFilterParams,
};

export function DashboardPage() {
  const { isAdmin } = useAuth();
  const { state, setState } = useUrlState(urlSpec);
  const stats = useDashboardStats();
  const recent = useRecentScans(100);

  /*
    Client-side: the endpoint returns the last few scans in one response, so there is no
    second page for a server sort to reach.
  */
  const recentSort = useClientSort(
    recent.data,
    { project: "text", packages: "number", received: "date" } as const,
    { sortBy: "received" },
    (scan, f) =>
      f === "project" ? (scan.projectName ?? "") : f === "packages" ? scan.componentCount : scan.createdAt,
    (scan) => scan.id,
  );
  const recentPaged = usePaged(recentSort.rows, 10);
  const vulnStatus = useVulnStatus();
  const vulnEnabled = vulnStatus.data?.enabled === true;
  const vulnFilter = toVulnFilter(state);
  // Only fetched when the feature is on; the endpoint would return null anyway, and this
  // keeps a deployment that does not use it from issuing the request at all.
  const vulns = useDashboardVulnerabilities(vulnEnabled, vulnFilterQuery(vulnFilter));

  if (stats.isLoading) return <LoadingBlock label="Loading dashboard" />;
  if (stats.error) return <ErrorBanner error={stats.error} onRetry={() => void stats.refetch()} />;
  if (!stats.data) return null;

  const s = stats.data;

  return (
    <FullListsProvider fetchFull={() => Promise.all([api.getFull(`/dashboard/vulnerabilities${toQueryString(vulnFilterQuery(vulnFilter))}`), api.getFull("/dashboard/platforms")])}>
    <>
      <PageHeader
        title="Overview"
        subtitle={
          s.scans.latestAt
            ? `Last scan received ${formatDayMonthYearTime(s.scans.latestAt)}`
            : "No scans have been received yet"
        }
      />

      {/*
        Above every other panel, deliberately.

        Everything else on this page is a measurement. This is an incident, and it is the one
        thing here that is worse the longer it goes unread -- so it does not compete for
        attention with the tiles, it precedes them.
      */}
      <MaliciousAlert />

      {/*
        One row: four tiles for everyone, a fifth - the confirmation queue - for administrators,
        the only people who can act on it.
      */}
      {/* Sized to their content rather than stretched across the page: none of them needs more. */}
      <div
        className={`grid grid-cols-2 gap-3 ${
          isAdmin ? "md:grid-cols-[repeat(5,minmax(0,220px))]" : "md:grid-cols-[repeat(4,minmax(0,220px))]"
        }`}
      >
        <Link
          to="/projects"
          className="block rounded-lg border border-border-base bg-bg-raised px-4 py-3 transition-colors hover:border-border-strong hover:bg-bg-subtle"
        >
          <p className="text-[11px] font-medium uppercase tracking-wide text-text-faint">Projects</p>
          <p className="mt-1 flex flex-wrap items-baseline gap-x-1.5">
            <span className="nums text-2xl font-semibold text-text-base">{formatNumber(s.projects.active)}</span>
            <span className="text-xs text-text-muted">active</span>
            <span className="nums ml-2 text-[15px] font-semibold text-text-muted">{formatNumber(s.projects.inactive)}</span>
            <span className="text-xs text-text-faint">inactive</span>
          </p>
          <p className="mt-0.5 text-xs text-text-muted">{formatNumber(s.projects.total)} registered</p>
        </Link>
        <StatTile
          label="Packages In Use"
          value={s.components.inCurrentUse}
          hint={`${formatNumber(s.components.distinct)} known across all history`}
          to="/search"
        />
        <StatTile
          label="Stale Projects"
          value={s.projects.stale}
          hint={`Active, but no scan in ${s.staleThresholdDays} days`}
          tone={s.projects.stale > 0 ? "warn" : "ok"}
          to="/projects?staleOnly=true"
        />
        <StatTile
          label="Never Scanned"
          value={s.projects.neverScanned}
          hint="Registered, no SBOM received"
          tone={s.projects.neverScanned > 0 ? "warn" : "ok"}
        />
        {isAdmin ? (
          <StatTile
            label="Awaiting Confirmation"
            value={s.projects.pendingConfirmation}
            hint={s.projects.pendingConfirmation > 0 ? "Scans under an unrecognised name" : "Nothing to triage"}
            tone={s.projects.pendingConfirmation > 0 ? "warn" : undefined}
            to="/admin/pending"
          />
        ) : null}
      </div>

      {/*
        Vulnerability strip, above the inventory panels because it is the part of this page
        that prompts action. Rendered only when scanning is on - an empty version of it
        would read as "no vulnerabilities" for an estate nobody has assessed.
      */}
      {vulnStatus.isLoading || (vulnEnabled && vulns.isLoading) ? (
        <LoadingSection title="Vulnerabilities" label="Loading vulnerabilities" />
      ) : null}
      {vulnEnabled && vulns.data ? (
        <section className="mt-5">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-text-base">Vulnerabilities</h2>
            {/* Scoped to this section, matching the analytics page - see VulnFilter.tsx. */}
            <VulnFilterControl
              filter={vulnFilter}
              onChange={(next) => setState(fromVulnFilter(next))}
            />
          </div>
          <VulnFilterBanner
            label={vulns.data.filter.label}
            groupScoped={vulns.data.filter.group !== null}
          />
          <VulnBreakdownBlock report={vulns.data} />
          {/*
            Projects only. The package and advisory rankings answer "what should we fix
            centrally", which is an analysis question and lives on the analytics page; this
            page answers "whose estate needs attention today".
          */}
          <div className="mt-4">
            <TopVulnerableProjectsCard report={vulns.data} />
          </div>
          <p className="mt-2 text-xs text-text-faint">
            <Link to="/analytics" className="text-accent hover:underline">
              Analytics
            </Link>{" "}
            ranks the packages and advisories behind these findings, and separates base-image
            exposure from application dependencies.
          </p>
        </section>
      ) : null}

      {/*
        The one ranked list the overview keeps besides vulnerabilities, because it is a work
        queue rather than an analysis: a project nobody is scanning is invisible to
        every other number on this page, and burying that on a page people open occasionally
        is how an estate quietly stops being covered.
      */}
      {/* Both are narrow, so they share a row; each pages through its own list. */}
      <div className="mt-5 grid grid-cols-[minmax(0,1fr)] items-start gap-4 lg:grid-cols-2">
      <NeedsAttentionCard />

      {/* --- recent activity ------------------------------------------------ */}
      <Card>
        <CardHeader
          title="Recent Scans"
          subtitle="The last builds to report an SBOM."
          actions={
            <ExportTableButton
              title="Recent scans"
              filename="recent-scans"
              rows={recentSort.rows}
              columns={[
                { header: "Project", value: (s) => s.projectName, width: 36 },
                { header: "Current Build", value: (s) => (s.isLatest ? "yes" : "no"), width: 12 },
                { header: "Packages", value: (s) => s.componentCount, width: 10 },
                { header: "Received", value: (s) => exportDate(s.createdAt), width: 18 },
              ]}
            />
          }
        />
        {recent.isLoading ? (
          <LoadingBlock />
        ) : !recent.data || recent.data.length === 0 ? (
          <EmptyState
            title="No scans yet"
            hint="Point a CI pipeline at POST /api/v1/scans to see builds appear here."
          />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th onSort={() => recentSort.toggle("project")} sorted={recentSort.stateOf("project")}>
                    Project
                  </Th>
                  <Th
                    onSort={() => recentSort.toggle("packages")}
                    sorted={recentSort.stateOf("packages")}
                    align="right"
                  >
                    <span title="Packages" className="normal-case">PKGs</span>
                  </Th>
                  <Th onSort={() => recentSort.toggle("received")} sorted={recentSort.stateOf("received")}>
                    Received
                  </Th>
                </tr>
              </thead>
              <tbody>
                {recentPaged.pageRows.map((scan) => (
                  <Tr key={scan.id}>
                    <Td>
                      <Link
                        to={projectHref(scan)}
                        className="font-medium text-accent hover:underline"
                      >
                        {scan.projectName}
                      </Link>
                      {scan.isLatest ? (
                        <>
                          {" "}
                          {/* Negative margin: the tag must not make its row taller than the rows beside it. */}
                          <span className="-my-1 inline-block align-middle"><Badge tone="ok">current</Badge></span>
                        </>
                      ) : null}
                    </Td>
                    <Td align="right" className="nums">
                      {formatNumber(scan.componentCount)}
                    </Td>
                    {/* The time opens the scan: it is the one thing that tells two builds of a project apart. */}
                    <Td title={formatDateTime(scan.createdAt)}>
                      <Link to={`/scans/${scan.id}`} className="text-accent hover:underline">
                        <ScanDate iso={scan.createdAt} />
                      </Link>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
        <PageNumbers
          page={recentPaged.page}
          pageSize={recentPaged.pageSize}
          total={recentPaged.total}
          onPageChange={recentPaged.setPage}
          label="Recent scans pages"
        />
      </Card>
      </div>
    </>
    </FullListsProvider>
  );
}

/**
 * Projects the inventory cannot see, plus the queue of ones it has not been told about.
 *
 * Deliberately the only non-vulnerability table on this page. Every other figure here is
 * computed from projects that *do* report, so a project that stopped reporting
 * silently improves them - this is the row that says the numbers above are incomplete.
 */
function NeedsAttentionCard() {
  const coverage = useCoverageGaps(500);
  const data = coverage.data;
  const gaps = data?.worstOffenders ?? [];
  const paged = usePaged(gaps, 10);

  return (
    <Card>
      <CardHeader
        title="Needs Attention"
        subtitle="Active projects that have gone quiet, longest-silent first. Never-scanned projects sort above stale ones."
        actions={
          gaps.length > 0 ? (
            <>
              <Link to="/projects?staleOnly=true" className="text-xs text-accent hover:underline">
                See all
              </Link>
              <ExportTableButton
                title="Needs attention"
                filename="needs-attention"
                rows={gaps}
                columns={[
                  { header: "Project", value: (a) => a.name, width: 36 },
                  { header: "Last Build", value: (a) => exportDate(a.lastScanAt), width: 18 },
                  { header: "Days Silent", value: (a) => a.daysSinceScan, width: 12 },
                ]}
              />
            </>
          ) : undefined
        }
      />
      {coverage.isLoading ? (
        <LoadingBlock />
      ) : coverage.error ? (
        <ErrorBanner error={coverage.error} onRetry={() => void coverage.refetch()} />
      ) : gaps.length === 0 ? (
        <EmptyState
          title="Full coverage"
          hint="No active project is stale or unscanned."
        />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th>Project</Th>
                <Th>Last Build</Th>
                <Th align="right">Silent For</Th>
              </tr>
            </thead>
            <tbody>
              {paged.pageRows.map((a) => (
                <Tr key={a.instanceId}>
                  <Td>
                    <Link
                      to={projectHref(a)}
                      className="font-medium text-accent hover:underline"
                    >
                      {a.name}
                    </Link>
                  </Td>
                  <Td>
                    <ScanDate iso={a.lastScanAt} never={<Badge tone="danger">never</Badge>} />
                  </Td>
                  <Td align="right" className="nums">
                    {a.daysSinceScan === null ? " - " : `${formatNumber(a.daysSinceScan)}d`}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
      <PageNumbers
        page={paged.page}
        pageSize={paged.pageSize}
        total={paged.total}
        onPageChange={paged.setPage}
        label="Needs attention pages"
      />

    </Card>
  );
}
