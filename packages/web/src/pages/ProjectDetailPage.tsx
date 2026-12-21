import { ScanDate } from "../components/ScanDate.tsx";
import { projectApi } from "../lib/projectPaths.ts";
import { SupportMarks } from "../components/SupportMarks.tsx";
import { ActionPlanPanel } from "../components/ActionPlan.tsx";
import { Fragment, useEffect, useMemo, useState, type ReactNode } from "react";
import { MaliciousTabLabel, ProjectMaliciousTab } from "../components/ProjectMaliciousTab.tsx";
import { Link, useParams } from "react-router";
import type { RemovedComponent, ScanComponentEntry, ScanSummary, SeverityCounts, SortDirection } from "@sbom/shared";
import { componentListSort, removedComponentSort, scanHistorySort } from "@sbom/shared";
import { useServerSort } from "../lib/useSort.ts";
import { useAuth } from "../auth/AuthProvider.tsx";
import {
  useProject,
  useProjectComponents,
  useProjectDiff,
  useProjectScans,
  useAttributeDefinitions,
  useRemovedComponents,
} from "../lib/queries.ts";
import { formatBytes, formatDateTime, formatDayMonthYear, formatNumber, formatDayMonthYearTime } from "../lib/format.ts";
import { readBool, readEnum, readNumber, readString, useUrlState } from "../lib/useUrlState.ts";
import {
  ExportTableButton,
  exportDate,
  fetchAllPages,
  locationColumns,
  severityColumns,
} from "../components/ExportTable.tsx";
import { useDebounced } from "../lib/useDebounced.ts";
import { DiffView, LastSeen, PackageLink } from "../components/DiffView.tsx";
import { ComponentLocationCell } from "../components/ComponentLocationCell.tsx";
import { ExportMenu } from "../components/ExportMenu.tsx";
import { PlatformChips } from "../components/Platform.tsx";
import { ProjectFormModal } from "./admin/ProjectFormModal.tsx";
import { ProjectRepositoriesModal } from "../components/ProjectRepositoriesModal.tsx";
import { RepositoryStateBadge } from "../components/RepositoryFinder.tsx";
import { UploadSbomModal } from "./UploadSbomModal.tsx";
import { useDeleteScan } from "../lib/mutations.ts";
import { DeleteScanModal } from "../components/DeleteScanModal.tsx";
import {
  BreakdownTiles,
  DEFAULT_FINDINGS_FILTERS,
  FindingsCard,
  FindingsTable,
  findingsParams,
  useFindingsSort,
  type FindingsFilters,
} from "../components/Findings.tsx";
import { ScanningDisabledNotice, SeverityCells, SeverityHeads, useShownSeverities, type ColumnSeverity } from "../components/Severity.tsx";
import { FixRecommendationsCard } from "../components/FixRecommendations.tsx";
import { useActionPlan, useProjectVulnerabilities, useModules, useVulnStatus } from "../lib/queries.ts";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  EcosystemBadge,
  EmptyState,
  ErrorBanner,
  Field,
  LoadingBlock,
  Mono,
  Pagination,
  PageHeader,
  ScanSourceBadge,
  Select,
  StatusBadge,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../components/ui.tsx";

const TABS = ["plan", "components", "history", "removed", "changes", "vulnerabilities", "malicious"] as const;
/** The two views inside the Vulnerabilities tab. */
const VULN_VIEWS = ["findings", "recommendations"] as const;
const COMPONENT_SORTS = componentListSort.fields;
const DIRECTIONS = ["asc", "desc"] as const;

const DEFAULTS = {
  tab: "plan" as (typeof TABS)[number],
  q: "",
  /** Components tab: application libraries, runtime-image packages, or both. */
  scope: "" as "" | "app" | "os",
  sortBy: componentListSort.defaultField,
  sortDir: componentListSort.defaultDirection,
  /** Removed-components table: its own sort, so switching tabs does not carry one onto the other. */
  removedSortBy: removedComponentSort.defaultField,
  removedSortDir: removedComponentSort.defaultDirection,
  /** Scan history table. */
  scanSortBy: scanHistorySort.defaultField,
  scanSortDir: scanHistorySort.defaultDirection,
  page: 1,
  historyPage: 1,
  removedPage: 1,
  ignoreVersion: false,
  vulnView: "findings" as (typeof VULN_VIEWS)[number],
};

const urlSpec = {
  defaults: DEFAULTS,
  parse: (params: URLSearchParams) => ({
    tab: readEnum(params, "tab", TABS, "plan"),
    q: readString(params, "q"),
    scope: readEnum(params, "scope", ["", "app", "os"] as const, ""),
    sortBy: readEnum(params, "sortBy", COMPONENT_SORTS, componentListSort.defaultField),
    sortDir: readEnum(params, "sortDir", DIRECTIONS, componentListSort.defaultDirection),
    removedSortBy: readEnum(params, "removedSortBy", removedComponentSort.fields, removedComponentSort.defaultField),
    removedSortDir: readEnum(params, "removedSortDir", DIRECTIONS, removedComponentSort.defaultDirection),
    scanSortBy: readEnum(params, "scanSortBy", scanHistorySort.fields, scanHistorySort.defaultField),
    scanSortDir: readEnum(params, "scanSortDir", DIRECTIONS, scanHistorySort.defaultDirection),
    page: readNumber(params, "page", 1),
    historyPage: readNumber(params, "historyPage", 1),
    removedPage: readNumber(params, "removedPage", 1),
    ignoreVersion: readBool(params, "ignoreVersion"),
    vulnView: readEnum(params, "vulnView", VULN_VIEWS, "findings"),
  }),
};

export function ProjectDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { state, setState } = useUrlState(urlSpec);
  const { isAdmin } = useAuth();
  const [editing, setEditing] = useState(false);
  const [repositoriesOpen, setRepositoriesOpen] = useState(false);

  const { data: app, isLoading, error, refetch } = useProject(id);
  const { data: definitions } = useAttributeDefinitions();
  /*
    On or off from the module list, which answers at once. The vulnerability status endpoint
    asks the scanner program and can take seconds on its first call; reading the switch from it
    hid this tab and showed "switched off" until it answered.
  */
  const modules = useModules();
  const { data: vulnStatus } = useVulnStatus();
  const vulnModule = modules.data?.modules.find((m) => m.id === "vulnerabilities");
  const vulnEnabled = vulnModule ? vulnModule.enabled : vulnStatus?.enabled === true;

  if (isLoading) return <LoadingBlock label="Loading project" />;
  if (error) return <ErrorBanner error={error} onRetry={() => void refetch()} />;
  if (!app) return null;

  const attributeEntries = (definitions ?? [])
    .filter((d) => d.isActive)
    /*
      Squad and Tribe come from the assignments themselves, as on the Projects list, so the two
      pages always agree. The stored attribute text is a copy of them and can lag behind.
    */
    .map((d) => ({
      label: d.label,
      value:
        d.key === "squad" && app.squads.length > 0
          ? app.squads.join(", ")
          : d.key === "tribe" && app.tribes.length > 0
            ? app.tribes.join(", ")
            : app.attributes[d.key],
    }));

  return (
    <>
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            {app.name}
            <StatusBadge status={app.status} />
            {app.isStale ? (
              <Badge tone="warn" title="No scan received recently - the component list may be out of date.">
                No recent build
              </Badge>
            ) : null}
          </span>
        }
        subtitle={
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>
              Last scan{" "}
              <span title={formatDateTime(app.lastScanAt)}>
                {app.lastScanAt ? formatDayMonthYearTime(app.lastScanAt) : "never"}
              </span>
            </span>
            {/* Singular matters now that a freshly registered project reaches
                exactly one scan the moment someone uploads an SBOM by hand. */}
            <span>
              {formatNumber(app.scanCount)} scan{app.scanCount === 1 ? "" : "s"} retained
            </span>
            {app.latestComponentCount !== null ? (
              <span>{formatNumber(app.latestComponentCount)} components in current build</span>
            ) : null}
          </span>
        }
        actions={
          /*
            Export is offered to every signed-in user, not just admins: it is the same
            inventory the page below already shows, in a shape a tool can read. Gating it
            would push people back to copying tables out of the browser.
          */
          <span className="flex flex-wrap items-center gap-2">
            <ExportMenu subject={app.name} path={`projects/${app.id}/environments/${app.environment.id}`} />
            {isAdmin && app.status !== "pending_confirmation" ? (
              <Button size="sm" onClick={() => setEditing(true)}>
                Edit project
              </Button>
            ) : isAdmin ? (
              <Link
                to="/admin/pending"
                className="inline-flex items-center rounded-md border border-border-strong bg-bg-raised px-3 py-1.5 text-sm font-medium text-text-base hover:bg-bg-subtle"
              >
                Resolve this record
              </Link>
            ) : null}
          </span>
        }
      />

      {app.status === "pending_confirmation" ? (
        <div
          role="note"
          className="mb-4 rounded-lg border border-warn bg-warn-subtle px-4 py-3 text-xs text-warn"
        >
          <strong className="font-semibold">Unconfirmed project.</strong> This was created
          automatically because a scan arrived with an <Mono>app_name</Mono> that matched no existing
          project. The SBOM data below is real and complete; an administrator still needs to confirm,
          merge, or delete this record.
        </div>
      ) : null}

      <div className="mb-4 grid items-start gap-4 md:grid-cols-2 2xl:max-w-[1400px]">
        <Card>
          <CardHeader title="Attributes" />
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 p-4 lg:grid-cols-3">
            {attributeEntries.length === 0 ? (
              <p className="col-span-full text-xs text-text-muted">No attributes defined.</p>
            ) : (
              attributeEntries.map((entry) => (
                // Attribute values are shown whole: every squad, and long names wrap rather than end in "…".
                <Field key={entry.label} label={entry.label} wrap>
                  {entry.value === null || entry.value === undefined || entry.value === "" ? (
                    <span className="text-text-faint">Not set</span>
                  ) : (
                    String(entry.value)
                  )}
                </Field>
              ))
            )}
          </dl>
          {/* Only the attributes: a build or another edit does not move it. Same in every environment. */}
          <dl className="flex justify-end px-4 pb-4 text-right">
            <Field label="Last updated">
              <span title={formatDateTime(app.attributesUpdatedAt)}>{formatDayMonthYear(app.attributesUpdatedAt)}</span>
            </Field>
          </dl>
        </Card>

        <Card>
          <CardHeader title="Record" />
          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 p-4">
            <div className="col-span-2">
              {/*
                Chips link into the filtered projects list, so "Alpine 3.20"
                answers "what else runs this" in one click. Derived from the
                current build only - a historical build's platform belongs on
                that scan's own page.
              */}
              <Field label="Runs on">
                <PlatformChips platform={app.platform} linkFilters />
                <SupportMarks platform={app.platform} />
              </Field>
            </div>
            <div className="col-span-2">
              <Field label="Created">
                <span title={formatDateTime(app.createdAt)}>
                  {formatDayMonthYear(app.createdAt)}
                  {app.createdBy ? ` by ${app.createdBy}` : ""}
                </span>
              </Field>
            </div>
            <div className="col-span-2">
              <Field label="CI aliases">
                {app.aliases.length === 0 ? (
                  <span className="text-text-faint">None</span>
                ) : (
                  <span className="flex flex-wrap gap-1">
                    {app.aliases.map((alias) => (
                      <Badge key={alias} tone="info" title="Scans arriving under this app_name are redirected here.">
                        {alias}
                      </Badge>
                    ))}
                  </span>
                )}
              </Field>
            </div>
            <div className="col-span-2">
              {/* The project's, so the same in every environment. Only administrators change them. */}
              <Field label="Repositories" wrap>
                <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  {app.repositories.length === 0 ? <span className="text-text-faint">None</span> : null}
                  {app.repositories.map((r) => (
                    <span key={r.id} className="inline-flex items-center">
                      <a href={r.webUrl} target="_blank" rel="noreferrer" title={r.serverName} className="text-accent hover:underline">
                        {r.path} ↗
                      </a>
                      <RepositoryStateBadge state={r.state} />
                    </span>
                  ))}
                  {isAdmin ? (
                    <button type="button" onClick={() => setRepositoriesOpen(true)} className="text-xs text-text-muted underline hover:text-accent">
                      {app.repositories.length === 0 ? "Link" : "Manage"}
                    </button>
                  ) : null}
                </span>
              </Field>
            </div>
          </dl>
        </Card>
      </div>

      <div role="tablist" aria-label="Project views" className="mb-3 flex gap-1 border-b border-border-base">
        {/* First and opened by default: what to do, before the lists it is computed from. */}
        <TabButton active={state.tab === "plan"} onClick={() => setState({ tab: "plan" })} label="Action plan" />
        <TabButton
          active={state.tab === "components"}
          onClick={() => setState({ tab: "components", page: 1 })}
          label="Current components"
        />
        <TabButton
          active={state.tab === "changes"}
          onClick={() => setState({ tab: "changes" })}
          label="Latest build changes"
        />
        {vulnEnabled ? (
          <TabButton
            active={state.tab === "vulnerabilities"}
            onClick={() => setState({ tab: "vulnerabilities" })}
            label={
              <span className="inline-flex items-center gap-1.5">
                Vulnerabilities
                {/* Findings in the current build; nothing when the build is not checked yet. */}
                {app.vulnerabilities ? (
                  <span className="rounded-full bg-bg-subtle px-1.5 text-xs text-text-muted">
                    {formatNumber(app.vulnerabilities.total)}
                  </span>
                ) : null}
              </span>
            }
          />
        ) : null}
        <TabButton
          active={state.tab === "malicious"}
          onClick={() => setState({ tab: "malicious" })}
          label={<MaliciousTabLabel projectId={app.id} />}
        />
        <TabButton
          active={state.tab === "removed"}
          onClick={() => setState({ tab: "removed", removedPage: 1 })}
          label="No longer used"
        />
        <TabButton
          active={state.tab === "history"}
          onClick={() => setState({ tab: "history" })}
          label={`Scan history (${formatNumber(app.scanCount)})`}
        />
      </div>

      {state.tab === "plan" ? (
        <ActionPlanPanel projectId={app.id} onShowAll={() => setState({ tab: "vulnerabilities", vulnView: "findings" })} />
      ) : state.tab === "components" ? (
        <ComponentsTab
          projectId={app.id}
          projectName={app.name}
          hasScan={app.latestScanId !== null}
          state={state}
          setState={setState}
        />
      ) : state.tab === "changes" ? (
        <ChangesTab projectId={app.id} />
      ) : state.tab === "vulnerabilities" ? (
        <VulnerabilitiesTab
          projectId={app.id}
          enabled={vulnEnabled}
          isAdmin={isAdmin}
          view={state.vulnView}
          onViewChange={(vulnView) => setState({ vulnView })}
        />
      ) : state.tab === "malicious" ? (
        <ProjectMaliciousTab projectId={app.id} isAdmin={isAdmin} />
      ) : state.tab === "removed" ? (
        <RemovedTab projectId={app.id} projectName={app.name} state={state} setState={setState} />
      ) : (
        <HistoryTab
          projectId={app.id}
          projectName={app.name}
          isAdmin={isAdmin}
          page={state.historyPage}
          sortBy={state.scanSortBy}
          sortDir={state.scanSortDir}
          setState={setState}
        />
      )}

      <ProjectFormModal open={editing} existing={app} onClose={() => setEditing(false)} />
      {isAdmin ? (
        <ProjectRepositoriesModal open={repositoriesOpen} onClose={() => setRepositoriesOpen(false)} projectId={app.id} projectName={app.name} />
      ) : null}
    </>
  );
}

function TabButton({ active, onClick, label }: { active: boolean; onClick: () => void; label: ReactNode }) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={`-mb-px border-b-2 px-3 py-2 text-sm transition-colors ${
        active
          ? "border-accent font-medium text-accent"
          : "border-transparent text-text-muted hover:text-text-base"
      }`}
    >
      {label}
    </button>
  );
}

type DetailState = ReturnType<typeof urlSpec.parse>;

function ComponentsTab({
  projectId,
  projectName,
  hasScan,
  state,
  setState,
}: {
  projectId: string;
  projectName: string;
  hasScan: boolean;
  state: DetailState;
  setState: (patch: Partial<DetailState>) => void;
}) {
  const [searchInput, setSearchInput] = useState(state.q);
  const debounced = useDebounced(searchInput, 300);

  useEffect(() => {
    if (debounced !== state.q) setState({ q: debounced });
  }, [debounced, state.q, setState]);

  useEffect(() => {
    setSearchInput(state.q);
  }, [state.q]);

  const params = useMemo(
    () => ({
      search: state.q || undefined,
      scope: state.scope || undefined,
      sortBy: state.sortBy,
      sortDir: state.sortDir,
      page: state.page,
      pageSize: 100,
    }),
    [state],
  );

  const { data, isLoading, isFetching, error, refetch } = useProjectComponents(projectId, params);

  const sort = useServerSort(componentListSort, state, setState);

  if (!hasScan) {
    return (
      <Card>
        <EmptyState
          title="No scans yet"
          hint="This project has been registered but CI has not posted an SBOM for it. Components appear here after the first scan."
        />
      </Card>
    );
  }

  return (
    <>
      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}
      <Card>
        <CardHeader
          title={
            <>
              Components in the current build
              {data ? (
                <span className="font-normal text-text-muted">
                  {" "}
                  · {formatNumber(data.total)}
                  {state.q || state.scope ? " matching" : ""}
                </span>
              ) : null}
            </>
          }
          actions={
            <>
              <div className="w-52">
                <TextInput
                  value={searchInput}
                  onChange={setSearchInput}
                  placeholder="Filter packages…"
                  ariaLabel="Filter components by name"
                />
              </div>
              <Select
                value={state.scope}
                onChange={(scope) => setState({ scope, page: 1 })}
                ariaLabel="Application or runtime image"
                options={[
                  { value: "", label: "All packages" },
                  { value: "app", label: "Application" },
                  { value: "os", label: "Runtime image" },
                ]}
              />
              <ExportTableButton
                title="Components"
                filename={`${projectName}-components`}
                fetchRows={(progress) =>
                  fetchAllPages<ScanComponentEntry>(projectApi(projectId, "/components"), params, progress)
                }
                columns={[
                  { header: "Package", value: (c) => c.name, width: 32 },
                  { header: "Version", value: (c) => c.version, width: 18 },
                  { header: "Ecosystem", value: (c) => c.ecosystem, width: 12 },
                  ...locationColumns<ScanComponentEntry>((c) => c.location),
                  { header: "Package URL", value: (c) => c.purl, width: 50 },
                ]}
              />
            </>
          }
        />

        {isLoading ? (
          <LoadingBlock label="Loading components" />
        ) : !data || data.items.length === 0 ? (
          <EmptyState title="No components match" hint="Try clearing the search or choosing All packages." />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th onSort={() => sort.toggle("name")} sorted={sort.stateOf("name")}>
                      Package
                    </Th>
                    <Th onSort={() => sort.toggle("version")} sorted={sort.stateOf("version")} width="180px">
                      Version
                    </Th>
                    <Th onSort={() => sort.toggle("ecosystem")} sorted={sort.stateOf("ecosystem")} width="120px">
                      Ecosystem
                    </Th>
                    <Th width="320px">Location</Th>
                    <Th onSort={() => sort.toggle("purl")} sorted={sort.stateOf("purl")}>
                      Package URL
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((c) => (
                    <Tr key={c.id}>
                      <Td>
                        {/* Cross-links into global search: "who else ships this?" */}
                        <Link
                          to={`/search?name=${encodeURIComponent(c.name)}&match=exact`}
                          className="font-medium text-accent hover:underline"
                          title={`Find every project using ${c.name}`}
                        >
                          {c.name}
                        </Link>
                      </Td>
                      <Td className="nums font-mono text-xs text-text-muted">
                        {c.version ?? <span className="text-text-faint">unknown</span>}
                      </Td>
                      <Td>
                        <span className="rounded bg-neutral-subtle px-1.5 py-0.5 font-mono text-[11px] text-text-muted">
                          {c.ecosystem}
                        </span>
                      </Td>
                      <Td>
                        <ComponentLocationCell
                          location={c.location}
                          extracted={data.locationsExtractedAt != null}
                          dependantsExtracted={data.dependenciesExtractedAt != null}
                        />
                      </Td>
                      <Td className="" title={c.purl ?? undefined}>
                        {c.purl ? <Mono>{c.purl}</Mono> : <span className="text-text-faint">-</span>}
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
            <Pagination
              page={data.page}
              pageSize={data.pageSize}
              total={data.total}
              totalPages={data.totalPages}
              onPageChange={(page) => setState({ page })}
              isFetching={isFetching}
            />
          </>
        )}
      </Card>
    </>
  );
}

/**
 * What the most recent build changed, against the build before it.
 *
 * The empty parameters are the point: with no `fromScanId` or `toScanId` the
 * API compares the latest scan with its immediate predecessor, which is the
 * question ninety percent of visitors have.
 */
function ChangesTab({ projectId }: { projectId: string }) {
  const { data, isLoading, error } = useProjectDiff(projectId, {});

  if (isLoading) return <LoadingBlock label="Comparing builds" />;

  // A 400 here is expected and informative - a project with a single scan
  // has nothing to compare against - so it is rendered as an explanation rather
  // than as a failure with a retry button.
  if (error) {
    return (
      <Card>
        <EmptyState
          title="Nothing to compare"
          hint={error instanceof Error ? error.message : "This project has fewer than two scans."}
        />
      </Card>
    );
  }

  if (!data) return null;
  return <DiffView diff={data} />;
}

/**
 * Everything this project has ever shipped that its current build does not.
 *
 * This is the requirement that justifies retaining scan history indefinitely:
 * "package X was used before (last seen in build #N, on date D) but is not
 * present in the current build."
 */
function RemovedTab({
  projectId,
  projectName,
  state,
  setState,
}: {
  projectId: string;
  projectName: string;
  state: DetailState;
  setState: (patch: Partial<DetailState>) => void;
}) {
  const [searchInput, setSearchInput] = useState("");
  const debounced = useDebounced(searchInput, 300);

  const params = useMemo(
    () => ({
      search: debounced || undefined,
      ignoreVersion: state.ignoreVersion ? "true" : undefined,
      sortBy: state.removedSortBy,
      sortDir: state.removedSortDir,
      page: state.removedPage,
      pageSize: 50,
    }),
    [debounced, state.ignoreVersion, state.removedSortBy, state.removedSortDir, state.removedPage],
  );

  const { data, isLoading, isFetching, error, refetch } = useRemovedComponents(projectId, params);
  /*
    Its own sort keys in the URL (`removedSortBy`), not shared with the current-components
    table. The two tables are on sibling tabs with different columns, and one shared key
    would mean opening this tab silently re-sorted the other.
  */
  const sort = useServerSort(
    removedComponentSort,
    { sortBy: state.removedSortBy, sortDir: state.removedSortDir },
    (patch) =>
      setState({
        ...(patch.sortBy ? { removedSortBy: patch.sortBy } : {}),
        ...(patch.sortDir ? { removedSortDir: patch.sortDir } : {}),
      }),
  );

  return (
    <>
      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}
      <Card>
        <CardHeader
          title="Packages No Longer In The Current Build"
          subtitle={
            data
              ? `${formatNumber(data.total)} package${data.total === 1 ? "" : "s"} shipped at some point but absent from the latest scan`
              : undefined
          }
          actions={
            <>
              <div className="w-52">
                <TextInput
                  value={searchInput}
                  onChange={setSearchInput}
                  placeholder="Filter packages…"
                  ariaLabel="Filter removed packages by name"
                />
              </div>
              <Checkbox
                checked={state.ignoreVersion}
                onChange={(v) => setState({ ignoreVersion: v, removedPage: 1 })}
                label="Hide version upgrades"
              />
              <ExportTableButton
                title="Removed packages"
                filename={`${projectName}-removed-packages`}
                fetchRows={(progress) =>
                  fetchAllPages<RemovedComponent>(projectApi(projectId, "/removed-components"), params, progress)
                }
                columns={[
                  { header: "Package", value: (c) => c.name, width: 32 },
                  { header: "Version", value: (c) => c.version, width: 18 },
                  { header: "Ecosystem", value: (c) => c.ecosystem, width: 12 },
                  { header: "Last Seen", value: (c) => exportDate(c.lastSeenAt), width: 18 },
                  { header: "Last Seen In Build", value: (c) => c.lastSeenBuildNumber, width: 16 },
                  { header: "Package URL", value: (c) => c.purl, width: 50 },
                ]}
              />
            </>
          }
        />

        <div className="border-b border-border-base px-4 py-2 text-xs text-text-muted">
          {state.ignoreVersion
            ? "Showing only packages with no remaining version - a package that was merely upgraded is hidden."
            : "Showing every package-and-version that has left, including versions replaced by an upgrade. Useful when tracking one known-bad release."}
        </div>

        {isLoading ? (
          <LoadingBlock label="Loading history" />
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            title={data?.latestScanId ? "Nothing has been dropped" : "No scans yet"}
            hint={
              data?.latestScanId
                ? "Every package this project has ever shipped is still in its current build."
                : "This view compares scan history against the current build, so it needs at least one scan."
            }
          />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th onSort={() => sort.toggle("name")} sorted={sort.stateOf("name")}>
                      Package
                    </Th>
                    <Th onSort={() => sort.toggle("version")} sorted={sort.stateOf("version")} width="180px">
                      Version
                    </Th>
                    <Th onSort={() => sort.toggle("ecosystem")} sorted={sort.stateOf("ecosystem")} width="120px">
                      Ecosystem
                    </Th>
                    <Th onSort={() => sort.toggle("lastSeenAt")} sorted={sort.stateOf("lastSeenAt")} width="220px">
                      Last Seen In
                    </Th>
                    <Th onSort={() => sort.toggle("purl")} sorted={sort.stateOf("purl")}>
                      Package URL
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((c) => (
                    <Tr key={c.id}>
                      <Td>
                        <PackageLink name={c.name} />
                      </Td>
                      <Td className="nums font-mono text-xs text-text-muted">{c.version ?? "unknown"}</Td>
                      <Td>
                        <EcosystemBadge ecosystem={c.ecosystem} />
                      </Td>
                      <Td>
                        <LastSeen
                          scanId={c.lastSeenScanId}
                          buildNumber={c.lastSeenBuildNumber}
                          at={c.lastSeenAt}
                        />
                      </Td>
                      <Td className="" title={c.purl ?? undefined}>
                        {c.purl ? <Mono>{c.purl}</Mono> : <span className="text-text-faint">-</span>}
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
            <Pagination
              page={data.page}
              pageSize={data.pageSize}
              total={data.total}
              totalPages={data.totalPages}
              onPageChange={(removedPage) => setState({ removedPage })}
              isFetching={isFetching}
            />
          </>
        )}
      </Card>
    </>
  );
}

/**
 * Findings for this project's current build.
 *
 * Computed live against today's database rather than read from a record frozen at scan
 * time, which is why a project scanned months ago still shows a CVE published this
 * morning.
 */
function VulnerabilitiesTab({
  projectId,
  enabled,
  isAdmin,
  view,
  onViewChange,
}: {
  projectId: string;
  enabled: boolean;
  isAdmin: boolean;
  view: (typeof VULN_VIEWS)[number];
  onViewChange: (view: (typeof VULN_VIEWS)[number]) => void;
}) {
  const [filters, setFilters] = useState<FindingsFilters>(DEFAULT_FINDINGS_FILTERS);
  const params = useMemo(() => findingsParams(filters), [filters]);
  const findingsSort = useFindingsSort(filters, (patch) => setFilters((f) => ({ ...f, ...patch })));
  const { data, isLoading, isFetching, error, refetch } = useProjectVulnerabilities(
    projectId,
    params,
    enabled,
  );

  // Before the early return: every hook runs on every render, or React stops with error 310 when
  // the scanning switch turns on after the first render (opening this tab from a link).
  // Whether this person may accept a risk here (an administrator, or a lead of its squad).
  const plan = useActionPlan(projectId);

  if (!enabled) return <ScanningDisabledNotice what="Vulnerability findings" isAdmin={isAdmin} />;

  /*
    The view sits in the URL, so a link to "the upgrades for this service" opens on them. The
    scope is shared by both views on purpose: narrowing to the base image and switching to
    recommendations should show the base image's upgrades, not quietly widen back out.
  */
  const viewSwitch = (
    <div role="tablist" aria-label="Vulnerability views" className="mb-3 flex gap-1 rounded-md bg-bg-subtle p-1 sm:w-fit">
      {(
        [
          ["findings", "All vulnerabilities"],
          ["recommendations", "Recommendations"],
        ] as const
      ).map(([id, label]) => (
        <button
          key={id}
          type="button"
          role="tab"
          aria-selected={view === id}
          onClick={() => onViewChange(id)}
          className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
            view === id ? "bg-bg-raised text-text-base shadow-sm" : "text-text-muted hover:text-text-base"
          }`}
        >
          {label}
        </button>
      ))}
    </div>
  );

  if (view === "recommendations") {
    return (
      <>
        {viewSwitch}
        <FixRecommendationsCard
          projectId={projectId}
          scope={filters.scope}
          onScopeChange={(scope) => setFilters((prev) => ({ ...prev, scope, page: 1 }))}
        />
      </>
    );
  }

  return (
    <>
      {viewSwitch}
      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}
      <FindingsCard
        title="Vulnerabilities in the current build"
        hint="Matched against the installed vulnerability database. Application dependencies and base-image packages are counted separately - the base image usually contributes far more findings, and it is fixed by a rebuild rather than a dependency change."
        filters={filters}
        onChange={(patch) => setFilters((prev) => ({ ...prev, ...patch }))}
        exportFrom={{ path: projectApi(projectId, "/vulnerabilities"), filename: "findings" }}
      >
        {data ? <BreakdownTiles breakdown={data.breakdown} /> : null}
        <FindingsTable
          sort={findingsSort}
          data={data}
          isLoading={isLoading}
          isFetching={isFetching}
          projectId={projectId}
          canAcceptRisk={plan.data?.canAcceptRisk === true}
          onPageChange={(page) => setFilters((prev) => ({ ...prev, page }))}
        />
      </FindingsCard>
    </>
  );
}

/**
 * One side of a build (its own libraries, or its runtime image): its package count and the
 * findings to show for it, with the hover text that explains where they came from.
 *
 * The current build's findings are against today's database. A replaced build shows the counts
 * saved when the next build took over - what it carried while it ran. Its count against today's
 * database is on hover, because an old build no longer runs and that figure only grows as new
 * CVEs are published. Medium and low are on hover too.
 */
function buildSide(scan: ScanSummary, side: "app" | "os"): { packages: number | undefined; counts: SeverityCounts | null; title: string } {
  const packages = scan.packages?.[side];
  const vulns = scan.vulnerabilities;
  const label = side === "app" ? "Application" : "Runtime image";
  const full = (c: SeverityCounts) => `${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low`;
  if (!vulns) return { packages, counts: null, title: `${label}: not matched against a vulnerability database yet.` };
  if (scan.isLatest) {
    const counts = vulns.today[side];
    return { packages, counts, title: `${label}, current build, against today's database: ${full(counts)}` };
  }
  const then = vulns.whenReplaced?.[side];
  if (then) {
    return {
      packages,
      counts: then,
      title: `${label}, when replaced${vulns.replacedAt ? ` (${formatDateTime(vulns.replacedAt)})` : ""}: ${full(then)}
Against today's database: ${full(vulns.today[side])}`,
    };
  }
  return { packages, counts: null, title: `${label}: not saved when this build was replaced. Against today's database: ${full(vulns.today[side])}` };
}

/**
 * One side of a build as three cells - packages, critical, high - under its "Application" or
 * "Runtime image" heading, the same grouping as the Overview. The first cell rules the group off.
 */
function BuildSideCells({ scan, side, severities }: { scan: ScanSummary; side: "app" | "os"; severities: ColumnSeverity[] }) {
  const { packages, counts, title } = buildSide(scan, side);
  return (
    <>
      <Td align="right" className="nums border-l text-text-muted" detail="skip">
        {packages === undefined ? "-" : formatNumber(packages)}
      </Td>
      <SeverityCells severities={severities} counts={counts} title={title} detail="skip" />
    </>
  );
}

const POPUP_SEVERITY_NAME = { critical: "Critical", high: "High", medium: "Medium", low: "Low" } as const;

/**
 * The row popup's Vulnerabilities tile: the application and the runtime image side by side, each
 * with its packages and the severities the tables show (the administrator's setting). A side
 * with no figures shows "-" rather than zeros.
 */
function BuildVulnerabilities({ scan, severities }: { scan: ScanSummary; severities: ColumnSeverity[] }) {
  const app = buildSide(scan, "app");
  const os = buildSide(scan, "os");
  const vulns = scan.vulnerabilities;
  const when = !vulns
    ? "Not checked against a vulnerability database yet."
    : scan.isLatest
      ? "Current build, against today's database."
      : vulns.whenReplaced
        ? `As saved when the next build replaced it${vulns.replacedAt ? `, ${formatDateTime(vulns.replacedAt)}` : ""}.`
        : "Not saved when the next build replaced it.";
  const n = (v: number | undefined | null, tone = "") => (
    <span className={`nums text-right ${v ? tone || "text-text-base" : "text-text-faint"}`}>{v === undefined || v === null ? "-" : formatNumber(v)}</span>
  );
  const total = (c: SeverityCounts | null) => (c ? severities.reduce((sum, sev) => sum + c[sev], 0) : null);
  return (
    <span className="block">
      <span className="grid grid-cols-[auto_auto_auto] items-baseline justify-start gap-x-6 gap-y-1">
        <span />
        <span className="text-right text-[11px] text-text-muted">Application</span>
        <span className="text-right text-[11px] text-text-muted">Runtime image</span>
        <span className="text-text-muted">Packages</span>
        {n(app.packages)}
        {n(os.packages)}
        <span className="col-span-full my-0.5 border-t border-border-base" />
        {severities.map((sev) => (
          <span key={sev} className="contents">
            <span className="text-text-muted">{POPUP_SEVERITY_NAME[sev]}</span>
            {app.counts ? n(app.counts[sev], sev === "critical" || sev === "high" ? "font-semibold text-text-base" : "") : n(null)}
            {os.counts ? n(os.counts[sev], sev === "critical" || sev === "high" ? "font-semibold text-text-base" : "") : n(null)}
          </span>
        ))}
        <span className="col-span-full my-0.5 border-t border-border-base" />
        <span className="text-text-muted">Total</span>
        {n(total(app.counts), "font-semibold text-text-base")}
        {n(total(os.counts), "font-semibold text-text-base")}
      </span>
      <span className="mt-2 block text-xs font-normal text-text-faint">{when}</span>
    </span>
  );
}

const HISTORY_GROUP_HEAD =
  "border-b border-l border-border-base bg-bg-subtle px-3 pt-2 pb-1 text-center text-[11px] font-semibold tracking-wide text-text-base uppercase";

function HistoryTab({
  projectId,
  projectName,
  isAdmin,
  page,
  sortBy,
  sortDir,
  setState,
}: {
  projectId: string;
  projectName: string;
  isAdmin: boolean;
  page: number;
  sortBy: (typeof scanHistorySort)["fields"][number];
  sortDir: SortDirection;
  setState: (patch: Partial<DetailState>) => void;
}) {
  const params = useMemo(() => ({ page, pageSize: 50, sortBy, sortDir }), [page, sortBy, sortDir]);
  const { data, isLoading, isFetching, error, refetch } = useProjectScans(projectId, params);
  const severities = useShownSeverities();
  const [uploading, setUploading] = useState(false);
  /*
    The build queued for deletion, held as the whole row rather than its id.

    The confirmation has to name what it is about to destroy - the date, the build
    number, how many components it recorded - and after the delete succeeds that row
    is gone from the refetched list. Keeping a copy is what lets the dialog describe
    the build rather than say "this scan".
  */
  const [deleteTarget, setDeleteTarget] = useState<ScanSummary | null>(null);
  const deleteScan = useDeleteScan();
  const sort = useServerSort(
    scanHistorySort,
    { sortBy, sortDir },
    (patch) =>
      setState({
        ...(patch.sortBy ? { scanSortBy: patch.sortBy } : {}),
        ...(patch.sortDir ? { scanSortDir: patch.sortDir } : {}),
      }),
  );

  return (
    <>
      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}
      <Card>
        <CardHeader
          title="Scan History"
          hint="Every build that submitted an SBOM. Nothing is trimmed automatically; select a build to see the components it shipped. Each build is split into the application's own packages and its runtime image, with critical and high findings for each: for the current build against today's database, for an older build as saved when the next build replaced it. Hover a count for medium, low and both figures."
          actions={
            <>
              <Button size="sm" variant="primary" onClick={() => setUploading(true)}>
                Upload SBOM
              </Button>
              <ExportTableButton
                title="Scan history"
                filename={`${projectName}-scan-history`}
                fetchRows={(progress) => fetchAllPages<ScanSummary>(projectApi(projectId, "/scans"), params, progress)}
                columns={[
                  { header: "Scanned", value: (s) => exportDate(s.createdAt), width: 18 },
                  { header: "Current Build", value: (s) => (s.isLatest ? "yes" : "no"), width: 12 },
                  { header: "App Packages", value: (s) => s.packages?.app ?? null, width: 12 },
                  { header: "Image Packages", value: (s) => s.packages?.os ?? null, width: 14 },
                  ...severityColumns<ScanSummary>("App today", (s) => s.vulnerabilities?.today.app),
                  ...severityColumns<ScanSummary>("Image today", (s) => s.vulnerabilities?.today.os),
                  ...severityColumns<ScanSummary>("App when replaced", (s) => s.vulnerabilities?.whenReplaced?.app),
                  ...severityColumns<ScanSummary>("Image when replaced", (s) => s.vulnerabilities?.whenReplaced?.os),
                  { header: "Runs On", value: (s) => s.platform.summary, width: 32 },
                  { header: "Image", value: (s) => s.imageRef, width: 50 },
                  { header: "Source", value: (s) => s.source, width: 10 },
                  { header: "Uploaded By", value: (s) => s.uploadedByEmail, width: 24 },
                  { header: "SBOM Bytes", value: (s) => s.sbomSizeBytes, width: 12 },
                ]}
              />
            </>
          }
        />
        {isLoading ? (
          <LoadingBlock label="Loading scan history" />
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            title="No scans recorded"
            hint="Nothing has posted an SBOM for this project yet. A CI pipeline will populate this automatically, or you can upload one now with the button above."
          />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  {/* The same grouping as the Overview: each side's packages and its critical and high findings. */}
                  <tr>
                    <th className="border-b border-border-base bg-bg-subtle" />
                    <th colSpan={1 + severities.length} className={HISTORY_GROUP_HEAD} title="The application's own dependencies">
                      Application
                    </th>
                    <th colSpan={1 + severities.length} className={HISTORY_GROUP_HEAD} title="The runtime (base) image the application is built on">
                      Runtime image
                    </th>
                    <th colSpan={isAdmin ? 3 : 2} className="border-b border-l border-border-base bg-bg-subtle" />
                  </tr>
                  <tr>
                    <Th onSort={() => sort.toggle("scannedAt")} sorted={sort.stateOf("scannedAt")} width="170px">
                      Scanned
                    </Th>
                    {(["app", "os"] as const).map((side) => (
                      <Fragment key={side}>
                        <Th align="right" width="60px" className="border-l">
                          <span title="Packages" className="normal-case">PKGs</span>
                        </Th>
                        <SeverityHeads severities={severities} narrow={severities.length > 2} />
                      </Fragment>
                    ))}
                    <Th className="border-l" onSort={() => sort.toggle("imageRef")} sorted={sort.stateOf("imageRef")}>
                      Image
                    </Th>
                    <Th align="right" width="90px">
                      SBOM
                    </Th>
                    {/* Unlabelled: a "Delete" heading over a column of buttons reads as
                        an instruction rather than a description of what is below it. */}
                    {isAdmin ? <Th width="80px" /> : null}
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((scan) => (
                    <Tr key={scan.id}>
                      <Td title={formatDateTime(scan.createdAt)}>
                        {/*
                          Timestamp and badges on separate lines. Inline, the date
                          wrapped mid-string to make room for them - "Aug 12, 2026,
                          11:51" / "AM current manual" - and a second badge made
                          that worse rather than rarer.
                        */}
                        <Link
                          to={`/scans/${scan.id}`}
                          className="block whitespace-nowrap text-accent hover:underline"
                        >
                          <ScanDate iso={scan.createdAt} />
                        </Link>
                        {/* The row popup: the image, the vulnerabilities of both sides, the SBOM. */}
                        <span data-detail-part="left" data-detail-label="Image" hidden>
                          <Mono>{scan.imageRef ?? "-"}</Mono>
                        </span>
                        <span data-detail-part="left" data-detail-label="Vulnerabilities" hidden>
                          <BuildVulnerabilities scan={scan} severities={severities} />
                        </span>
                        <span data-detail-part="left" data-detail-label="SBOM" hidden>
                          <a
                            href={`/api/v1/scans/${scan.id}/raw`}
                            download
                            className="text-accent hover:underline"
                            title="Download the SBOM exactly as this build uploaded it."
                          >
                            {formatBytes(scan.sbomSizeBytes)}
                          </a>
                        </span>
                        {scan.source === "manual" ? (
                          <span className="mt-0.5 flex flex-wrap gap-1">
                            {/*
                              Only manual uploads are badged. CI is the overwhelming
                              default and labelling it too would be noise on every
                              row, but a hand-uploaded build that looked identical
                              to a pipeline's would misrepresent where the data came
                              from.
                            */}
                            <ScanSourceBadge
                              source={scan.source}
                              uploadedByEmail={scan.uploadedByEmail}
                            />
                          </span>
                        ) : null}
                      </Td>
                      <BuildSideCells scan={scan} side="app" severities={severities} />
                      <BuildSideCells scan={scan} side="os" severities={severities} />
                      <Td className="border-l" title={scan.imageRef ?? undefined} detail="skip">
                        <Mono>{scan.imageRef ?? "-"}</Mono>
                      </Td>
                      {/*
                        The size doubles as the download rather than earning its own column:
                        the cell already exists to describe the artifact, so making it the
                        handle for it adds an action without adding width.

                        Deliberately not beside Delete. That column is admin-only, and anyone
                        who can see a build should be able to take its SBOM - putting the two
                        together would either hide this from non-admins or give the column
                        different contents per role. It also keeps the destructive button
                        alone, instead of one click away from a harmless one.

                        A plain anchor, not a router Link: the response carries
                        Content-Disposition, so the browser has to handle the navigation
                        rather than the SPA intercepting it. Same reason as ScanDetailPage.
                      */}
                      <Td align="right" className="nums" detail="skip">
                        <a
                          href={`/api/v1/scans/${scan.id}/raw`}
                          download
                          className="text-accent hover:underline"
                          title="Download the SBOM exactly as this build uploaded it."
                        >
                          {formatBytes(scan.sbomSizeBytes)}
                        </a>
                      </Td>
                      {isAdmin ? (
                        <Td align="right">
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              // Clears a failure left over from a previous attempt, so the
                              // dialog does not open already showing someone else's error.
                              deleteScan.reset();
                              setDeleteTarget(scan);
                            }}
                            title={
                              scan.isLatest
                                ? "Delete this build. It is the project's current state, so the build before it becomes current."
                                : "Delete this build from the history."
                            }
                          >
                            Delete
                          </Button>
                        </Td>
                      ) : null}
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
            <Pagination
              page={data.page}
              pageSize={data.pageSize}
              total={data.total}
              totalPages={data.totalPages}
              onPageChange={(historyPage) => setState({ historyPage })}
              isFetching={isFetching}
            />
          </>
        )}
      </Card>

      <UploadSbomModal
        open={uploading}
        onClose={() => setUploading(false)}
        projectId={projectId}
        projectName={projectName}
      />

      <DeleteScanModal
        scan={deleteTarget}
        projectName={projectName}
        isOnlyScan={deleteTarget !== null && (data?.total ?? 0) <= 1}
        busy={deleteScan.isPending}
        error={deleteScan.error}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (!deleteTarget) return;
          deleteScan.mutate(
            { scanId: deleteTarget.id, projectId },
            { onSuccess: () => setDeleteTarget(null) },
          );
        }}
      />
    </>
  );
}
