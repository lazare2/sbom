import { environmentApi, projectPath } from "../lib/projectPaths.ts";
import { api } from "../lib/api.ts";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import type { ProjectInstanceStatus, AttributeDefinition, ProjectInEnvironment, PlatformBreakdown } from "@sbom/shared";
import { projectSort, sortDirections } from "@sbom/shared";
import { useServerSort } from "../lib/useSort.ts";
import {
  useProjects,
  useAttributeDefinitions,
  useGroups,
  useAttributeValues,
  usePlatformBreakdown,
} from "../lib/queries.ts";
import { osLabel, PlatformChips, runtimeLabel } from "../components/Platform.tsx";
import { formatDateTime, formatNumber, formatRelative, humanizeKey } from "../lib/format.ts";
import { readBool, readEnum, readEnumList, readNumber, readString, readStringList, useUrlState } from "../lib/useUrlState.ts";
import { useDebounced } from "../lib/useDebounced.ts";
import { FilterBar, FilterField, PanelSection, type FilterChip } from "../components/FilterBar.tsx";
import { MultiSelect } from "../components/MultiSelect.tsx";
import { SeverityCells, SeverityHeads, useShownSeverities, type ColumnSeverity } from "../components/Severity.tsx";
import { attributeText, ExportTableButton, exportDate, exportList, fetchAllPages, FullListsProvider } from "../components/ExportTable.tsx";
import {
  Badge,
  Button,
  Card,
  Checkbox,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Pagination,
  PageHeader,
  StatusBadge,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,

} from "../components/ui.tsx";

const ALL_STATUSES = ["active", "inactive", "pending_confirmation"] as const;
// From the shared declaration, so the headers and the API's validation cannot disagree
// about which columns are sortable.
const SORT_FIELDS = projectSort.fields;
const DIRECTIONS = sortDirections;


/**
 * Default status filter mirrors the API's own default: active plus unconfirmed.
 * Inactive projects are excluded until asked for, but unconfirmed ones are
 * visible to everyone - a scan from an unrecognised repo should be discoverable
 * immediately rather than waiting on an admin.
 */
const DEFAULTS = {
  search: "",
  status: ["active", "pending_confirmation"] as ProjectInstanceStatus[],
  tribe: [] as string[],
  squad: [] as string[],
  owner: [] as string[],
  severity: [] as string[],
  /** Group membership filter, by id. See the note on `group` in the shared query schema. */
  group: [] as string[],
  /** Admin-defined attributes, as `key:value`; values of one key are alternatives. */
  attr: [] as string[],
  /**
   * Platform filters, matched against each project's CURRENT build. Held as
   * one combined string per axis (`alpine|3.20`) so a single select can offer
   * both "any Alpine" and "Alpine 3.20" without needing two controls.
   */
  os: [] as string[],
  runtime: [] as string[],
  staleOnly: false,
  sortBy: projectSort.defaultField,
  sortDir: projectSort.defaultDirection,
  /** Which attribute `sortBy=attribute` refers to. */
  sortAttribute: "",
  page: 1,
};

const urlSpec = {
  defaults: DEFAULTS,
  parse: (params: URLSearchParams) => ({
    search: readString(params, "search"),
    status: readEnumList(params, "status", ALL_STATUSES, DEFAULTS.status),
    tribe: readStringList(params, "tribe"),
    squad: readStringList(params, "squad"),
    owner: readStringList(params, "owner"),
    severity: readStringList(params, "severity"),
    group: readStringList(params, "group"),
    attr: readStringList(params, "attr"),
    // Accepts `?os=alpine` (from a chip link elsewhere in the app), `?os=alpine|3.20`, and the
    // older `?os=alpine&osVersion=3.20`, because bookmarks and the detail-page chips use them.
    os: withVersion(readStringList(params, "os"), params.get("osVersion")),
    runtime: withVersion(readStringList(params, "runtime"), params.get("runtimeVersion")),
    staleOnly: readBool(params, "staleOnly"),
    sortBy: readEnum(params, "sortBy", SORT_FIELDS, projectSort.defaultField),
    sortDir: readEnum(params, "sortDir", DIRECTIONS, projectSort.defaultDirection),
    sortAttribute: readString(params, "sortAttribute"),
    page: readNumber(params, "page", 1),
  }),
};

/** Folds a legacy `osVersion` / `runtimeVersion` parameter into a single-value list. */
function withVersion(values: string[], version: string | null): string[] {
  return version && values.length === 1 && !values[0]!.includes("|") ? [`${values[0]}|${version}`] : values;
}

export function ProjectsPage() {
  const { state, setState, reset } = useUrlState(urlSpec);

  // Local mirror so typing stays instant while the request is debounced.
  const [searchInput, setSearchInput] = useState(state.search);
  const debouncedSearch = useDebounced(searchInput, 300);

  useEffect(() => {
    if (debouncedSearch !== state.search) setState({ search: debouncedSearch });
  }, [debouncedSearch, state.search, setState]);

  // Keeps the input in sync when the URL changes from outside (back button, reset).
  useEffect(() => {
    setSearchInput(state.search);
  }, [state.search]);

  const queryParams = useMemo(
    () => ({
      search: state.search || undefined,
      status: state.status,
      tribe: state.tribe,
      squad: state.squad,
      owner: state.owner,
      severity: state.severity,
      group: state.group,
      attr: state.attr,
      os: state.os,
      runtime: state.runtime,
      staleOnly: state.staleOnly || undefined,
      sortBy: state.sortBy,
      sortDir: state.sortDir,
      page: state.page,
      pageSize: 50,
    }),
    [state],
  );

  const { data, isLoading, isFetching, error, refetch } = useProjects(queryParams);
  // Critical and High, plus Medium and Low when an administrator shows them (Admin > Scanning > Vulnerabilities).
  const vulnColumns = useShownSeverities();
  const { data: definitions } = useAttributeDefinitions();
  const tribes = useAttributeValues("tribe");
  const squads = useAttributeValues("squad");
  const owners = useAttributeValues("owner");
  const severities = useAttributeValues("severity");
  // Filter options come from what actually exists in current builds, so the
  // dropdown never offers a distro nothing runs, nor omits one that something does.
  const platforms = usePlatformBreakdown();
  /*
    Every group, not a page of them: this feeds a <select>, and a paginated dropdown that
    silently omits the group someone is looking for is worse than a long one.
  */
  const groups = useGroups({ pageSize: 200 });


  function toggleStatus(status: ProjectInstanceStatus) {
    const next = state.status.includes(status)
      ? state.status.filter((s) => s !== status)
      : [...state.status, status];
    // Never allow an empty status set: it would show nothing and read as a bug.
    setState({ status: next.length > 0 ? next : DEFAULTS.status });
  }

  const sort = useServerSort(projectSort, state, setState);

  /*
    Attribute columns share one sort field and are distinguished by `sortAttribute`, so
    they need their own toggle: `useServerSort` compares on `sortBy` alone and would treat
    a click on Owner while sorted by Squad as "same column, reverse it".
  */
  function sortByAttribute(key: string) {
    const active = state.sortBy === "attribute" && state.sortAttribute === key;
    if (active) {
      setState({ sortDir: state.sortDir === "asc" ? "desc" : "asc" });
    } else {
      setState({ sortBy: "attribute", sortAttribute: key, sortDir: "asc" });
    }
  }

  const attributeSortState = (key: string) =>
    state.sortBy === "attribute" && state.sortAttribute === key ? state.sortDir : false;

  // Falls back to a humanised key rather than the raw key, so the filter labels
  // never flash as lower_snake_case while the definitions request is in flight.
  const labelFor = (key: string) => definitions?.find((d) => d.key === key)?.label ?? humanizeKey(key);

  const statusChanged =
    state.status.length !== DEFAULTS.status.length || !state.status.every((s) => DEFAULTS.status.includes(s));
  const hasFilters =
    state.search !== "" ||
    [state.tribe, state.squad, state.owner, state.severity, state.group, state.attr, state.os, state.runtime].some(
      (l) => l.length > 0,
    ) ||
    state.staleOnly ||
    statusChanged;

  /*
    Hosting (where the project runs: Kubernetes, a cloud, a server) sits on the bar. It is
    an admin-defined attribute, found by its label so renaming its key cannot hide it.
  */
  const hosting = definitions?.find((d) => d.isActive && /^(hosting|platform)$/i.test(d.label.trim()));
  const otherAttributes = (definitions ?? []).filter(
    (d) => d.isActive && d.id !== hosting?.id && !["tribe", "squad", "owner", "severity"].includes(d.key),
  );
  const attrValues = (key: string) =>
    state.attr.filter((p) => p.startsWith(key + ":")).map((p) => p.slice(key.length + 1));
  const setAttrValues = (key: string, values: string[]) =>
    setState({ attr: [...state.attr.filter((p) => !p.startsWith(key + ":")), ...values.map((v) => `${key}:${v}`)], page: 1 });

  const groupName = (id: string) => groups.data?.items.find((g) => g.id === id)?.name ?? id;
  const osOptions = osFilterOptions(platforms.data);
  const runtimeOptions = runtimeFilterOptions(platforms.data);
  const optionLabel = (options: Array<{ value: string; label: string }>) => (v: string) =>
    options.find((o) => o.value === v)?.label.trim() ?? v;
  const set = (patch: Partial<typeof state>) => setState({ ...patch, page: 1 });

  const list = (id: string, label: string, values: string[], clear: Partial<typeof state>, show: (v: string) => string = (v) => v): FilterChip[] =>
    values.length > 0 ? [{ id, label, value: values.map(show).join(", "), onRemove: () => set(clear) }] : [];
  const chips: FilterChip[] = [
    ...(state.search ? [{ id: "search", label: "Search", value: state.search, onRemove: () => set({ search: "" }) }] : []),
    ...list("tribe", labelFor("tribe"), state.tribe, { tribe: [] }),
    ...list("squad", labelFor("squad"), state.squad, { squad: [] }),
    ...list("owner", labelFor("owner"), state.owner, { owner: [] }),
    ...list("severity", labelFor("severity"), state.severity, { severity: [] }),
    ...list("group", "Group", state.group, { group: [] }, groupName),
    ...list("os", "Operating system", state.os, { os: [] }, optionLabel(osOptions)),
    ...list("runtime", "Runtime", state.runtime, { runtime: [] }, optionLabel(runtimeOptions)),
    ...[...new Set(state.attr.map((p) => p.slice(0, p.indexOf(":"))))].map((key) => ({
      id: "attr-" + key,
      label: labelFor(key),
      value: attrValues(key).join(", "),
      onRemove: () => setAttrValues(key, []),
    })),
    ...(statusChanged
      ? [{ id: "status", label: "Show", value: state.status.map(statusLabel).join(", "), onRemove: () => set({ status: DEFAULTS.status }) }]
      : []),
    ...(state.staleOnly ? [{ id: "stale", label: "Builds", value: "No recent build only", onRemove: () => set({ staleOnly: false }) }] : []),
  ];
  // Search, tribe, squad and hosting are on the bar; everything else counts on the button.
  const panelCount =
    chips.length - chips.filter((c) => ["search", "tribe", "squad"].includes(c.id) || c.id === "attr-" + hosting?.key).length;
  const names = (values: string[] | undefined) =>
    [...new Set((values ?? []).flatMap((v) => v.split(",").map((x) => x.trim())).filter(Boolean))].sort((a, b) => a.localeCompare(b));

  return (
    <FullListsProvider fetchFull={() => api.getFull("/dashboard/platforms")}>
    <>
      <PageHeader
        title="Projects"
        subtitle={
          data
            ? `${formatNumber(data.total)} project${data.total === 1 ? "" : "s"}`
            : "Loading inventory…"
        }
        actions={
          <ExportTableButton
            title="Projects"
            filename="projects"
            fetchRows={(progress) => fetchAllPages<ProjectInEnvironment>(environmentApi("/projects"), queryParams, progress)}
            columns={[
              { header: "Project", value: (a) => a.name, width: 36 },
              { header: "Groups", value: (a) => exportList(a.groups.map((g) => g.name)), width: 24 },
              { header: "Stale", value: (a) => (a.isStale ? "yes" : "no"), width: 8 },
              { header: labelFor("squad"), value: (a) => attributeText(a.attributes.squad) },
              { header: labelFor("tribe"), value: (a) => attributeText(a.attributes.tribe) },
              { header: labelFor("severity"), value: (a) => attributeText(a.attributes.severity) },
              { header: "Runs On", value: (a) => a.platform?.summary ?? null, width: 32 },
              { header: "Components", value: (a) => a.latestComponentCount, width: 12 },
              { header: "Critical", value: (a) => a.vulnerabilities?.critical ?? null, width: 9 },
              { header: "High", value: (a) => a.vulnerabilities?.high ?? null, width: 9 },
              { header: "Medium", value: (a) => a.vulnerabilities?.medium ?? null, width: 9 },
              { header: "Low", value: (a) => a.vulnerabilities?.low ?? null, width: 9 },
              { header: "Last Scan", value: (a) => exportDate(a.lastScanAt), width: 18 },
            ]}
          />
        }
      />

      <FilterBar
        search={
          <FilterField label="Search by name">
            <TextInput ariaLabel="Search by name" value={searchInput} onChange={setSearchInput} placeholder="payments-api" />
          </FilterField>
        }
        quick={
          <>
            <FilterField label={labelFor("tribe")} className="w-[160px]">
              <MultiSelect label={labelFor("tribe") + "s"} options={names(tribes.data)} selected={state.tribe} onChange={(tribe) => set({ tribe })} />
            </FilterField>
            <FilterField label={labelFor("squad")} className="w-[160px]">
              <MultiSelect label={labelFor("squad") + "s"} options={names(squads.data)} selected={state.squad} onChange={(squad) => set({ squad })} />
            </FilterField>
            {hosting ? (
              <FilterField label={hosting.label} className="w-[160px]">
                <AttributeMultiSelect definition={hosting} selected={attrValues(hosting.key)} onChange={(v) => setAttrValues(hosting.key, v)} />
              </FilterField>
            ) : null}
          </>
        }
        chips={chips}
        onClearAll={() => {
          setSearchInput("");
          reset();
        }}
        panelCount={panelCount}
        resultLabel={data ? `${formatNumber(data.total)} project${data.total === 1 ? "" : "s"} match` : undefined}
        panel={
          <>
            <PanelSection title="Ownership">
              <FilterField label={labelFor("owner")}>
                <MultiSelect label={labelFor("owner") + "s"} options={names(owners.data)} selected={state.owner} onChange={(owner) => set({ owner })} />
              </FilterField>
              <FilterField label={labelFor("severity")}>
                <MultiSelect label={labelFor("severity")} options={names(severities.data)} selected={state.severity} onChange={(severity) => set({ severity })} />
              </FilterField>
              <FilterField label="Group">
                <MultiSelect
                  label="Groups"
                  options={(groups.data?.items ?? []).map((g) => g.id)}
                  renderOption={(id) => {
                    const g = groups.data?.items.find((x) => x.id === id);
                    return g ? `${g.name} (${g.projectCount})` : id;
                  }}
                  selected={state.group}
                  onChange={(group) => set({ group })}
                />
              </FilterField>
            </PanelSection>

            {otherAttributes.length > 0 ? (
              <PanelSection title="Attributes">
                {otherAttributes.map((d) => (
                  <FilterField key={d.key} label={d.label}>
                    <AttributeMultiSelect definition={d} selected={attrValues(d.key)} onChange={(v) => setAttrValues(d.key, v)} />
                  </FilterField>
                ))}
              </PanelSection>
            ) : null}

            <PanelSection title="What the current build runs on">
              <FilterField label="Operating system">
                <MultiSelect
                  label="Operating systems"
                  options={osOptions.filter((o) => o.value).map((o) => o.value)}
                  renderOption={optionLabel(osOptions)}
                  selected={state.os}
                  onChange={(os) => set({ os })}
                />
              </FilterField>
              <FilterField label="Runtime">
                <MultiSelect
                  label="Runtimes"
                  options={runtimeOptions.filter((o) => o.value).map((o) => o.value)}
                  renderOption={optionLabel(runtimeOptions)}
                  selected={state.runtime}
                  onChange={(runtime) => set({ runtime })}
                />
              </FilterField>
            </PanelSection>

            <PanelSection title="Show">
              <div className="flex flex-col gap-2">
                {ALL_STATUSES.map((status) => (
                  <Checkbox key={status} checked={state.status.includes(status)} onChange={() => toggleStatus(status)} label={statusLabel(status)} />
                ))}
                <Checkbox checked={state.staleOnly} onChange={(v) => set({ staleOnly: v })} label="No recent build only" />
              </div>
            </PanelSection>
          </>
        }
      />

      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}

      <Card>
        {isLoading ? (
          <LoadingBlock label="Loading projects" />
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            title="No projects match these filters"
            hint={
              hasFilters
                ? "Try clearing the filters. Projects appear here automatically the first time CI posts a scan for them."
                : "Projects appear here automatically the first time CI posts a scan for them."
            }
          />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th onSort={() => sort.toggle("name")} sorted={sort.stateOf("name")}>
                      Project
                    </Th>
                    <Th onSort={() => sortByAttribute("squad")} sorted={attributeSortState("squad")} width="150px">
                      {labelFor("squad")}
                    </Th>
                    <Th onSort={() => sortByAttribute("tribe")} sorted={attributeSortState("tribe")} width="150px">
                      {labelFor("tribe")}
                    </Th>
                    <Th
                      onSort={() => sortByAttribute("severity")}
                      sorted={attributeSortState("severity")}
                      width="100px"
                    >
                      {labelFor("severity")}
                    </Th>
                    <Th onSort={() => sort.toggle("platform")} sorted={sort.stateOf("platform")} width="240px">
                      Runs On
                    </Th>
                    <Th
                      onSort={() => sort.toggle("componentCount")}
                      sorted={sort.stateOf("componentCount")}
                      align="right"
                      width="110px"
                    >
                      Components
                    </Th>
                    <SeverityHeads
                      severities={vulnColumns}
                      narrow
                      width="64px"
                      onSort={(sev) => sort.toggle(sev)}
                      sorted={(sev) => sort.stateOf(sev)}
                    />
                    <Th onSort={() => sort.toggle("lastScanAt")} sorted={sort.stateOf("lastScanAt")} width="150px">
                      Last Scan
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((app) => (
                    <Tr key={app.id}>
                      <Td>
                        <Link
                          to={projectPath(app.id, app.environment.id)}
                          className="font-medium text-accent hover:underline"
                        >
                          {app.name}
                        </Link>
                        {/* Active is the norm and goes unsaid; anything else is flagged beside the name. */}
                        {app.status !== "active" ? (
                          <span className="ml-1.5 inline-block align-middle">
                            <StatusBadge status={app.status} />
                          </span>
                        ) : null}
                        {app.isStale ? (
                          <span className="ml-1.5 inline-block align-middle">
                            <Badge
                              tone="warn"
                              title="No scan received recently. The dependency list may not reflect what is deployed."
                            >
                              Stale
                            </Badge>
                          </span>
                        ) : null}
                        {/* Popup only: every severity of the current build, both halves together and apart. */}
                        <span data-detail-part="right" data-detail-label="Vulnerabilities" hidden>
                          <VulnBreakdown counts={app.vulnerabilities} />
                        </span>
                        {/* One line per row: the groups are listed only in the row's details popup. */}
                        {app.groups.length > 0 ? (
                          <div data-detail-only="" data-detail-label="Groups" hidden>
                            {app.groups.map((g) => (
                              /* In the popup, clicking a group filters the list to it, as the chips here used to. */
                              <button
                                key={g.id}
                                type="button"
                                onClick={() => setState({ group: [g.id], page: 1 })}
                                title={`Show only projects in ${g.name}`}
                                className="rounded bg-neutral-subtle px-1.5 py-0.5 text-xs text-text-base hover:text-accent"
                              >
                                {g.name}
                              </button>
                            ))}
                          </div>
                        ) : null}
                      </Td>
                      <ShortCell value={attributeText(app.attributes.squad)} />
                      <ShortCell value={attributeText(app.attributes.tribe)} />
                      <Td>
                        <SeverityCell value={app.attributes.severity} />
                      </Td>
                      <Td>
                        <PlatformChips platform={app.platform} />
                      </Td>
                      <Td align="right" className="nums text-text-muted">
                        {formatNumber(app.latestComponentCount)}
                      </Td>
                      <SeverityCells
                        severities={vulnColumns}
                        detail="skip"
                        counts={
                          app.vulnerabilities
                            ? {
                                critical: app.vulnerabilities.critical,
                                high: app.vulnerabilities.high,
                                medium: app.vulnerabilities.medium ?? undefined,
                                low: app.vulnerabilities.low ?? undefined,
                              }
                            : null
                        }
                        title={app.vulnerabilities ? "Current build: application dependencies and base image together" : "Not checked"}
                      />
                      <Td className="text-text-muted" title={formatDateTime(app.lastScanAt)}>
                        {app.lastScanAt ? formatRelative(app.lastScanAt) : <span className="text-text-faint">never</span>}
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
    </FullListsProvider>
  );
}

/**
 * Builds the OS filter options: one "any version" entry per distro, then each
 * distinct version under it.
 *
 * Both levels matter. "Any Alpine" answers "are we consistent on Alpine at all";
 * "Alpine 3.19" answers "who is behind". Offering only the versions would make
 * the first question require selecting five options one at a time.
 */
/**
 * A name in a narrow column: one line, cut with "…" when it does not fit, the full text on
 * hover. Breaking a word mid-way ("Paym-ents") reads worse than a shortened one.
 */
function ShortCell({ value }: { value: string | null | undefined }) {
  return (
    <Td className="text-text-muted" title={value ?? undefined}>
      {value || " - "}
    </Td>
  );
}

function statusLabel(status: ProjectInstanceStatus): string {
  return status === "pending_confirmation" ? "Unconfirmed" : status === "active" ? "Active" : "Inactive";
}

/**
 * A filter on one attribute: its fixed options when it has them (select, yes/no), otherwise
 * the values projects actually carry.
 */
function AttributeMultiSelect({
  definition,
  selected,
  onChange,
}: {
  definition: AttributeDefinition;
  selected: string[];
  onChange: (values: string[]) => void;
}) {
  const used = useAttributeValues(definition.key);
  const options =
    definition.type === "boolean"
      ? ["true", "false"]
      : definition.options?.length
        ? definition.options
        : [...new Set(used.data ?? [])].sort((a, b) => a.localeCompare(b));
  return (
    <MultiSelect
      label={definition.label}
      options={options}
      selected={selected}
      onChange={onChange}
      loading={used.isLoading}
      renderOption={definition.type === "boolean" ? (v) => (v === "true" ? "Yes" : "No") : undefined}
    />
  );
}

function osFilterOptions(
  data: PlatformBreakdown | undefined,
): Array<{ value: string; label: string }> {
  const options = [{ value: "", label: "Any" }];
  if (!data) return options;

  const byName = new Map<string, { total: number; versions: Array<{ version: string | null; count: number }> }>();
  for (const entry of data.operatingSystems) {
    if (!entry.name) continue;
    const existing = byName.get(entry.name) ?? { total: 0, versions: [] };
    existing.total += entry.projects;
    if (entry.version) existing.versions.push({ version: entry.version, count: entry.projects });
    byName.set(entry.name, existing);
  }

  for (const [name, info] of [...byName.entries()].sort((a, b) => b[1].total - a[1].total)) {
    options.push({ value: name, label: `${osLabel(name)} - any (${info.total})` });
    for (const v of info.versions.sort((a, b) => b.count - a.count)) {
      options.push({ value: `${name}|${v.version}`, label: `  ${osLabel(name)} ${v.version} (${v.count})` });
    }
  }
  return options;
}

function runtimeFilterOptions(
  data: PlatformBreakdown | undefined,
): Array<{ value: string; label: string }> {
  const options = [{ value: "", label: "Any" }];
  if (!data) return options;

  const byName = new Map<string, { total: number; versions: Array<{ version: string | null; count: number }> }>();
  for (const entry of data.runtimes) {
    const existing = byName.get(entry.name) ?? { total: 0, versions: [] };
    existing.total += entry.projects;
    if (entry.version) existing.versions.push({ version: entry.version, count: entry.projects });
    byName.set(entry.name, existing);
  }

  for (const [name, info] of [...byName.entries()].sort((a, b) => b[1].total - a[1].total)) {
    options.push({ value: name, label: `${runtimeLabel(name)} - any (${info.total})` });
    for (const v of info.versions.sort((a, b) => b.count - a.count)) {
      options.push({
        value: `${name}|${v.version}`,
        label: `  ${runtimeLabel(name)} ${v.version} (${v.count})`,
      });
    }
  }
  return options;
}

/** Every severity, for the row popup: it shows all four whatever the columns show. */
const CHML: ColumnSeverity[] = ["critical", "high", "medium", "low"];

const SEVERITY_NAME: Record<ColumnSeverity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

/**
 * The row popup's Vulnerabilities tile: each severity of the current build, both halves together
 * (what the columns show) and apart (application dependencies, base image), plus the totals.
 */
function VulnBreakdown({ counts }: { counts: ProjectInEnvironment["vulnerabilities"] }) {
  if (!counts) return <span className="text-text-faint">Not checked: no vulnerability scan of the current build yet.</span>;
  const n = (v: number | null | undefined, strong = false) => (
    <span className={`nums text-right ${v ? (strong ? "font-semibold text-text-base" : "text-text-base") : "text-text-faint"}`}>
      {v === null || v === undefined ? "-" : v.toLocaleString()}
    </span>
  );
  const side = counts.bySide;
  return (
    <span className="grid grid-cols-[auto_auto_auto_auto] items-baseline justify-start gap-x-4 gap-y-1">
      <span />
      <span className="text-right text-[11px] text-text-muted">All</span>
      <span className="text-right text-[11px] text-text-muted">App</span>
      <span className="text-right text-[11px] text-text-muted">Base image</span>
      {CHML.map((sev) => (
        <span key={sev} className="contents">
          <span className="text-text-muted">{SEVERITY_NAME[sev]}</span>
          {n(counts[sev], sev === "critical" || sev === "high")}
          {n(side?.app[sev])}
          {n(side?.os[sev])}
        </span>
      ))}
      <span className="col-span-full my-0.5 border-t border-border-base" />
      <span className="text-text-muted">Findings</span>
      {n(counts.total, true)}
      {n(counts.app)}
      {n(counts.os)}
    </span>
  );
}

/** Severity is a known select attribute, so it gets meaningful colour. */
function SeverityCell({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") {
    return <span className="text-text-faint">-</span>;
  }
  const text = String(value);
  const tone =
    text === "critical" ? "danger" : text === "high" ? "warn" : text === "medium" ? "info" : "neutral";
  return <Badge tone={tone}>{text}</Badge>;
}
