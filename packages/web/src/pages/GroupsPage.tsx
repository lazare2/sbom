import { useEffect, useState } from "react";
import { Link } from "react-router";
import { groupSort, sortDirections, type ProjectGroupSummary, type GroupVulnSide } from "@sbom/shared";
import { useGroups, useVulnStatus } from "../lib/queries.ts";
import { ExportTableButton, exportList, fetchAllPages, severityColumns } from "../components/ExportTable.tsx";
import { useServerSort } from "../lib/useSort.ts";
import { useDebounced } from "../lib/useDebounced.ts";
import {
  readEnum,
  readNumber,
  readString,
  useUrlState,
} from "../lib/useUrlState.ts";
import { formatNumber } from "../lib/format.ts";
import { useShownSeverities } from "../components/Severity.tsx";
import { EXPORT_SIDE, NO_FIGURES, SideCells, SideGroups, SideHeads, VulnerabilitiesPart, type SideFigures } from "../components/VulnerabilitySides.tsx";
import {
  Card,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Pagination,
  PageHeader,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../components/ui.tsx";

const DEFAULTS = {
  search: "",
  sortBy: groupSort.defaultField,
  sortDir: groupSort.defaultDirection,
  page: 1,
};

const urlSpec = {
  defaults: DEFAULTS,
  parse: (params: URLSearchParams) => ({
    search: readString(params, "search"),
    sortBy: readEnum(
      params,
      "sortBy",
      groupSort.fields,
      groupSort.defaultField,
    ),
    sortDir: readEnum(
      params,
      "sortDir",
      sortDirections,
      groupSort.defaultDirection,
    ),
    page: readNumber(params, "page", 1),
  }),
};

/**
 * Named sets of projects, and how exposed each one is.
 *
 * The column reads **advisories**, not findings, and the difference is the reason this page
 * can be compared across rows at all. A group's members almost always share a base image, so
 * summing their findings would count that image once per member - a sixteen-image group would
 * outrank an eight-image one running identical software, and the ranking would be a member
 * count wearing a risk label. Counting each advisory once removes that.
 *
 * It is also why the number here will not match the dashboard's for the same projects.
 * Both are correct: the dashboard counts remediation work, where eight vulnerable images
 * really are eight rebuilds. These two words are kept apart deliberately and must never be
 * shown side by side unlabelled.
 */
export function GroupsPage() {
  const { state, setState } = useUrlState(urlSpec);
  const [searchInput, setSearchInput] = useState(state.search);
  const debouncedSearch = useDebounced(searchInput, 300);

  useEffect(() => {
    if (debouncedSearch !== state.search) setState({ search: debouncedSearch });
  }, [debouncedSearch, state.search, setState]);

  useEffect(() => {
    setSearchInput(state.search);
  }, [state.search]);

  const params = {
    search: state.search || undefined,
    sortBy: state.sortBy,
    sortDir: state.sortDir,
    page: state.page,
    pageSize: 50,
  };
  const { data, isLoading, isFetching, error, refetch } = useGroups(params);

  /*
    Strict `=== true`, matching the projects list: undefined while the status request is in
    flight would render the column and then remove it, shifting every other column sideways.
  */
  const vulnStatus = useVulnStatus();
  const showAdvisories = vulnStatus.data?.enabled === true;
  const severities = useShownSeverities();

  const sort = useServerSort(groupSort, state, setState);

  return (
    <>
      <PageHeader
        title="Groups"
        subtitle="Sets of projects that answer a question together - one product built from several images, or a trait that cuts across unrelated services."
        actions={
          <ExportTableButton
            title="Groups"
            filename="groups"
            fetchRows={(progress, options) => fetchAllPages<ProjectGroupSummary>("/groups", params, progress, options)}
            columns={[
              { header: "Group", value: (g) => g.name, width: 28 },
              { header: "Description", value: (g) => g.description, width: 40 },
              { header: "Projects", value: (g) => g.projectCount, width: 12 },
              { header: "Members", value: (g) => exportList(g.memberNames), width: 50 },
              ...(showAdvisories
                ? [
                    { header: `${EXPORT_SIDE.app} Packages`, value: (g: ProjectGroupSummary) => g.vulnerabilities?.app.packages ?? null, width: 12 },
                    ...severityColumns<ProjectGroupSummary>(EXPORT_SIDE.app, (g) => g.vulnerabilities?.app.bySeverity),
                    { header: `${EXPORT_SIDE.app} KEV`, value: (g: ProjectGroupSummary) => g.vulnerabilities?.app.exploited ?? null, width: 12 },
                    {
                      header: `${EXPORT_SIDE.os} Packages`,
                      value: (g: ProjectGroupSummary) => g.vulnerabilities?.runtimeImage.packages ?? null,
                      width: 14,
                    },
                    ...severityColumns<ProjectGroupSummary>(EXPORT_SIDE.os, (g) => g.vulnerabilities?.runtimeImage.bySeverity),
                    {
                      header: `${EXPORT_SIDE.os} KEV`,
                      value: (g: ProjectGroupSummary) => g.vulnerabilities?.runtimeImage.exploited ?? null,
                      width: 14,
                    },
                    {
                      header: "Affected Projects",
                      value: (g: ProjectGroupSummary) => g.vulnerabilities?.affectedProjectCount ?? null,
                      width: 20,
                    },
                  ]
                : []),
            ]}
          />
        }
      />

      <Card>
        <div className="border-b border-border-base p-3">
          <div className="max-w-[320px]">
            <label
              htmlFor="group-search"
              className="mb-1 block text-[11px] font-medium text-text-muted"
            >
              Search by name
            </label>
            <TextInput
              id="group-search"
              value={searchInput}
              onChange={setSearchInput}
              placeholder="Checkout Platform"
            />
          </div>
        </div>

        {error ? (
          <ErrorBanner error={error} onRetry={refetch} />
        ) : isLoading ? (
          <LoadingBlock />
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            title={
              state.search ? "No groups match that search" : "No groups yet"
            }
            hint={
              state.search
                ? "Try a shorter search term."
                : "An admin can create groups under Admin → People → Groups, then add projects to them."
            }
          />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  {showAdvisories ? (
                    <tr>
                      <th colSpan={2} className="border-b border-border-base bg-bg-subtle" />
                      <SideGroups
                        severities={severities}
                        appTitle="The members' own dependencies"
                        osTitle="The runtime (base) images the members are built on"
                      />
                    </tr>
                  ) : null}
                  <tr>
                    <Th
                      onSort={() => sort.toggle("name")}
                      sorted={sort.stateOf("name")}
                    >
                      Group
                    </Th>
                    <Th
                      onSort={() => sort.toggle("projectCount")}
                      sorted={sort.stateOf("projectCount")}
                      align="right"
                      width="120px"
                    >
                      Projects
                    </Th>
                    {showAdvisories ? (
                      <>
                        <SideHeads severities={severities} packagesTitle="Distinct packages across the members' current builds" />
                        <SideHeads severities={severities} packagesTitle="Distinct packages across the members' current builds" />
                      </>
                    ) : null}
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((group) => (
                    <Tr key={group.id}>
                      <Td>
                        <Link
                          to={`/groups/${group.id}`}
                          className="font-medium text-accent hover:underline"
                        >
                          {group.name}
                        </Link>
                        {group.description ? (
                          <span className="ml-2 text-[11px] text-text-faint">{group.description}</span>
                        ) : null}
                        {showAdvisories ? (
                          <VulnerabilitiesPart
                            app={figures(group.vulnerabilities?.app)}
                            os={figures(group.vulnerabilities?.runtimeImage)}
                            note={
                              group.vulnerabilities
                                ? `${assessed(group)}. A vulnerability in several projects counts once.`
                                : "No project of this group has been checked yet."
                            }
                          />
                        ) : null}
                      </Td>
                      <Td align="right" className="nums text-text-muted">
                        {formatNumber(group.projectCount)}
                      </Td>
                      {showAdvisories ? (
                        <>
                          <SideCells severities={severities} side={figures(group.vulnerabilities?.app)} title={assessed(group)} />
                          <SideCells severities={severities} side={figures(group.vulnerabilities?.runtimeImage)} title={assessed(group)} />
                        </>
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
 * One side of a group's figures. Advisories are distinct across members: a CVE in six
 * members' images counts once. Nulls, not zeros, when no member has been matched against the
 * database: zero would claim the group is clean when nobody has looked.
 */
const figures = (side: GroupVulnSide | undefined): SideFigures =>
  side ? { packages: side.packages, counts: side.bySeverity, kev: side.exploited } : NO_FIGURES;

/** How many members the figures cover. */
const assessed = ({ vulnerabilities: v, projectCount }: ProjectGroupSummary): string =>
  v
    ? `${v.affectedProjectCount} of ${v.assessedProjectCount} assessed members affected (${projectCount} members)`
    : "No member of this group has a build that has been matched against the vulnerability database. This is not the same as having no advisories.";
