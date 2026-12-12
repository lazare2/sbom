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
import { SeverityCells, SeverityHeads, useShownSeverities, type ColumnSeverity } from "../components/Severity.tsx";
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
                    { header: "App: Packages", value: (g: ProjectGroupSummary) => g.vulnerabilities?.app.packages ?? null, width: 12 },
                    ...severityColumns<ProjectGroupSummary>("App:", (g) => g.vulnerabilities?.app.bySeverity),
                    { header: "App: Exploited", value: (g: ProjectGroupSummary) => g.vulnerabilities?.app.exploited ?? null, width: 12 },
                    {
                      header: "Runtime Image: Packages",
                      value: (g: ProjectGroupSummary) => g.vulnerabilities?.runtimeImage.packages ?? null,
                      width: 14,
                    },
                    ...severityColumns<ProjectGroupSummary>("Runtime image:", (g) => g.vulnerabilities?.runtimeImage.bySeverity),
                    {
                      header: "Runtime Image: Exploited",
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
                : "An admin can create groups under Admin → People & access → Groups, then add projects to them."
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
                      <th colSpan={2 + severities.length} className={GROUP_HEAD} title="The members' own dependencies">
                        App
                      </th>
                      <th
                        colSpan={2 + severities.length}
                        className={GROUP_HEAD}
                        title="The runtime (base) images the members are built on"
                      >
                        Runtime image
                      </th>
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
                        <SideHeads severities={severities} />
                        <SideHeads severities={severities} />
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
                      </Td>
                      <Td align="right" className="nums text-text-muted">
                        {formatNumber(group.projectCount)}
                      </Td>
                      {showAdvisories ? (
                        <>
                          <SideCells severities={severities} group={group} side={group.vulnerabilities?.app} />
                          <SideCells severities={severities} group={group} side={group.vulnerabilities?.runtimeImage} />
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

const GROUP_HEAD =
  "border-b border-l border-border-base bg-bg-subtle px-3 pt-2 pb-1 text-center text-[11px] font-semibold tracking-wide text-text-base uppercase";

/** Pkgs, one column per shown severity, and exploited: the overview's per-side layout. */
function SideHeads({ severities }: { severities: ColumnSeverity[] }) {
  return (
    <>
      <Th align="right" width="60px" className="border-l border-border-base">
        <span title="Distinct packages across the members' current builds" className="normal-case">PKGs</span>
      </Th>
      <SeverityHeads severities={severities} narrow={severities.length > 2} />
      <Th align="right" width="64px">
        <span title="Distinct advisories known to be exploited in real attacks">Expl</span>
      </Th>
    </>
  );
}

/**
 * One side of a group's figures. Advisories are distinct across members: a CVE in six
 * members' images counts once.
 *
 * "-" rather than zero when no member has been matched against the database: zero would claim
 * the group is clean when nobody has looked.
 */
function SideCells({
  severities,
  group,
  side,
}: {
  severities: ColumnSeverity[];
  group: ProjectGroupSummary;
  side: GroupVulnSide | undefined;
}) {
  const counts = group.vulnerabilities;
  const title = counts
    ? `${counts.affectedProjectCount} of ${counts.assessedProjectCount} assessed members affected (${group.projectCount} members)`
    : "No member of this group has a build that has been matched against the vulnerability database. This is not the same as having no advisories.";
  return (
    <>
      <Td align="right" className="nums border-l border-border-base text-text-muted" title={title}>
        {side ? formatNumber(side.packages) : "-"}
      </Td>
      <SeverityCells severities={severities} counts={side?.bySeverity} title={title} />
      <Td
        align="right"
        title="Distinct advisories known to be exploited in real attacks"
        className={`nums ${side && side.exploited > 0 ? "font-semibold text-danger" : "text-text-faint"}`}
      >
        {side ? formatNumber(side.exploited) : "-"}
      </Td>
    </>
  );
}
