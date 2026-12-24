import { ScanDate } from "../components/ScanDate.tsx";
import { AdvisoryId } from "../components/AdvisoryId.tsx";
import { otherIds, shownId } from "@sbom/shared";
import { projectPath } from "../lib/projectPaths.ts";
import { Link, useParams } from "react-router";
import { ExportMenu } from "../components/ExportMenu.tsx";
import { groupAdvisorySort, sortDirections } from "@sbom/shared";
import type { GroupAdvisory, GroupMember, VulnSeverity } from "@sbom/shared";
import { vulnSeverities } from "@sbom/shared";
import {
  SeverityBadge,
  SeverityCountsInline,
} from "../components/Severity.tsx";
import { useGroup, useGroupAdvisories, useVulnStatus } from "../lib/queries.ts";

import { ExportTableButton, exportDate, exportList, fetchAllPages } from "../components/ExportTable.tsx";
import { useServerSort } from "../lib/useSort.ts";
import {
  readEnum,
  readNumber,
  readString,
  useUrlState,
} from "../lib/useUrlState.ts";
import { formatDayMonthYear, formatNumber } from "../lib/format.ts";
import {
  Badge,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  Field,
  LoadingBlock,
  Pagination,
  PageHeader,
  Select,
  StatusBadge,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "../components/ui.tsx";
import { RepositoryLine, withRepositoryLine } from "../components/ProjectSidesTable.tsx";
import { CoverageNote } from "../components/SourcePackages.tsx";

const DEFAULTS = {
  severity: "",
  sortBy: groupAdvisorySort.defaultField,
  sortDir: groupAdvisorySort.defaultDirection,
  page: 1,
};

const urlSpec = {
  defaults: DEFAULTS,
  parse: (params: URLSearchParams) => ({
    severity: readString(params, "severity"),
    sortBy: readEnum(
      params,
      "sortBy",
      groupAdvisorySort.fields,
      groupAdvisorySort.defaultField,
    ),
    sortDir: readEnum(
      params,
      "sortDir",
      sortDirections,
      groupAdvisorySort.defaultDirection,
    ),
    page: readNumber(params, "page", 1),
  }),
};

/**
 * One group: what is in it, and what it is exposed to.
 *
 * The page is built around a single question the projects list cannot answer - "is this
 * advisory everywhere in the product, or in one corner of it". A CVE in one of eight images is
 * a rebuild; the same CVE in eight of eight is a base image nobody has updated. Severity does
 * not distinguish those, so the member spread is given its own column rather than being left
 * to be worked out by opening each project.
 */
export function GroupDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { state, setState } = useUrlState(urlSpec);
  const { data: group, isLoading, error, refetch } = useGroup(id);

  const vulnStatus = useVulnStatus();
  const showAdvisories = vulnStatus.data?.enabled === true;

  const advisoryParams = {
    severity: state.severity || undefined,
    sortBy: state.sortBy,
    sortDir: state.sortDir,
    page: state.page,
    pageSize: 50,
  };
  const advisories = useGroupAdvisories(showAdvisories ? id : undefined, advisoryParams);

  const sort = useServerSort(groupAdvisorySort, state, setState);

  if (error) return <ErrorBanner error={error} onRetry={refetch} />;
  if (isLoading || !group) return <LoadingBlock />;

  const counts = group.vulnerabilities;

  return (
    <>
      <div className="mb-1">
        <Link
          to="/groups"
          className="text-xs text-text-muted hover:text-accent hover:underline"
        >
          ← Groups
        </Link>
      </div>
      <PageHeader
        title={group.name}
        subtitle={group.description ?? undefined}
        actions={<ExportMenu subject={group.name} path={`groups/${group.id}`} />}
      />

      <div className="mb-4 grid gap-3 md:grid-cols-2">
        <Card>
          <CardHeader title="Membership" />
          <dl className="grid grid-cols-2 gap-4 p-4">
            <Field label="Projects">
              {formatNumber(group.projectCount)}
            </Field>
            <Field label="Assessed">
              {counts ? (
                <>
                  {formatNumber(counts.assessedProjectCount)}
                  <span className="ml-1 text-[11px] text-text-faint">
                    of {formatNumber(group.projectCount)}
                  </span>
                </>
              ) : (
                <span className="text-text-faint">-</span>
              )}
            </Field>
          </dl>
          <CoverageNote coverage={group.sourceCoverage} className="px-4 pb-3" />
          <div className="border-t border-border-base px-4 pb-3">
            <Link
              to={`/projects?group=${group.id}`}
              className="text-xs text-accent hover:underline"
            >
              Open these in the projects list →
            </Link>
          </div>
        </Card>

        {showAdvisories ? (
          <Card>
            {/*
              The subtitle is on the card rather than in a tooltip on purpose. This number is
              deliberately not the dashboard's for the same projects, and a reader with
              both open needs the reason on screen, not on hover.
            */}
            <CardHeader
              title="Advisories"
              subtitle="Each advisory counted once, however many members carry it."
            />
            {counts === null ? (
              <p className="p-4 text-sm text-text-faint">
                No member has a build that has been matched against the
                vulnerability database yet. That is not the same as having no
                advisories.
              </p>
            ) : (
              <div className="p-4">
                <p className="nums text-2xl font-semibold text-text-base">
                  {formatNumber(counts.advisories)}
                </p>
                <p className="mt-1 text-xs text-text-muted">
                  affecting {formatNumber(counts.affectedProjectCount)} of{" "}
                  {formatNumber(counts.assessedProjectCount)} assessed
                  projects
                </p>
                <div className="mt-3">
                  <SeverityCountsInline counts={counts.bySeverity} />
                </div>
              </div>
            )}
          </Card>
        ) : null}
      </div>

      <Card className="mb-4">
        <CardHeader
          title="Projects In This Group"
          actions={
            <ExportTableButton
              title="Group members"
              filename={`${group.name}-projects`}
              rows={group.members}
              columns={[
                { header: "Project", value: (m) => m.name, width: 36 },
                {
                  header: "Status",
                  value: (m) =>
                    m.status === "pending_confirmation" ? "Unconfirmed" : m.status === "active" ? "Active" : "Inactive",
                  width: 12,
                },
                ...(showAdvisories
                  ? [{ header: "Advisories", value: (m: GroupMember) => m.advisories, width: 11 }]
                  : []),
                { header: "Last Scan", value: (m) => exportDate(m.lastScanAt), width: 18 },
              ]}
            />
          }
        />
        {group.members.length === 0 ? (
          <EmptyState
            title="No projects yet"
            hint="An admin can add projects to this group under Admin → People → Groups."
          />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th>Project</Th>
                  <Th width="140px">Status</Th>
                  {showAdvisories ? (
                    <Th align="right" width="120px">
                      Advisories
                    </Th>
                  ) : null}
                  <Th width="150px">Last Scan</Th>
                </tr>
              </thead>
              <tbody>
                {group.members.map((member) => (
                  <Tr key={member.id}>
                    <Td className={withRepositoryLine(member.repositories)}>
                      <Link
                        to={projectPath(member.projectId, member.environmentId)}
                        className="font-medium leading-[18px] text-accent hover:underline"
                      >
                        {member.name}
                      </Link>
                      <RepositoryLine repositories={member.repositories} />
                    </Td>
                    <Td>
                      <StatusBadge status={member.status} />
                    </Td>
                    {showAdvisories ? (
                      <Td align="right" className="nums text-text-muted">
                        {member.advisories === null ? (
                          <span
                            className="text-[11px] text-text-faint"
                            title="This build has not been matched against the vulnerability database yet."
                          >
                            not assessed
                          </span>
                        ) : (
                          formatNumber(member.advisories)
                        )}
                      </Td>
                    ) : null}
                    <Td className="text-text-muted">
                      {member.lastScanAt ? (
                        <ScanDate iso={member.lastScanAt} />
                      ) : (
                        <span className="text-text-faint">never</span>
                      )}
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      {showAdvisories ? (
        <Card>
          <CardHeader
            title="Advisories Across This Group"
            actions={
              <ExportTableButton
                title="Group advisories"
                filename={`${group.name}-advisories`}
                fetchRows={(progress) => fetchAllPages<GroupAdvisory>(`/groups/${group.id}/advisories`, advisoryParams, progress)}
                columns={[
                  { header: "Advisory", value: (a) => shownId(a), width: 22 },
                  { header: "Aliases", value: (a) => exportList(otherIds(a)), width: 22 },
                  { header: "Severity", value: (a) => a.severity, width: 10 },
                  { header: "CVSS", value: (a) => a.cvssScore, width: 7 },
                  { header: "Affected Projects", value: (a) => a.affectedMembers, width: 20 },
                  { header: "Affected Packages", value: (a) => a.affectedPackages, width: 17 },
                  { header: "Fix Available", value: (a) => (a.fixable ? "yes" : "no"), width: 12 },
                ]}
              />
            }
          />
          <div className="border-b border-border-base p-3">
            <div className="max-w-[200px]">
              <label
                htmlFor="g-severity"
                className="mb-1 block text-[11px] font-medium text-text-muted"
              >
                Severity
              </label>
              <Select
                id="g-severity"
                value={state.severity}
                onChange={(value) => setState({ severity: value, page: 1 })}
                options={[
                  { value: "", label: "Any" },
                  ...vulnSeverities.map((s) => ({ value: s, label: s })),
                ]}
              />
            </div>
          </div>
          {advisories.error ? (
            <ErrorBanner
              error={advisories.error}
              onRetry={advisories.refetch}
            />
          ) : advisories.isLoading ? (
            <LoadingBlock />
          ) : !advisories.data || advisories.data.items.length === 0 ? (
            <EmptyState
              title="No advisories"
              hint="Nothing matched for the members of this group."
            />
          ) : (
            <>
              <TableWrap>
                <Table>
                  <thead>
                    <tr>
                      <Th
                        onSort={() => sort.toggle("vulnerabilityId")}
                        sorted={sort.stateOf("vulnerabilityId")}
                      >
                        Advisory
                      </Th>
                      <Th
                        onSort={() => sort.toggle("severity")}
                        sorted={sort.stateOf("severity")}
                        width="110px"
                      >
                        Severity
                      </Th>
                      <Th
                        onSort={() => sort.toggle("affectedMembers")}
                        sorted={sort.stateOf("affectedMembers")}
                        align="right"
                        width="150px"
                      >
                        Members Affected
                      </Th>
                      <Th align="right" width="110px">
                        <span title="Packages" className="normal-case">PKGs</span>
                      </Th>
                      <Th width="90px">Fixable</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {advisories.data.items.map((advisory) => (
                      <Tr key={advisory.vulnerabilityId}>
                        <Td>
                          <AdvisoryId id={advisory.vulnerabilityId} aliases={advisory.aliases} />
                        </Td>
                        <Td>
                          <SeverityBadge
                            severity={advisory.severity as VulnSeverity}
                          />
                        </Td>
                        <Td align="right" className="nums">
                          {formatNumber(advisory.affectedMembers)}
                          <span className="ml-1 text-[11px] text-text-faint">
                            of{" "}
                            {formatNumber(
                              counts?.assessedProjectCount ?? 0,
                            )}
                          </span>
                        </Td>
                        <Td align="right" className="nums text-text-muted">
                          {formatNumber(advisory.affectedPackages)}
                        </Td>
                        <Td>
                          {advisory.fixable ? (
                            <Badge tone="ok">Fix available</Badge>
                          ) : (
                            <span className="text-[11px] text-text-faint">
                              -
                            </span>
                          )}
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
              <Pagination
                page={advisories.data.page}
                pageSize={advisories.data.pageSize}
                total={advisories.data.total}
                totalPages={advisories.data.totalPages}
                onPageChange={(page) => setState({ page })}
                isFetching={advisories.isFetching}
              />
            </>
          )}
        </Card>
      ) : null}
    </>
  );
}
