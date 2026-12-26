import { staysOpenText, FINDING_SHOW_LABELS, isUndecidedFix, otherIds, shownId, stepInWords, type FindingShow } from "@sbom/shared";
import { projectHref } from "../lib/projectPaths.ts";
import { api } from "../lib/api.ts";
import { AdvisoryId } from "../components/AdvisoryId.tsx";
import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import type { AdvisoryProjectRow, AdvisoryDetail, AdvisoryImpact, AdvisorySummary, VulnScanner, VulnSeverity } from "@sbom/shared";
import {
  useAdvisoryImpact,
  useAdvisorySearch,
  useDashboardMalicious,
  useProjects,
  useAttributeValues,
  useComponentEcosystems,
  useGroups,
  useVulnStatus,
} from "../lib/queries.ts";
import { MultiSelect } from "../components/MultiSelect.tsx";
import { FilterBar, FilterField, PanelSection, ViewsBar, type FilterChip, type FilterView } from "../components/FilterBar.tsx";
import { CvssFilterSection, CvssTags, cvssChips } from "../components/CvssFilter.tsx";
import { ComponentLocationCell, OriginBadge } from "../components/ComponentLocationCell.tsx";
import { FromSourceBadge, SourceSinceNote } from "../components/SourcePackages.tsx";
import {
  AdvisoryProjectsCell,
} from "../components/ExpandableCounts.tsx";
import { useDebounced } from "../lib/useDebounced.ts";
import { formatDateTime, formatNumber, formatRelative } from "../lib/format.ts";
import { readBool, readEnum, readEnumList, readNumber, readString, readStringList, useUrlState } from "../lib/useUrlState.ts";
import { KevBadge, KEV_TITLE, SEVERITY_ORDER, SeverityBadge, ScanningDisabledNotice } from "../components/Severity.tsx";
import { advisorySort, attackVectorFilterValues, cvssVersionFilterValues, parseCvssFilter, type CvssVersionFilter, describeExploitability, findingUrgency, isOpenRemoteAttack, osPackageEcosystems, type Urgency, sortDirections, VULN_SCANNER_LABELS, type AttackVectorFilter } from "@sbom/shared";
import { ATTACK_VECTOR_OPTIONS, AttackVectorBadge, attackVectorOptionLabel, exportAttackVector } from "../components/AttackVector.tsx";
import { useServerSort } from "../lib/useSort.ts";
import { FixCell } from "../components/ScannerSources.tsx";
import { advisoryHeadline, cweName, cweUrl, decodeCvss, groupReferences, REFERENCE_KIND_LABELS } from "../lib/advisory.ts";
import { ExportTableButton, exportDate, exportList, fetchAllPages, type ExportColumn } from "../components/ExportTable.tsx";
import { useAuth } from "../auth/AuthProvider.tsx";
import {
  Badge,
  MaliciousBadge,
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
  Select,
  StatusBadge,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../components/ui.tsx";
import { LastSeen } from "../components/LastSeen.tsx";

const SCOPES = ["all", "app", "os"] as const;


const NEXT_STEPS = ["fixable", "decision", "waiting"] as const;

const DEFAULTS = {
  q: "",
  // Every advisory by default: application libraries and the runtime image alike.
  scope: "all" as (typeof SCOPES)[number],
  severity: [] as VulnSeverity[],
  fixState: [] as Array<"fixed" | "not-fixed" | "unknown" | "wont-fix">,
  nextStep: [] as Array<(typeof NEXT_STEPS)[number]>,
  knownExploited: false,
  currentOnly: true,
  project: [] as string[],
  squad: [] as string[],
  tribe: [] as string[],
  group: [] as string[],
  owner: "",
  ecosystem: [] as string[],
  cvssMin: "",
  attackVector: [] as AttackVectorFilter[],
  noPrerequisites: false,
  cvss: [] as string[],
  cvssVersion: [] as CvssVersionFilter[],
  epssMin: "",
  foundBy: [] as string[],
  singleSource: false,
  cwe: "",
  firstSeenFrom: "",
  firstSeenTo: "",
  includeSuppressed: false,
  sortBy: advisorySort.defaultField,
  sortDir: advisorySort.defaultDirection,
  page: 1,
};

const urlSpec = {
  defaults: DEFAULTS,
  parse: (params: URLSearchParams) => ({
    q: readString(params, "q"),
    scope: readEnum(params, "scope", SCOPES, "all"),
    severity: readEnumList(params, "severity", SEVERITY_ORDER, []),
    // `fixable=true` is how links made before the fix filter said "fix available".
    fixState: readBool(params, "fixable")
      ? (["fixed"] as Array<"fixed" | "not-fixed" | "unknown" | "wont-fix">)
      : readEnumList(params, "fixState", ["fixed", "not-fixed", "unknown", "wont-fix"] as const, []),
    nextStep: readEnumList(params, "nextStep", NEXT_STEPS, []),
    knownExploited: readBool(params, "knownExploited"),
    // Defaults true, so the URL carries `currentOnly=false` when it is turned off.
    currentOnly: params.get("currentOnly") !== "false",
    // `application` is the name in links made up to 0.7.6.
    project: [...readStringList(params, "project"), ...readStringList(params, "application")],
    squad: readStringList(params, "squad"),
    tribe: readStringList(params, "tribe"),
    group: readStringList(params, "group"),
    owner: readString(params, "owner"),
    ecosystem: readStringList(params, "ecosystem"),
    cvssMin: readString(params, "cvssMin"),
    attackVector: readEnumList(params, "attackVector", attackVectorFilterValues, []),
    noPrerequisites: readBool(params, "noPrerequisites"),
    cvss: parseCvssFilter(readStringList(params, "cvss")).parts,
    cvssVersion: readEnumList(params, "cvssVersion", cvssVersionFilterValues, []),
    epssMin: readString(params, "epssMin"),
    foundBy: readStringList(params, "foundBy"),
    singleSource: readBool(params, "singleSource"),
    cwe: readString(params, "cwe"),
    firstSeenFrom: readString(params, "firstSeenFrom"),
    firstSeenTo: readString(params, "firstSeenTo"),
    includeSuppressed: readBool(params, "includeSuppressed"),
    sortBy: readEnum(params, "sortBy", advisorySort.fields, advisorySort.defaultField),
    sortDir: readEnum(params, "sortDir", sortDirections, advisorySort.defaultDirection),
    page: readNumber(params, "page", 1),
  }),
};

/**
 * Estate-wide advisory search: "who is affected by CVE-2021-44228?"
 *
 * The view the whole feature exists for, and the reason findings are keyed on the package
 * rather than the build: the answer is computed against today's database across every
 * retained scan, so a CVE published this morning immediately lists the projects that
 * have been shipping the affected version for months.
 */
/**
 * Malware is a different kind of finding and is never counted here. Says how many malicious
 * packages the current builds hold, and where they are; nothing while detection is off.
 */
function MalwareApartNote() {
  const { data } = useDashboardMalicious();
  if (!data) return null;
  const n = data.currentPackages;
  return (
    <Link
      to="/malicious?presence=current"
      className={n > 0 ? "font-medium text-danger hover:underline" : "text-ok hover:underline"}
      title="Malware the scanners, JFrog Xray or the OpenSSF feed report is listed under Malicious Packages, not here."
    >
      {n > 0
        ? `${formatNumber(n)} malicious ${n === 1 ? "package" : "packages"} in current builds: see Malicious Packages`
        : "No malicious packages in current builds"}
    </Link>
  );
}

export function VulnerabilitiesPage() {
  const { state, setState } = useUrlState(urlSpec);
  const sort = useServerSort(advisorySort, state, setState);
  const { isAdmin } = useAuth();
  const { data: status, isLoading: statusLoading } = useVulnStatus();

  const params = useMemo(() => advisoryParams(state), [state]);

  const enabled = status?.enabled === true;
  const { data, isLoading, isFetching, error, refetch } = useAdvisorySearch(params, enabled);

  if (statusLoading) return <LoadingBlock label="Loading" />;

  if (!enabled) {
    return (
      <>
        <PageHeader title="Vulnerabilities" />
        <ScanningDisabledNotice what="Vulnerability findings" isAdmin={isAdmin} />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        subtitle={
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>Advisories affecting packages in this estate, newest database first.</span>
            {status?.database?.builtAt ? (
              <span title={formatDateTime(status.database.builtAt)}>
                Database updated {formatRelative(status.database.builtAt)}
              </span>
            ) : null}
            {status?.coverage && status.coverage.pending > 0 ? (
              status.coverage.neverChecked > 0 ? (
                <Badge tone="info" title="These packages have not been checked yet, so counts may rise.">
                  {formatNumber(status.coverage.neverChecked)} new packages being checked
                </Badge>
              ) : (
                <Badge tone="info" title="They show their previous results until they have been checked against the newer database.">
                  {formatNumber(status.coverage.pending)} packages being re-checked
                </Badge>
              )
            ) : null}
            <MalwareApartNote />
          </span>
        }
        actions={
          <span className="flex flex-wrap items-center justify-end gap-2">
            <ExportTableButton
              title="Advisories"
              filename="advisories"
              label="Export: one row per vulnerability"
              fetchRows={(progress, options) => fetchAllPages<AdvisorySummary>("/vulnerabilities", params, progress, options)}
              columns={ADVISORY_EXPORT_COLUMNS}
            />
            {/* Every project that has what the filters select - "which projects have CVE-x". */}
            <ExportTableButton
              title="Affected projects"
              filename="affected-projects"
              label="Export: one row per project"
              fetchRows={(progress) =>
                fetchAllPages<AdvisoryProjectRow>("/vulnerabilities/affected-projects", params, progress)
              }
              columns={AFFECTED_PROJECT_COLUMNS}
            />
          </span>
        }
      />

      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}

      <AdvisoryFilters state={state} setState={setState} total={data?.total} />

      <Card>
        <CardHeader
          title={data ? `${formatNumber(data.total)} advisories` : "Advisories"}
          subtitle="One row per advisory. Counts, packages and projects on each row cover only what the filters above let through."
        />

        <div className="border-b border-border-base px-4 py-2 text-xs text-text-muted">
          {state.currentOnly
            ? "Showing advisories against packages in some project's current build - what is shipping now."
            : "Including packages a project shipped at some point but no longer does. Useful when checking historical exposure."}
        </div>

        {isLoading ? (
          <LoadingBlock label="Searching advisories" />
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            title="No advisories match"
            hint={
              state.q
                ? `Nothing in this estate is affected by anything matching "${state.q}".`
                : "Nothing matches these filters."
            }
          />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th
                      onSort={() => sort.toggle("vulnerability")}
                      sorted={sort.stateOf("vulnerability")}
                    >
                      Advisory
                    </Th>
                    {/* Free prose. There is no ordering of it a reader would find useful. */}
                    <Th width="360px">Description</Th>
                    <Th onSort={() => sort.toggle("severity")} sorted={sort.stateOf("severity")} width="105px">
                      Severity
                    </Th>
                    <Th width="70px">
                      <span title={KEV_TITLE} className="cursor-help">
                        KEV
                      </span>
                    </Th>
                    <Th width="180px">Attack From</Th>
                    <Th
                      onSort={() => sort.toggle("projects")}
                      sorted={sort.stateOf("projects")}
                      align="right"
                      width="125px"
                    >
                      Projects
                    </Th>
                    <Th onSort={() => sort.toggle("fixAvailable")} sorted={sort.stateOf("fixAvailable")} width="90px">
                      Fix
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((advisory) => (
                    <Tr key={advisory.vulnerabilityId}>
                      <Td>
                        <div className="flex items-center gap-1.5 whitespace-nowrap">
                          <AdvisoryId id={advisory.vulnerabilityId} aliases={advisory.aliases} />
                        </div>
                      </Td>
                      <Td className="text-text-muted" title={advisory.description ?? undefined} detail="left">
                        {/* The title where there is one, else the first sentence: one line, cut with "...". */}
                        <span className="block max-w-[360px] truncate">{advisoryHeadline(advisory) ?? " - "}</span>
                      </Td>
                      {/* In the popup the severity is part of Attack from, not a header badge. */}
                      <Td detail="skip">
                        <SeverityBadge severity={advisory.severity} />
                      </Td>
                      {/* In the popup KEV is part of Attack from. */}
                      <Td detail="skip">
                        {advisory.knownExploited ? (
                          <span className="font-medium text-danger" title={KEV_TITLE}>Yes</span>
                        ) : (
                          <span className="text-xs text-text-faint">No</span>
                        )}
                      </Td>
                      <Td detail="right">
                        {/* Popup only: how bad, beside where from. */}
                        <div data-detail-only="" hidden className="mb-2 flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={advisory.severity} />
                          <span className="nums text-xs text-text-muted">
                            CVSS {advisory.cvssBaseScore === null ? "not scored" : advisory.cvssBaseScore.toFixed(1)}
                          </span>
                          <span className="text-xs text-text-muted" title={KEV_TITLE}>
                            KEV:{" "}
                            {advisory.knownExploited ? <span className="font-medium text-danger">Yes</span> : "No"}
                          </span>
                        </div>
                        <AttackVectorBadge exploitability={advisory.exploitability} />
                        <CvssTags
                          vector={advisory.cvssVector}
                          onPick={(part) =>
                            setState({ cvss: state.cvss.includes(part) ? state.cvss : [...state.cvss, part], page: 1 })
                          }
                        />
                      </Td>
                      <AdvisoryProjectsCell advisory={advisory} detail="left" />
                      <Td detail="right">
                        {advisory.fixAvailable ? (
                          <Badge tone="ok">Yes</Badge>
                        ) : (
                          <span className="text-xs text-text-faint">No</span>
                        )}
                        {/* Popup only: which versions fix it. */}
                        {advisory.fixVersions.length > 0 ? (
                          <div data-detail-only="" hidden className="mt-2 flex flex-col gap-1">
                            <span className="text-[11px] text-text-muted">Fixed in</span>
                            {advisory.fixVersions.map((v) => (
                              <span key={v} className="font-mono text-xs">{v}</span>
                            ))}
                          </div>
                        ) : null}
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
 * One advisory's blast radius.
 *
 * The page someone opens the morning a CVE is announced. Currently-affected projects
 * sort first, because "what do we need to fix" comes before "what did we used to ship".
 */
export function AdvisoryDetailPage() {
  const { vulnerabilityId } = useParams<{ vulnerabilityId: string }>();
  const { isAdmin } = useAuth();
  const { data: status } = useVulnStatus();
  const { data, isLoading, error, refetch } = useAdvisoryImpact(vulnerabilityId);

  if (status && !status.enabled) {
    return (
      <>
        <PageHeader title={vulnerabilityId ?? "Advisory"} />
        <ScanningDisabledNotice what="Vulnerability findings" isAdmin={isAdmin} />
      </>
    );
  }

  if (isLoading) return <LoadingBlock label="Loading advisory" />;
  if (error) return <ErrorBanner error={error} onRetry={() => void refetch()} />;
  if (!data) return null;

  const { advisory } = data;
  const current = data.projects.filter((a) => a.current);
  const historical = data.projects.filter((a) => !a.current);

  return (
    <>
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            <Mono>{shownId(advisory)}</Mono>
            <SeverityBadge severity={advisory.severity} />
            {advisory.malicious ? <MaliciousBadge /> : null}
            {advisory.knownExploited ? (
              <KevBadge />
            ) : null}
          </span>
        }
        subtitle={
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            {advisory.malicious ? (
              <span className="font-medium text-danger">Malware: counted under Malicious Packages</span>
            ) : (
              <>
                <span>
                  {formatNumber(current.length)} project{current.length === 1 ? "" : "s"} affected now
                </span>
                <span>{formatNumber(advisory.affectedPackages)} package versions</span>
              </>
            )}
            {advisory.fixAvailable ? <span className="text-ok">A fix is available</span> : null}
            {/* Where an attacker has to be, in plain words, from the CVSS vector. */}
            <span className={isOpenRemoteAttack(advisory.exploitability) ? "font-medium text-danger" : undefined}>
              {describeExploitability(advisory.exploitability)}
            </span>
          </span>
        }
        actions={
          <Link to="/vulnerabilities" className="text-sm text-accent hover:underline">
            ← All advisories
          </Link>
        }
      />

      <InPlainWords advisory={advisory} current={current} historical={historical.length} />

      <AdvisoryAboutCard advisory={advisory} />

      <ImpactTable
        title="Affected now"
        subtitle="The affected package is in these projects' current builds."
        rows={current}
        advisoryId={data.advisory.vulnerabilityId}
        emptyHint="No project currently ships an affected package version."
      />

      {historical.length > 0 ? (
        <div className="mt-4">
          <ImpactTable
            title="Previously affected"
            subtitle="These projects shipped an affected version at some point but their current build does not."
            rows={historical}
            advisoryId={data.advisory.vulnerabilityId}
            emptyHint=""
          />
        </div>
      ) : null}

      {data.truncated ? (
        <p className="mt-3 text-xs text-warn">
          Only the first 500 projects are listed - this advisory affects more than that.
        </p>
      ) : null}
    </>
  );
}

function ImpactTable({
  title,
  subtitle,
  rows,
  advisoryId,
  emptyHint,
}: {
  title: string;
  subtitle: string;
  rows: AdvisoryImpact["projects"];
  advisoryId: string;
  emptyHint: string;
}) {
  return (
    <Card>
      <CardHeader
        title={title}
        subtitle={subtitle}
        actions={
          rows.length > 0 ? (
            <ExportTableButton
              title={title}
              filename={`${advisoryId}-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`}
              fetchRows={async () => {
                // The page lists up to 500 projects; the export asks for all of them.
                const full = await api.getFull<AdvisoryImpact>(`/vulnerabilities/${encodeURIComponent(advisoryId)}`);
                const wanted = full.projects.filter((a) => a.current === rows[0]?.current);
                return { rows: wanted, total: wanted.length };
              }}
              columns={[
                { header: "Project", value: (r) => r.projectName, width: 36 },
                { header: "Status", value: (r) => r.projectStatus, width: 14 },
                { header: "In Current Build", value: (r) => (r.current ? "yes" : "no"), width: 14 },
                {
                  header: "Affected Packages",
                  value: (r) => exportList(r.packages.map((p) => `${p.name} ${p.version ?? "unknown"}`)),
                  width: 40,
                },
                // One per package, in the same order.
                { header: "Severity", value: (r) => exportList(r.packages.map((p) => p.severity)), width: 14 },
                { header: "Ecosystems", value: (r) => exportList([...new Set(r.packages.map((p) => p.ecosystem))]), width: 14 },
                {
                  header: "Fixed In",
                  value: (r) => exportList([...new Set(r.packages.flatMap((p) => p.fixVersions))]),
                  width: 20,
                },
                {
                  header: "Locations",
                  value: (r) => exportList(r.packages.flatMap((p) => p.location.paths ?? [])),
                  width: 50,
                },
                { header: "Last Seen", value: (r) => exportDate(r.lastSeenAt), width: 18 },
                { header: "Major upgrade", value: (r) => (r.packages.some((p) => p.step?.majorUpgrade) ? "yes" : "no"), width: 14 },
                { header: "What to do", value: (r) => exportList([...new Set(r.packages.flatMap((p) => (p.step ? [stepInWords(p.step)] : [])))]), width: 60 },
              ]}
            />
          ) : undefined
        }
      />
      {rows.length === 0 ? (
        <EmptyState title="None" hint={emptyHint} />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th>Project</Th>
                <Th width="110px">Status</Th>
                <Th>Affected Packages</Th>
                <Th width="90px">Severity</Th>
                <Th width="160px">Fixed In</Th>
                <Th width="170px">Last Seen</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <Tr key={row.instanceId}>
                  <Td>
                    <Link
                      to={projectHref(row, "?tab=vulnerabilities")}
                      className="font-medium text-accent hover:underline"
                    >
                      {row.projectName}
                    </Link>
                  </Td>
                  <Td>
                    <StatusBadge status={row.projectStatus} />
                  </Td>
                  <Td>
                    <span className="flex flex-col gap-1.5">
                      {row.packages.map((pkg) => (
                        <span key={pkg.componentId}>
                          <span className="whitespace-nowrap">
                            <span className="text-text-base">{pkg.name}</span>{" "}
                            <Mono>{pkg.version ?? "unknown"}</Mono>{" "}
                            <EcosystemBadge ecosystem={pkg.ecosystem} />{" "}
                            <OriginBadge origin={pkg.location.origin} />{" "}
                            {pkg.location.seenIn === "source" ? <FromSourceBadge /> : null}
                          </span>
                          {/* Stacked rather than wrapped now that each package carries a
                              path: side by side, two long paths become unreadable. */}
                          <ComponentLocationCell location={pkg.location} compact />
                        </span>
                      ))}
                    </span>
                  </Td>
                  <Td>
                    {/* Each package's own; the page header shows the highest of them. Said once when all agree. */}
                    <span className="flex flex-col items-start gap-1">
                      {(new Set(row.packages.map((p) => p.severity)).size === 1 ? row.packages.slice(0, 1) : row.packages).map((pkg) => (
                        <SeverityBadge key={pkg.componentId} severity={pkg.severity} />
                      ))}
                    </span>
                  </Td>
                  <Td>
                    {/* One cell per package, so each fix is read against its own version. */}
                    <span className="flex flex-col gap-1">
                      {row.packages.map((pkg) => (
                        <FixCell
                          key={pkg.componentId}
                          fixState={pkg.fixState}
                          fixVersions={pkg.fixVersions}
                          installed={pkg.version}
                          sources={pkg.sources}
                          {...(pkg.step ? { step: pkg.step } : {})}
                          {...(pkg.fixAnswer ? { answer: pkg.fixAnswer } : {})}
                          ecosystem={pkg.ecosystem}
                        />
                      ))}
                    </span>
                  </Td>
                  <Td>
                    <LastSeen scanId={row.lastSeenScanId} at={row.lastSeenAt} />
                    {row.sourceNotChecked ? <SourceSinceNote /> : null}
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

/** One row per advisory, as the advisory list shows it. */
/** One row per advisory and project: the export behind "which projects have CVE-x". */
const AFFECTED_PROJECT_COLUMNS: ExportColumn<AdvisoryProjectRow>[] = [
  { header: "Advisory", value: (r) => shownId(r), width: 22 },
  { header: "Aliases", value: (r) => exportList(otherIds(r)), width: 22 },
  { header: "Severity", value: (r) => r.severity, width: 10 },
  { header: "CVSS", value: (r) => r.cvssBaseScore, width: 7 },
  { header: "Attack From", value: (r) => exportAttackVector(r.exploitability), width: 30 },
  { header: "CVSS Vector", value: (r) => r.cvssVector, width: 44 },
  { header: "KEV", value: (r) => (r.knownExploited ? "yes" : "no"), width: 12 },
  { header: "Project", value: (r) => r.projectName, width: 32 },
  { header: "In Current Build", value: (r) => (r.current ? "yes" : "no"), width: 12 },
  { header: "Squads", value: (r) => exportList(r.squads), width: 24 },
  { header: "Tribes", value: (r) => exportList(r.tribes), width: 20 },
  { header: "Owner", value: (r) => r.owner, width: 20 },
  { header: "Affected Packages", value: (r) => exportList(r.packages), width: 40 },
  { header: "Fix Available", value: (r) => (r.fixAvailable ? "yes" : "no"), width: 10 },
  { header: "Fixed In", value: (r) => exportList(r.fixVersions), width: 24 },
  { header: "Last Seen", value: (r) => exportDate(r.lastSeenAt), width: 18 },
  { header: "Major upgrade", value: (r) => (r.majorUpgrade ? "yes" : "no"), width: 14 },
  { header: "What to do", value: (r) => exportList(r.whatToDo), width: 60 },
];

const ADVISORY_EXPORT_COLUMNS: ExportColumn<AdvisorySummary>[] = [
  { header: "Severity", value: (a) => a.severity, width: 10 },
  { header: "Advisory", value: (a) => shownId(a), width: 22 },
  { header: "Aliases", value: (a) => exportList(otherIds(a)), width: 22 },
  { header: "CVSS", value: (a) => a.cvssBaseScore, width: 7 },
  { header: "EPSS", value: (a) => a.epssScore, width: 8 },
  { header: "KEV", value: (a) => (a.knownExploited ? "yes" : "no"), width: 14 },
  { header: "Attack From", value: (a) => exportAttackVector(a.exploitability), width: 34 },
  { header: "CVSS Vector", value: (a) => a.cvssVector, width: 44 },
  { header: "Summary", value: (a) => a.summary, width: 40 },
  { header: "Description", value: (a) => a.description, width: 60 },
  { header: "Weaknesses (CWE)", value: (a) => exportList(a.cwes), width: 18 },
  { header: "Packages", value: (a) => a.affectedPackages, width: 10 },
  { header: "Package Versions", value: (a) => exportList(a.affectedPackageList), width: 40 },
  { header: "Projects", value: (a) => a.currentProjects, width: 10 },
  { header: "Project Names", value: (a) => exportList(a.currentProjectList), width: 40 },
  { header: "Squads", value: (a) => exportList(a.squads), width: 30 },
  { header: "Tribes", value: (a) => exportList(a.tribes), width: 24 },
  { header: "Fix Available", value: (a) => (a.fixAvailable ? "yes" : "no"), width: 12 },
  { header: "Found By", value: (a) => exportList(a.foundBy.map((s) => VULN_SCANNER_LABELS[s])), width: 22 },
  { header: "References", value: (a) => exportList(a.urls), width: 50 },
];

/**
 * What the advisory is, in the order a reader needs it: what it is called, what it does, how
 * it is exploited, how likely that is, what class of flaw it is, and where to read more.
 *
 * Every line is drawn from the advisory's own data. The plain-language exploitability
 * sentence is a translation of the CVSS vector beside it, so a reader can check one against
 * the other.
 */
const URGENCY_WORDS: Record<Urgency, string> = {
  now: "Fix now",
  soon: "Fix soon",
  later: "When convenient",
  none: "No fix yet",
};

/**
 * The page starts in plain words: does it affect us, what to do, how urgent. The details
 * (scores, vectors, references) follow below for whoever wants them.
 */
function InPlainWords({
  advisory,
  current,
  historical,
}: {
  advisory: AdvisoryDetail;
  current: AdvisoryImpact["projects"];
  historical: number;
}) {
  // Malware is not counted here, so "not affected" would be wrong: say where it is instead.
  if (advisory.malicious) {
    return (
      <Card className="mb-4">
        <dl className="grid gap-4 p-4 sm:grid-cols-3">
          <div>
            <dt className="text-xs font-semibold tracking-wide text-text-faint uppercase">Does it affect us?</dt>
            <dd className="mt-1 text-sm text-text-base">
              <strong>It is malware.</strong> The packages it was found on are listed under{" "}
              <Link to="/malicious" className="text-accent hover:underline">
                Malicious Packages
              </Link>
              , not here.
            </dd>
          </div>
          <div>
            <dt className="text-xs font-semibold tracking-wide text-text-faint uppercase">What to do</dt>
            <dd className="mt-1 text-sm text-text-base">
              Remove the package and rebuild, then rotate every credential the build machines could read.
            </dd>
          </div>
          <div>
            <dt className="text-xs font-semibold tracking-wide text-text-faint uppercase">How urgent?</dt>
            <dd className="mt-1 text-sm font-medium text-danger">Now, wherever it was installed.</dd>
          </div>
        </dl>
      </Card>
    );
  }
  const remote = advisory.exploitability.attackVector === "network";
  const open = current.flatMap((a) => a.packages).filter((p) => p.fixState !== "fixed");
  const needsDecision = open.some((p) => p.step?.group === "decision");
  const namedElsewhere = open.some((p) => isUndecidedFix(p.fixAnswer));
  const urgency = findingUrgency({
    fixable: advisory.fixAvailable,
    usedInAttacks: advisory.knownExploited,
    severity: advisory.severity,
    remote,
  });
  const why =
    urgency === "now"
      ? advisory.knownExploited
        ? "it is on the KEV list (used in real attacks) and a fix is available."
        : "it is critical, can be attacked remotely, and a fix is available."
      : urgency === "soon"
        ? `it is ${advisory.severity} and a fix is available.`
        : urgency === "later"
          ? `it is ${advisory.severity} severity; plan the upgrade with your next change.`
          : advisory.knownExploited
            ? `it is on the KEV list (used in real attacks), and no fix is ${namedElsewhere ? "confirmed" : "known"}. Decide now.`
            : namedElsewhere
              ? "a fix is named only for another package of the same advisory. Check it, and decide."
            : needsDecision
              ? "waiting will not bring a fix for at least one of your packages."
              : "no fix has been published. It moves up in the action plan as soon as one is.";

  const isOs = (p: { kind: string; ecosystem: string }) =>
    p.kind === "os" || p.kind === "runtime" || (osPackageEcosystems as readonly string[]).includes(p.ecosystem.toLowerCase());
  const packages = current.flatMap((a) => a.packages);
  const steps = new Set<string>();
  const without = new Set<string>();
  for (const p of packages) {
    if (p.fixState !== "fixed") {
      // The same words as in the project's own table.
      if (p.step) without.add(stepInWords(p.step));
      continue;
    }
    if (isOs(p)) steps.add("Move to a newer release of the runtime image and rebuild the application on it (docker build --pull). Do not upgrade its packages one by one.");
    else if (p.upgradeTo === null) steps.add(`${p.fixVersions.join(" or ")} of ${p.name} fixes this one, but no single version is known to clear every vulnerability of the package that has a fix. Check the advisories.`);
    else steps.add(`Require ${p.name} ${p.upgradeTo ?? p.fixVersions[0] ?? "(a fixed version)"} in the application${p.version ? ` (now ${p.version})` : ""}, then rebuild.${p.staysOpen ? ` ${staysOpenText(p.staysOpen)}` : ""}${(p.upgradeTo ? p.upgradeMajor : p.step?.majorUpgrade) ? " Major upgrade: check for breaking changes and test." : ""}`);
  }
  const names = current.map((a) => a.projectName);

  return (
    <Card className="mb-4">
      <dl className="grid gap-4 p-4 sm:grid-cols-3">
        <div>
          <dt className="text-xs font-semibold tracking-wide text-text-faint uppercase">Does it affect us?</dt>
          <dd className="mt-1 text-sm text-text-base">
            {current.length > 0 ? (
              <>
                <strong>Yes.</strong> {current.length} {current.length === 1 ? "project ships" : "projects ship"} an affected
                version now: {names.slice(0, 5).join(", ")}
                {names.length > 5 ? ` and ${names.length - 5} more` : ""}.
              </>
            ) : (
              <>
                <strong>Not now.</strong> No current build has an affected version
                {historical > 0 ? `; ${historical} ${historical === 1 ? "project" : "projects"} used to` : ""}.
              </>
            )}
          </dd>
        </div>
        <div>
          <dt className="text-xs font-semibold tracking-wide text-text-faint uppercase">What to do</dt>
          <dd className="mt-1 text-sm text-text-base">
            {current.length === 0 ? (
              "Nothing."
            ) : steps.size + without.size > 0 ? (
              <ul className="list-disc space-y-0.5 pl-4">
                {[...steps, ...without].slice(0, 4).map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            ) : (
              "No fix has been published yet. Nothing to do but watch it."
            )}
          </dd>
        </div>
        <div>
          <dt className="text-xs font-semibold tracking-wide text-text-faint uppercase">How urgent?</dt>
          <dd className="mt-1 text-sm text-text-base">
            {current.length === 0 ? (
              "Not urgent for us now."
            ) : (
              <>
                <strong className={urgency === "now" || (urgency === "none" && advisory.knownExploited) ? "text-danger" : undefined}>
                  {urgency !== "none" ? URGENCY_WORDS[urgency] : advisory.knownExploited ? "KEV without a fix" : needsDecision ? "Needs a decision" : URGENCY_WORDS.none}
                </strong>
                : {why}
              </>
            )}
            <div className="mt-1 text-xs text-text-muted">{describeExploitability(advisory.exploitability)}</div>
          </dd>
        </div>
      </dl>
    </Card>
  );
}

function AdvisoryAboutCard({ advisory }: { advisory: AdvisoryDetail }) {
  const cvss = decodeCvss(advisory.cvssVector);
  const references = groupReferences(advisory.urls);

  return (
    <Card className="mb-4">
      <CardHeader title="About This Vulnerability" />
      <div className="space-y-5 p-4">
        <section>
          {advisory.summary ? (
            <h3 className="mb-1.5 text-sm font-semibold text-text-base">{advisory.summary}</h3>
          ) : null}
          {advisory.description ? (
            // pre-line: NVD separates the affected release lines with newlines, and running
            // them together into one sentence makes them unreadable.
            <p className="max-w-[90ch] text-sm leading-relaxed whitespace-pre-line text-text-base">
              {advisory.description}
            </p>
          ) : (
            <p className="text-sm text-text-faint">The vulnerability database carries no description for this advisory.</p>
          )}
        </section>

        <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <Field label="Severity">
            <SeverityBadge severity={advisory.severity} />
          </Field>
          <Field label="CVSS base score">
            {advisory.cvssBaseScore === null ? " - " : `${advisory.cvssBaseScore.toFixed(1)}${cvss ? ` (CVSS ${cvss.version})` : ""}`}
          </Field>
          <Field label="Chance of exploitation (EPSS)">
            {/* Shown as a percentage because a raw 0.99999 reads as a score rather than a
                probability, and this one genuinely means "almost certainly exploited". */}
            {advisory.epssScore === null ? (
              " - "
            ) : (
              <span title="Estimated probability of exploitation in the wild in the next 30 days.">
                {(advisory.epssScore * 100).toFixed(2)}% in 30 days
                {advisory.epssPercentile !== null ? (
                  <span className="block text-[11px] text-text-faint">
                    higher than {Math.floor(advisory.epssPercentile * 100)}% of all CVEs
                  </span>
                ) : null}
              </span>
            )}
          </Field>
          <Field label="Also known as">
            {otherIds(advisory).length > 0 ? <Mono>{otherIds(advisory).join(", ")}</Mono> : " - "}
          </Field>
          <Field label="Reported by">
            {advisory.foundBy.length > 0 ? advisory.foundBy.map((s) => VULN_SCANNER_LABELS[s]).join(", ") : " - "}
          </Field>
        </dl>

        {advisory.malicious ? (
          <p className="rounded-md border border-danger/40 bg-danger-subtle px-3 py-2 text-xs text-danger">
            This is malware, not a vulnerability: the packages it was found on are listed under{" "}
            <Link to="/malicious" className="font-medium underline">
              Malicious Packages
            </Link>{" "}
            and counted there only. Removing the package is not enough: assume any machine that
            installed it is compromised, and rotate the secrets it could reach.
          </p>
        ) : null}
        {advisory.knownExploited ? (
          <p className="rounded-md border border-danger/40 bg-danger-subtle px-3 py-2 text-xs text-danger">
            KEV: on CISA's Known Exploited Vulnerabilities list. Attackers are already using this in
            the wild. Treat it as urgent regardless of its score.
          </p>
        ) : null}

        {cvss ? (
          <section>
            <h3 className="mb-1.5 text-xs font-medium text-text-muted">How it can be exploited</h3>
            <p className="mb-2 max-w-[90ch] text-sm text-text-base">{cvss.sentence}</p>
            <div className="flex flex-wrap gap-1.5">
              {cvss.metrics.map((metric) => (
                <Badge key={metric.label} tone={metric.severe ? "warn" : "neutral"}>
                  {metric.label}: {metric.value}
                </Badge>
              ))}
            </div>
            <p className="mt-1.5">
              <Mono title="The CVSS vector these are read from">{advisory.cvssVector}</Mono>
            </p>
          </section>
        ) : null}

        {advisory.cwes.length > 0 ? (
          <section>
            <h3 className="mb-1.5 text-xs font-medium text-text-muted">Type of weakness</h3>
            <ul className="flex flex-col gap-0.5 text-sm">
              {advisory.cwes.map((cwe) => (
                <li key={cwe}>
                  <a href={cweUrl(cwe)} target="_blank" rel="noreferrer noopener" className="text-accent hover:underline">
                    <span className="font-mono text-xs">{cwe}</span>
                    {cweName(cwe) ? <span className="ml-2">{cweName(cwe)}</span> : null}
                  </a>
                </li>
              ))}
            </ul>
          </section>
        ) : null}

        {references.length > 0 ? (
          <section>
            <h3 className="mb-1.5 text-xs font-medium text-text-muted">References</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              {references.map(([kind, urls]) => (
                <div key={kind} className="min-w-0">
                  <div className="mb-0.5 text-[11px] font-semibold tracking-wide text-text-faint uppercase">
                    {REFERENCE_KIND_LABELS[kind]}
                  </div>
                  <ul className="flex flex-col gap-0.5">
                    {urls.map((url) => (
                      <li key={url} className="min-w-0">
                        <a
                          href={url}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="block truncate text-xs text-accent hover:underline"
                          title={url}
                        >
                          {url}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </section>
        ) : null}

        {advisory.dataSource ? (
          <p className="text-[11px] text-text-faint">
            Reported by{" "}
            {/^https?:\/\//.test(advisory.dataSource) ? (
              <a href={advisory.dataSource} target="_blank" rel="noreferrer noopener" className="hover:underline">
                {advisory.dataSource}
              </a>
            ) : (
              advisory.dataSource
            )}
          </p>
        ) : null}
      </div>
    </Card>
  );
}

const FIX_STATES = ["fixed", "not-fixed", "unknown", "wont-fix"] as const;
const FIX_STATE_LABELS: Record<(typeof FIX_STATES)[number], string> = {
  fixed: "Fix available",
  "not-fixed": "No fix yet",
  unknown: "Fix unknown",
  "wont-fix": "Won't fix",
};
const SEVERITY_LABEL = (s: string) => s[0]!.toUpperCase() + s.slice(1);

type FilterState = ReturnType<typeof urlSpec.parse>;

/** How many filters are narrowing the list, for the header and "Clear all". */
function activeFilterCount(s: FilterState): number {
  return [
    s.q !== "",
    s.scope !== "all",
    s.severity.length > 0,
    s.fixState.length > 0,
    s.nextStep.length > 0,
    s.knownExploited,
    !s.currentOnly,
    s.project.length > 0,
    s.squad.length > 0,
    s.tribe.length > 0,
    s.group.length > 0,
    s.owner !== "",
    s.ecosystem.length > 0,
    s.cvssMin !== "",
    s.attackVector.length > 0,
    s.noPrerequisites,
    s.cvss.length > 0,
    s.cvssVersion.length > 0,
    s.epssMin !== "",
    s.foundBy.length > 0,
    s.singleSource,
    s.cwe !== "",
    s.firstSeenFrom !== "",
    s.firstSeenTo !== "",
    s.includeSuppressed,
  ].filter(Boolean).length;
}

/** The URL parameters for the advisory search, from the page state. */
function advisoryParams(s: FilterState): Record<string, unknown> {
  return {
    q: s.q || undefined,
    scope: s.scope,
    severity: s.severity,
    fixState: s.fixState,
    nextStep: s.nextStep,
    knownExploited: s.knownExploited ? "true" : undefined,
    currentOnly: s.currentOnly ? undefined : "false",
    project: s.project,
    squad: s.squad,
    tribe: s.tribe,
    group: s.group,
    owner: s.owner || undefined,
    ecosystem: s.ecosystem,
    cvssMin: s.cvssMin || undefined,
    attackVector: s.attackVector,
    noPrerequisites: s.noPrerequisites ? "true" : undefined,
    cvss: s.cvss,
    cvssVersion: s.cvssVersion,
    epssMin: s.epssMin ? Number(s.epssMin) / 100 : undefined,
    foundBy: s.foundBy,
    singleSource: s.singleSource ? "true" : undefined,
    cwe: s.cwe || undefined,
    firstSeenFrom: s.firstSeenFrom || undefined,
    firstSeenTo: s.firstSeenTo || undefined,
    includeSuppressed: s.includeSuppressed ? "true" : undefined,
    sortBy: s.sortBy,
    sortDir: s.sortDir,
    page: s.page,
    pageSize: 50,
  };
}

/** Text typed into a filter, committed after a pause rather than on every keystroke. */
function DebouncedText({
  value,
  onCommit,
  placeholder,
  ariaLabel,
}: {
  value: string;
  onCommit: (value: string) => void;
  placeholder: string;
  ariaLabel: string;
}) {
  const [text, setText] = useState(value);
  const debounced = useDebounced(text, 400);
  useEffect(() => setText(value), [value]);
  useEffect(() => {
    if (debounced !== value) onCommit(debounced);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debounced]);
  return <TextInput value={text} onChange={setText} placeholder={placeholder} ariaLabel={ariaLabel} />;
}

/** The filters a view is made of: every filter, not the sort or the page. */
const VIEW_KEYS = (Object.keys(DEFAULTS) as Array<keyof FilterState>).filter(
  (k) => k !== "sortBy" && k !== "sortDir" && k !== "page",
);

/** The filters as a URL query, in a fixed order, so equal filters give equal text. */
function viewQuery(s: FilterState): string {
  const out = new URLSearchParams();
  for (const key of VIEW_KEYS) {
    const value = s[key] as unknown;
    const fallback = DEFAULTS[key] as unknown;
    if (Array.isArray(value)) [...value].sort().forEach((v) => out.append(key, String(v)));
    else if (value !== fallback) out.append(key, String(value));
  }
  return out.toString();
}

/** Ready-made views: the questions people ask most. */
const PRESET_VIEWS: FilterView[] = [
  {
    name: "Fix first",
    title: "Critical and high, attackable remotely, with a fix available",
    query: viewQuery({ ...DEFAULTS, severity: ["critical", "high"], fixState: ["fixed"], attackVector: ["network"] }),
  },
  {
    name: "Remote, no sign-in",
    title: "Attackable over the network without signing in or anybody's action",
    query: viewQuery({ ...DEFAULTS, attackVector: ["network"], noPrerequisites: true }),
  },
  {
    name: "KEV",
    title: "On CISA's Known Exploited Vulnerabilities list",
    query: viewQuery({ ...DEFAULTS, knownExploited: true }),
  },
  {
    name: "No fix yet",
    title: "Critical and high that can only wait for a fix. What will not be fixed is under Needs a decision",
    query: viewQuery({ ...DEFAULTS, severity: ["critical", "high"], nextStep: ["waiting"] }),
  },
  {
    name: "Needs a decision",
    title: "Will not be fixed here, support has ended, or a KEV without a known fix",
    query: viewQuery({ ...DEFAULTS, nextStep: ["decision"] }),
  },
];

const SCOPE_LABELS: Record<(typeof SCOPES)[number], string> = {
  app: "Application",
  os: "Runtime image",
  all: "Everything",
};

/**
 * Every way the advisory list can be narrowed, in the shared filter bar.
 *
 * On the bar: the search and the filters people reach for first (package scope, severity, fix,
 * squad, attack from). Behind "More filters": where it ships, what it is, risk scores, every CVSS
 * base metric, and where the finding came from. Every filter in force is a chip; every value is
 * in the URL, so a view can be bookmarked or pasted into a ticket, and the exports take exactly it.
 */
function AdvisoryFilters({
  state,
  setState,
  total,
}: {
  state: FilterState;
  setState: (patch: Partial<FilterState>) => void;
  total: number | undefined;
}) {
  const [appTerm, setAppTerm] = useState("");
  const debouncedAppTerm = useDebounced(appTerm, 250);
  const projects = useProjects({ search: debouncedAppTerm || undefined, pageSize: 50, sortBy: "name", sortDir: "asc" });
  const squads = useAttributeValues("squad");
  const tribes = useAttributeValues("tribe");
  const owners = useAttributeValues("owner");
  const groups = useGroups({ pageSize: 200 });
  const ecosystems = useComponentEcosystems();
  const set = (patch: Partial<FilterState>) => setState({ ...patch, page: 1 });
  // Attribute values can hold several names, comma-separated; offer each name once.
  const names = (values: string[] | undefined) =>
    [...new Set((values ?? []).flatMap((v) => v.split(",").map((s) => s.trim())).filter(Boolean))].sort((a, b) =>
      a.localeCompare(b),
    );
  const clearAll = () => setState({ ...DEFAULTS, sortBy: state.sortBy, sortDir: state.sortDir });

  // On the bar, so not counted on the "More filters" button.
  const onBar = [state.q !== "", state.scope !== "all", state.severity.length > 0, state.fixState.length > 0, state.squad.length > 0, state.attackVector.length > 0].filter(Boolean).length;
  const inPanel = activeFilterCount(state) - onBar;

  const list = (label: string, id: keyof FilterState, values: readonly string[], show: (v: string) => string = (v) => v): FilterChip[] =>
    values.length > 0 ? [{ id, label, value: values.map(show).join(", "), onRemove: () => set({ [id]: [] } as Partial<FilterState>) }] : [];
  const one = (on: boolean, id: string, label: string, value: string, reset: Partial<FilterState>): FilterChip[] =>
    on ? [{ id, label, value, onRemove: () => set(reset) }] : [];
  const chips: FilterChip[] = [
    ...one(state.q !== "", "q", "Search", state.q, { q: "" }),
    ...one(state.scope !== "all", "scope", "Packages", SCOPE_LABELS[state.scope], { scope: "all" }),
    ...one(!state.currentOnly, "currentOnly", "Builds", "Also older builds", { currentOnly: true }),
    ...list("Severity", "severity", state.severity, SEVERITY_LABEL),
    ...list("Fix", "fixState", state.fixState, (v) => FIX_STATE_LABELS[v as (typeof FIX_STATES)[number]] ?? v),
    ...list("What to do", "nextStep", state.nextStep, (v) => FINDING_SHOW_LABELS[v as FindingShow]),
    ...list("Attack from", "attackVector", state.attackVector, attackVectorOptionLabel),
    ...one(state.noPrerequisites, "noPrerequisites", "Needs", "No sign-in or user action", { noPrerequisites: false }),
    ...cvssChips(state, set),
    ...one(state.cvssMin !== "", "cvssMin", "CVSS", `${state.cvssMin} or higher`, { cvssMin: "" }),
    ...one(state.epssMin !== "", "epssMin", "EPSS", `${state.epssMin}% or higher`, { epssMin: "" }),
    ...one(state.knownExploited, "knownExploited", "KEV", "Yes", { knownExploited: false }),
    ...list("Project", "project", state.project),
    ...list("Squad", "squad", state.squad),
    ...list("Tribe", "tribe", state.tribe),
    ...list("Group", "group", state.group),
    ...one(state.owner !== "", "owner", "Owner", state.owner, { owner: "" }),
    ...list("Package type", "ecosystem", state.ecosystem),
    ...one(state.cwe !== "", "cwe", "Weakness", state.cwe, { cwe: "" }),
    ...list("Found by", "foundBy", state.foundBy, (v) => VULN_SCANNER_LABELS[v as VulnScanner] ?? v),
    ...one(state.singleSource, "singleSource", "Scanners", "Only one reported it", { singleSource: false }),
    ...one(state.firstSeenFrom !== "", "firstSeenFrom", "First seen from", state.firstSeenFrom, { firstSeenFrom: "" }),
    ...one(state.firstSeenTo !== "", "firstSeenTo", "First seen to", state.firstSeenTo, { firstSeenTo: "" }),
    ...one(state.includeSuppressed, "includeSuppressed", "Accepted risks", "Included", { includeSuppressed: false }),
  ];

  const dateInput = (value: string, onChange: (v: string) => void, label: string) => (
    <input
      type="date"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      aria-label={label}
      className="h-[34px] w-full rounded-md border border-border-strong bg-bg-raised px-2 text-sm text-text-base"
    />
  );

  return (
    <FilterBar
      search={
        <FilterField label="Search">
          <DebouncedText
            value={state.q}
            onCommit={(q) => set({ q })}
            placeholder="CVE-2021-44228, GHSA-…, or a package"
            ariaLabel="Search advisories"
          />
        </FilterField>
      }
      quick={
        <>
          <FilterField label="Packages" className="w-[170px]">
            <Select
              value={state.scope}
              onChange={(scope) => set({ scope: scope as (typeof SCOPES)[number] })}
              ariaLabel="Package scope"
              options={SCOPES.map((v) => ({ value: v, label: SCOPE_LABELS[v] }))}
            />
          </FilterField>
          <FilterField label="Severity" className="w-[140px]">
            <MultiSelect
              label="Severities"
              options={[...SEVERITY_ORDER]}
              selected={state.severity}
              onChange={(severity) => set({ severity: severity as VulnSeverity[] })}
              renderOption={SEVERITY_LABEL}
            />
          </FilterField>
          <FilterField label="Fix" className="w-[140px]">
            <MultiSelect
              label="Fix states"
              options={[...FIX_STATES]}
              selected={state.fixState}
              onChange={(fixState) => set({ fixState: fixState as Array<(typeof FIX_STATES)[number]> })}
              renderOption={(v) => FIX_STATE_LABELS[v as (typeof FIX_STATES)[number]] ?? v}
            />
          </FilterField>
          <FilterField label="Squad" className="w-[140px]">
            <MultiSelect label="Squads" options={names(squads.data)} selected={state.squad} onChange={(squad) => set({ squad })} />
          </FilterField>
          <FilterField label="Attack from" className="w-[140px]">
            <MultiSelect
              label="Where an attacker has to be"
              options={[...ATTACK_VECTOR_OPTIONS]}
              selected={state.attackVector}
              onChange={(attackVector) => set({ attackVector: attackVector as AttackVectorFilter[] })}
              renderOption={attackVectorOptionLabel}
            />
          </FilterField>
        </>
      }
      views={
        <ViewsBar
          storageKey="sbom.views.vulnerabilities"
          presets={PRESET_VIEWS}
          current={viewQuery(state)}
          apply={(query) =>
            setState({ ...urlSpec.parse(new URLSearchParams(query)), sortBy: state.sortBy, sortDir: state.sortDir, page: 1 })
          }
        />
      }
      chips={chips}
      onClearAll={clearAll}
      panelCount={inPanel}
      resultLabel={total === undefined ? undefined : `${formatNumber(total)} advisories match`}
      panel={
        <>
          <PanelSection title="Where it ships">
            <FilterField label="Project">
              <MultiSelect
                label="Projects"
                options={(projects.data?.items ?? []).map((a) => a.name)}
                selected={state.project}
                onChange={(project) => set({ project })}
                onSearch={setAppTerm}
                loading={projects.isLoading}
              />
            </FilterField>
            <FilterField label="Tribe">
              <MultiSelect label="Tribes" options={names(tribes.data)} selected={state.tribe} onChange={(tribe) => set({ tribe })} />
            </FilterField>
            <FilterField label="Group">
              <MultiSelect
                label="Groups"
                options={(groups.data?.items ?? []).map((g) => g.name).sort((a, b) => a.localeCompare(b))}
                selected={state.group}
                onChange={(group) => set({ group })}
              />
            </FilterField>
            <FilterField label="Owner">
              <Select
                value={state.owner}
                onChange={(owner) => set({ owner })}
                ariaLabel="Owner"
                options={[{ value: "", label: "Any" }, ...names(owners.data).map((o) => ({ value: o, label: o }))]}
              />
            </FilterField>
            <FilterField label="Builds">
              <Select
                value={state.currentOnly ? "current" : "all"}
                onChange={(v) => set({ currentOnly: v === "current" })}
                ariaLabel="Builds"
                options={[
                  { value: "current", label: "Current builds only" },
                  { value: "all", label: "Also older builds" },
                ]}
              />
            </FilterField>
          </PanelSection>

          <PanelSection title="Risk">
            <FilterField label="Minimum CVSS score">
              <Select
                value={state.cvssMin}
                onChange={(cvssMin) => set({ cvssMin })}
                ariaLabel="Minimum CVSS"
                options={[
                  { value: "", label: "Any" },
                  ...["4", "5", "6", "7", "8", "9", "9.5"].map((v) => ({ value: v, label: `${v} or higher` })),
                ]}
              />
            </FilterField>
            <FilterField label="Chance of exploitation (EPSS)">
              <Select
                value={state.epssMin}
                onChange={(epssMin) => set({ epssMin })}
                ariaLabel="Minimum EPSS"
                options={[
                  { value: "", label: "Any" },
                  ...["1", "5", "10", "25", "50"].map((v) => ({ value: v, label: `${v}% or higher` })),
                ]}
              />
            </FilterField>
            <FilterField label="KEV">
              <Select
                value={state.knownExploited ? "yes" : ""}
                onChange={(v) => set({ knownExploited: v === "yes" })}
                ariaLabel="KEV"
                options={[
                  { value: "", label: "Any" },
                  { value: "yes", label: "Only on CISA's KEV list" },
                ]}
              />
            </FilterField>
            <div className="flex items-end pb-1.5">
              <Checkbox
                checked={state.noPrerequisites}
                onChange={(noPrerequisites) => set({ noPrerequisites })}
                label="No sign-in or user action needed"
              />
            </div>
          </PanelSection>

          <PanelSection
            title="CVSS details"
            note="Every base metric of the advisory's CVSS vector. Choices within one metric are alternatives; different metrics must all match. Advisories without a vector drop out once a metric is chosen."
          >
            <CvssFilterSection value={state} onChange={set} />
          </PanelSection>

          <PanelSection title="What it is">
            <FilterField label="Package type">
              <MultiSelect
                label="Package types"
                options={(ecosystems.data ?? []).map((e) => e.ecosystem)}
                selected={state.ecosystem}
                onChange={(ecosystem) => set({ ecosystem })}
              />
            </FilterField>
            <FilterField label="Weakness (CWE)">
              <DebouncedText value={state.cwe} onCommit={(cwe) => set({ cwe })} placeholder="CWE-79" ariaLabel="CWE" />
            </FilterField>
          </PanelSection>

          <PanelSection title="Where the finding came from">
            <FilterField label="Found by">
              <MultiSelect
                label="Scanners"
                options={["grype", "trivy", "osv", "xray"]}
                selected={state.foundBy}
                onChange={(foundBy) => set({ foundBy })}
                renderOption={(v) => VULN_SCANNER_LABELS[v as VulnScanner] ?? v}
              />
            </FilterField>
            <div className="flex items-end pb-1.5">
              <Checkbox
                checked={state.singleSource}
                onChange={(singleSource) => set({ singleSource })}
                label="Only one scanner reported it"
              />
            </div>
            <FilterField label="First seen from">{dateInput(state.firstSeenFrom, (firstSeenFrom) => set({ firstSeenFrom }), "First seen from")}</FilterField>
            <FilterField label="First seen to">{dateInput(state.firstSeenTo, (firstSeenTo) => set({ firstSeenTo }), "First seen to")}</FilterField>
            <div className="sm:col-span-2">
              <Checkbox
                checked={state.includeSuppressed}
                onChange={(includeSuppressed) => set({ includeSuppressed })}
                label="Include accepted risks"
              />
            </div>
          </PanelSection>
        </>
      }
    />
  );
}
