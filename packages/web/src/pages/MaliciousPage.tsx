import { useMemo, useState } from "react";
import { Link } from "react-router";
import {
  BUILD_ONLY_HELP,
  MALICIOUS_ACK_LABELS,
  foundByText,
  maliciousCorroborations,
  maliciousFindingSort,
  type MaliciousAckState,
  type MaliciousFinding,
  type SortDirection,
} from "@sbom/shared";
import { useAuth } from "../auth/AuthProvider.tsx";
import { BuildOnlyBadge } from "../components/BuildPackages.tsx";
import { useMaliciousBuildPackages, useMaliciousFindings, useMaliciousStatus } from "../lib/queries.ts";

import { ExportTableButton, exportDate, exportList, fetchAllPages } from "../components/ExportTable.tsx";
import { useServerSort } from "../lib/useSort.ts";
import { readEnum, readNumber, readString, useUrlState } from "../lib/useUrlState.ts";
import { CorroborationBadge } from "../components/CorroborationBadge.tsx";
import { useDebounced } from "../lib/useDebounced.ts";
import { formatDateTime, formatNumber, formatRelative } from "../lib/format.ts";
import { AcknowledgeModal, MaliciousDetailModal } from "../components/MaliciousDetail.tsx";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Mono,
  PageHeader,
  Pagination,
  Select,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../components/ui.tsx";

/**
 * Malicious packages found in the estate.
 *
 * Its own page rather than a tab on Vulnerabilities, because the action it asks for is not the
 * one that page is built around. A CVE is fixed by upgrading; this is fixed by removing the
 * package and then rotating every credential the installing machine could read. Sitting these
 * rows among severity buckets and fix versions would frame them as a worse version of the same
 * problem, and the credential rotation -- the part that actually limits the damage -- would be
 * the thing nobody did.
 *
 * ## Why two columns of counts, always
 *
 * `In current builds` and `Ever shipped` are both shown on every row and neither is derivable
 * from the other. The first is what can be removed today. The second is the set of pipelines
 * whose secrets are suspect, and it does not shrink when the package is removed -- the payload
 * already ran. A page showing only the first would tell somebody who deleted the package last
 * week that they were clean, which is the worst thing this platform could say.
 */

const PRESENCE = ["all", "current", "historical"] as const;
/** "" means every tier. Kept out of `maliciousCorroborations` so the URL default is empty. */
const CORROBORATION = ["", ...maliciousCorroborations] as const;
const USED_IN = ["", "product", "build"] as const;
const DIRECTIONS = ["asc", "desc"] as const;

const spec = {
  defaults: {
    q: "",
    presence: "all" as (typeof PRESENCE)[number],
    corroboration: "" as (typeof CORROBORATION)[number],
    unacknowledged: "",
    usedIn: "" as (typeof USED_IN)[number],
    sortBy: maliciousFindingSort.defaultField,
    sortDir: maliciousFindingSort.defaultDirection as SortDirection,
    page: 1,
  },
  parse: (params: URLSearchParams) => ({
    q: readString(params, "q", ""),
    presence: readEnum(params, "presence", PRESENCE, "all"),
    corroboration: readEnum(params, "corroboration", CORROBORATION, ""),
    unacknowledged: readString(params, "unacknowledged", ""),
    usedIn: readEnum(params, "usedIn", USED_IN, ""),
    sortBy: readEnum(params, "sortBy", maliciousFindingSort.fields, maliciousFindingSort.defaultField),
    sortDir: readEnum(params, "sortDir", DIRECTIONS, maliciousFindingSort.defaultDirection),
    page: readNumber(params, "page", 1),
  }),
};

export function MaliciousPage() {
  const { isAdmin } = useAuth();
  const { state, setState } = useUrlState(spec);
  const [searchInput, setSearchInput] = useState(state.q);
  const debounced = useDebounced(searchInput, 300);
  const [openFinding, setOpenFinding] = useState<string | null>(null);
  const [ackTarget, setAckTarget] = useState<MaliciousFinding | null>(null);

  const status = useMaliciousStatus();
  const enabled = status.data?.enabled === true;

  const params = useMemo(
    () => ({
      search: debounced || undefined,
      presence: state.presence === "all" ? undefined : state.presence,
      corroboration: state.corroboration || undefined,
      unacknowledged: state.unacknowledged === "true" ? "true" : undefined,
      usedIn: state.usedIn || undefined,
      sortBy: state.sortBy,
      sortDir: state.sortDir,
      page: state.page,
      pageSize: 50,
    }),
    [debounced, state],
  );

  const findings = useMaliciousFindings(params, enabled);
  const building = useMaliciousBuildPackages(enabled).data;
  // With the check of build packages off, only what it found before shows.
  const showBuildOnly = !!building || state.usedIn !== "" || (findings.data?.items.some((f) => f.buildOnly) ?? false);
  const sort = useServerSort(maliciousFindingSort, state, setState);

  if (status.isLoading) return <LoadingBlock label="Loading malicious package detection" />;

  /*
   * Switched off gets an explanation, never an empty table.
   *
   * An empty findings table is a claim -- "we looked and found nothing" -- and it is the exact
   * claim this state cannot support. The same reasoning the vulnerability pages apply to a
   * disabled scanner.
   */
  if (!enabled) {
    return (
      <>
        <PageHeader
          title="Malicious Packages"
          subtitle="Packages published to attack whoever installs them, matched against the OpenSSF malicious-packages feed."
        />
        <Card>
          <EmptyState
            title="Detection is switched off"
            hint={
              isAdmin
                ? "Nothing has been checked, so this page cannot tell you whether the estate is affected. Enable it in Admin → Security → Malicious Packages."
                : "Nothing has been checked, so this page cannot tell you whether the estate is affected. An administrator can enable it."
            }
          />
        </Card>
      </>
    );
  }

  /*
    Enabled but nothing downloaded yet is also not a clean bill of health -- unless the
    vulnerability scanners or JFrog Xray are checking, in which case their findings are shown
    and the subtitle says which checks looked.
  */
  const feedBuiltAt = status.data?.feedBuiltAt ?? null;
  const xrayActive = status.data?.xrayActive === true;
  const scannersActive = status.data?.scannersActive === true;
  if (feedBuiltAt === null && !xrayActive && !scannersActive) {
    return (
      <>
        <PageHeader title="Malicious Packages" subtitle="Awaiting the first feed download." />
        <Card>
          <EmptyState
            title="No feed installed yet"
            hint="Detection is on, but the malicious-package feed has not been downloaded, so nothing has been checked. This usually resolves itself within a few minutes; the admin page shows why if it does not."
          />
        </Card>
      </>
    );
  }

  const total = findings.data?.total ?? 0;

  return (
    <>
      <PageHeader
        title="Malicious Packages"
        subtitle={
          <>
            {feedBuiltAt ? (
              <>
                Matched against {formatNumber(status.data?.reportCount ?? 0)} reports from the OpenSSF
                malicious-packages feed, built {formatRelative(feedBuiltAt)}
                {scannersActive || xrayActive
                  ? `, and malware reported by ${[scannersActive ? "the vulnerability scanners" : null, xrayActive ? "JFrog Xray" : null].filter(Boolean).join(" and ")}`
                  : ""}
                .{" "}
              </>
            ) : (
              <>
                Malware reported by{" "}
                {[scannersActive ? "the vulnerability scanners" : null, xrayActive ? "JFrog Xray" : null]
                  .filter(Boolean)
                  .join(" and ")}{" "}
                only: the OpenSSF feed has not been downloaded yet, so its other reports are not
                included.{" "}
              </>
            )}
            {status.data?.coverage && status.data.coverage.pending > 0 ? (
              <strong className="text-warn">
                {formatNumber(status.data.coverage.pending)} packages still to check.
              </strong>
            ) : null}
            {building ? (
              <>
                {" "}
                Build packages are checked against the OpenSSF feed only.
                {building.notChecked > 0
                  ? ` For ${formatNumber(building.notChecked)} of ${formatNumber(building.builds)} current ${building.builds === 1 ? "build" : "builds"} with a lock file they are not checked yet.`
                  : ""}
              </>
            ) : null}
          </>
        }
        actions={
          <ExportTableButton
            title="Malicious packages"
            filename="malicious-packages"
            fetchRows={(progress) => fetchAllPages<MaliciousFinding>("/malicious", params, progress)}
            columns={[
              { header: "Report", value: (f) => f.id, width: 18 },
              { header: "All Reports", value: (f) => exportList(f.reports.map((r) => r.id)), width: 30 },
              { header: "Found By", value: (f) => foundByText(f.foundBy), width: 28 },
              { header: "Package", value: (f) => f.packageName, width: 32 },
              { header: "Ecosystem", value: (f) => f.ecosystem, width: 12 },
              { header: "Versions Found", value: (f) => exportList(f.observedVersions), width: 20 },
              { header: "Summary", value: (f) => f.summary, width: 50 },
              { header: "Reporters", value: (f) => exportList(f.sources), width: 24 },
              { header: "Corroboration", value: (f) => f.corroboration, width: 14 },
              { header: "Projects Now", value: (f) => f.currentProjects, width: 10 },
              { header: "Projects Ever", value: (f) => f.affectedProjects, width: 10 },
              { header: "First Shipped", value: (f) => exportDate(f.firstShippedAt), width: 18 },
              { header: "Last Shipped", value: (f) => exportDate(f.lastShippedAt), width: 18 },
              { header: "Acknowledgement", value: (f) => f.acknowledgement?.state ?? null, width: 16 },
              { header: "Acknowledgement Note", value: (f) => f.acknowledgement?.note ?? null, width: 40 },
              { header: "Published", value: (f) => exportDate(f.publishedAt), width: 18 },
              { header: "Reference", value: (f) => f.referenceUrl, width: 40 },
              ...(showBuildOnly ? [{ header: "Build Only", value: (f: MaliciousFinding) => (f.buildOnly ? "yes" : "no"), width: 11 }] : []),
            ]}
          />
        }
      />

      {findings.error ? (
        <ErrorBanner error={findings.error} onRetry={() => void findings.refetch()} />
      ) : null}

      <Card>
        <CardHeader
          title="Findings"
          subtitle="Removing the package is only half of it. Anything installed on a build machine ran its own code there, so the credentials that machine could read must be treated as compromised."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <TextInput
                value={searchInput}
                onChange={(q) => {
                  setSearchInput(q);
                  setState({ page: 1 });
                }}
                placeholder="Package or MAL id"
              />
              <Select
                value={state.presence}
                onChange={(presence) =>
                  setState({ presence: presence as (typeof PRESENCE)[number], page: 1 })
                }
                options={[
                  { value: "all", label: "Current and historical" },
                  { value: "current", label: "In a current build" },
                  { value: "historical", label: "Previous builds only" },
                ]}
              />
              <Select
                value={state.corroboration}
                onChange={(corroboration) =>
                  setState({ corroboration: corroboration as (typeof CORROBORATION)[number], page: 1 })
                }
                options={[
                  { value: "", label: "Any evidence" },
                  { value: "corroborated", label: "Corroborated (2+ reporters)" },
                  { value: "single_source", label: "Single source" },
                  { value: "unattributed", label: "Unattributed" },
                ]}
              />
              <Select
                value={state.unacknowledged}
                onChange={(unacknowledged) => setState({ unacknowledged, page: 1 })}
                options={[
                  { value: "", label: "All findings" },
                  { value: "true", label: "Not yet acknowledged" },
                ]}
              />
              {showBuildOnly ? (
                <Select
                  value={state.usedIn}
                  onChange={(usedIn) => setState({ usedIn: usedIn as (typeof USED_IN)[number], page: 1 })}
                  options={[
                    { value: "", label: "In the product or build only" },
                    { value: "product", label: "In the product" },
                    { value: "build", label: "Build only" },
                  ]}
                />
              ) : null}
            </div>
          }
        />

        {findings.isLoading ? (
          <LoadingBlock label="Loading findings" />
        ) : total === 0 ? (
          <EmptyState
            title={
              state.presence === "all" && !debounced
                ? "No known malicious packages"
                : "Nothing matches this filter"
            }
            hint={
              state.presence === "all" && !debounced
                ? feedBuiltAt
                  ? `Nothing in the estate matches the ${formatNumber(status.data?.reportCount ?? 0)} reports in the feed as of ${formatDateTime(feedBuiltAt)}${xrayActive ? ", and JFrog Xray flags nothing" : ""}. These feeds are reactive, so a package published in the last few hours may not be in them yet.`
                  : "JFrog Xray flags nothing in the estate. The OpenSSF feed has not been downloaded, so its reports were not checked."
                : "Try widening the filter."
            }
          />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th wide onSort={() => sort.toggle("packageName")} sorted={sort.stateOf("packageName")}>
                      Package
                    </Th>
                    <Th>Ecosystem</Th>
                    <Th
                      onSort={() => sort.toggle("corroboration")}
                      sorted={sort.stateOf("corroboration")}
                    >
                      Evidence
                    </Th>
                    <Th
                      onSort={() => sort.toggle("currentProjects")}
                      sorted={sort.stateOf("currentProjects")}
                      align="right"
                    >
                      In Current Builds
                    </Th>
                    <Th
                      onSort={() => sort.toggle("affectedProjects")}
                      sorted={sort.stateOf("affectedProjects")}
                      align="right"
                    >
                      Ever Shipped
                    </Th>
                    <Th
                      onSort={() => sort.toggle("firstShippedAt")}
                      sorted={sort.stateOf("firstShippedAt")}
                    >
                      First Shipped
                    </Th>
                    <Th>Status</Th>
                    {isAdmin ? <Th /> : null}
                  </tr>
                </thead>
                <tbody>
                  {findings.data?.items.map((finding) => (
                    <Tr key={finding.id}>
                      <Td stacked>
                        <span>
                          <button
                            type="button"
                            onClick={() => setOpenFinding(finding.id)}
                            className="text-left font-medium text-accent hover:underline"
                          >
                            {finding.packageName}
                          </button>
                          {finding.buildOnly ? (
                            <span className="ml-1.5">
                              <BuildOnlyBadge />
                            </span>
                          ) : null}
                        </span>
                        <div
                          className="mt-0.5 text-[11px] text-text-faint"
                          title={finding.reports.map((r) => r.id).join(", ")}
                        >
                          <Mono>{finding.id}</Mono>
                          {finding.reports.length > 1 ? (
                            <span className="ml-1">+{finding.reports.length - 1} more {finding.reports.length === 2 ? "report" : "reports"}</span>
                          ) : null}
                          {finding.observedVersions.length > 0 ? (
                            <span className="ml-1.5">
                              {finding.observedVersions.slice(0, 3).join(", ")}
                              {finding.observedVersions.length > 3
                                ? ` +${finding.observedVersions.length - 3}`
                                : ""}
                            </span>
                          ) : null}
                        </div>
                      </Td>
                      <Td className="text-text-muted">{finding.ecosystem}</Td>
                      <Td stacked>
                        <CorroborationBadge
                          corroboration={finding.corroboration}
                          sources={finding.sources}
                          reporterCount={finding.reporterCount}
                        />
                        <div className="mt-0.5 text-[11px] text-text-faint" title={`Found by ${foundByText(finding.foundBy)}`}>
                          Found by {foundByText(finding.foundBy)}
                        </div>
                      </Td>
                      <Td align="right">
                        {/*
                          The urgent number, and the only one on this page that can be driven to
                          zero by a rebuild. Zero here is a real zero: the package was matched
                          and is genuinely not in any current build.
                        */}
                        {finding.currentProjects > 0 ? (
                          <Badge tone="danger">{formatNumber(finding.currentProjects)}</Badge>
                        ) : (
                          <span className="nums text-text-faint">0</span>
                        )}
                      </Td>
                      <Td align="right" className="nums text-text-base" title={finding.buildOnly ? `Projects whose builds used it. ${BUILD_ONLY_HELP}` : undefined}>
                        {formatNumber(finding.affectedProjects)}
                      </Td>
                      <Td
                        className="text-text-muted"
                        title={finding.firstShippedAt ? formatDateTime(finding.firstShippedAt) : undefined}
                      >
                        {finding.firstShippedAt ? formatRelative(finding.firstShippedAt) : " - "}
                      </Td>
                      <Td>
                        {finding.acknowledgement ? (
                          <AckBadge state={finding.acknowledgement.state} />
                        ) : finding.currentProjects > 0 ? (
                          <Badge tone="danger">Remove now</Badge>
                        ) : (
                          <Badge tone="warn">Rotate credentials</Badge>
                        )}
                      </Td>
                      {isAdmin ? (
                        <Td align="right">
                          <Button size="sm" variant="ghost" onClick={() => setAckTarget(finding)}>
                            {finding.acknowledgement ? "Update" : "Acknowledge"}
                          </Button>
                        </Td>
                      ) : null}
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
            <Pagination
              page={findings.data!.page}
              pageSize={findings.data!.pageSize}
              total={findings.data!.total}
              totalPages={findings.data!.totalPages}
              onPageChange={(page) => setState({ page })}
              isFetching={findings.isFetching}
            />
          </>
        )}
      </Card>

      <p className="mt-3 text-xs text-text-faint">
        Data from the{" "}
        <a
          href="https://github.com/ossf/malicious-packages"
          target="_blank"
          rel="noreferrer"
          className="text-accent hover:underline"
        >
          OpenSSF malicious-packages
        </a>{" "}
        feed (Apache-2.0), pooled from GitHub, Amazon Inspector, Checkmarx and others
        {scannersActive ? "; malware Grype, Trivy and OSV report (a MAL- id, a link to an OpenSSF report, or weakness CWE-506)" : ""}
        {xrayActive ? "; and JFrog Xray's malicious-package flag" : ""}. One row is one package, with
        every report of it. Coverage is
        reactive: a package published in the last few hours may not be reported yet, so an empty
        result is not proof of safety.{" "}
        <Link to="/vulnerabilities" className="text-accent hover:underline">
          Vulnerabilities
        </Link>{" "}
        are tracked separately and never count malware.
      </p>

      <MaliciousDetailModal
        id={openFinding}
        enabled={enabled}
        isAdmin={isAdmin}
        onClose={() => setOpenFinding(null)}
      />

      <AcknowledgeModal
        finding={ackTarget}
        onClose={() => setAckTarget(null)}
      />
    </>
  );
}

/** One vocabulary for acknowledgement states, so no two screens word them differently. */
export function AckBadge({ state }: { state: MaliciousAckState }) {
  const tone =
    state === "remediated" ? "ok" : state === "false_positive" ? "neutral" : state === "not_affected" ? "info" : "warn";
  return <Badge tone={tone}>{MALICIOUS_ACK_LABELS[state]}</Badge>;
}
