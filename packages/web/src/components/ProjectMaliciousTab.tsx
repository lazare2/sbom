import { useState } from "react";
import { Link } from "react-router";
import { BUILD_ONLY_HELP, BUILD_ONLY_LABEL, foundByText, type MaliciousFinding } from "@sbom/shared";
import { useMaliciousFindings, useMaliciousStatus } from "../lib/queries.ts";
import { formatRelative } from "../lib/format.ts";
import { useProjectSource } from "../lib/source.ts";
import { BuildOnlyBadge, BuildPackagesUnknownNote, buildPackagesUnknown } from "./BuildPackages.tsx";
import { AckBadge } from "../pages/MaliciousPage.tsx";
import { MaliciousDetailModal } from "./MaliciousDetail.tsx";
import { Badge, Card, CardHeader, EmptyState, ErrorBanner, LoadingBlock, Mono, Table, TableWrap, Td, Th, Tr } from "./ui.tsx";

/** Enough for any one project: a project with more malicious packages than this has bigger problems. */
const PAGE = 100;

/**
 * One project's malicious packages, read from the same list as the Malicious Packages page
 * (filtered to the project), so the two can never disagree.
 *
 * `checked` is false while detection is off: the tab then says "Not checked", never zero.
 * `open` counts packages in the current build that nobody has acknowledged.
 */
export function useProjectMalicious(projectId: string) {
  const status = useMaliciousStatus();
  const checked = status.data?.enabled === true;
  const list = useMaliciousFindings({ project: projectId, pageSize: PAGE, sortBy: "currentProjects", sortDir: "desc" }, checked);
  const items = list.data?.items ?? [];
  const current = items.filter((f) => f.currentProjects > 0);
  const open = current.filter((f) => !f.acknowledgement).length;
  return { checked, loading: status.isLoading || (checked && list.isLoading), list, current, older: items.filter((f) => f.currentProjects === 0), open };
}

/** The tab's label: a red count when the current build holds malware, green zero, grey when not checked. */
export function MaliciousTabLabel({ projectId }: { projectId: string }) {
  const { checked, loading, open } = useProjectMalicious(projectId);
  const build = useProjectSource(projectId).data?.buildPackages;
  return (
    <span className="inline-flex items-center gap-1.5">
      Malicious packages
      {!checked ? (
        <span className="text-xs text-text-faint">(not checked)</span>
      ) : loading ? null : (
        <span
          className={`rounded-full px-1.5 text-xs font-medium ${open > 0 ? "bg-danger-subtle text-danger" : "bg-ok-subtle text-ok"}`}
          title={open > 0 ? "Malicious packages in the current build, not acknowledged" : "None in the current build"}
        >
          {open}
        </span>
      )}
      {checked && !loading && buildPackagesUnknown(build) ? <span className="text-xs text-text-faint">build packages {build!.state === "failed" ? "could not be read" : "not checked"}</span> : null}
    </span>
  );
}

export function ProjectMaliciousTab({ projectId, isAdmin }: { projectId: string; isAdmin: boolean }) {
  const { checked, loading, list, current, older } = useProjectMalicious(projectId);
  const build = useProjectSource(projectId).data?.buildPackages;
  const [openId, setOpenId] = useState<string | null>(null);

  if (!checked && !loading) {
    return (
      <Card>
        <EmptyState
          title="Not checked"
          hint="Malicious package detection is switched off, so this project's packages have not been checked. An administrator switches it on under Admin → Malicious Packages."
        />
      </Card>
    );
  }
  if (loading) return <LoadingBlock label="Loading malicious packages" />;
  if (list.error) return <ErrorBanner error={list.error} onRetry={() => void list.refetch()} />;

  return (
    <div className="space-y-4">
      {build && buildPackagesUnknown(build) ? <BuildPackagesUnknownNote projectId={projectId} status={build} /> : null}
      <Card>
        <CardHeader
          title="In The Current Build"
          subtitle="Malware the OpenSSF feed, the vulnerability scanners or JFrog Xray report. Never counted as vulnerabilities."
        />
        {current.length === 0 ? (
          <EmptyState title="None" hint="No package in this project's current build is reported as malicious." />
        ) : (
          <FindingTable items={current} onOpen={setOpenId} current />
        )}
      </Card>
      {older.length > 0 ? (
        <Card>
          <CardHeader
            title="In Older Builds Only"
            subtitle="Gone from the current build, but the package ran on the machines that built those builds: rotate the credentials they held."
          />
          <FindingTable items={older} onOpen={setOpenId} current={false} />
        </Card>
      ) : null}
      {[...current, ...older].some((f) => f.buildOnly) ? (
        <p className="text-xs text-text-muted">
          <strong>{BUILD_ONLY_LABEL}:</strong> {BUILD_ONLY_HELP}
        </p>
      ) : null}
      <p className="text-xs text-text-faint">
        All projects:{" "}
        <Link to="/malicious" className="text-accent hover:underline">
          Malicious Packages
        </Link>
        .
      </p>
      <MaliciousDetailModal id={openId} enabled={checked} isAdmin={isAdmin} onClose={() => setOpenId(null)} />
    </div>
  );
}

function FindingTable({ items, onOpen, current }: { items: MaliciousFinding[]; onOpen: (id: string) => void; current: boolean }) {
  return (
    <TableWrap>
      <Table>
        <thead>
          <tr>
            <Th wide>Package</Th>
            <Th>Found By</Th>
            <Th>Last Shipped</Th>
            <Th>Status</Th>
          </tr>
        </thead>
        <tbody>
          {items.map((f) => (
            <Tr key={f.id} onClick={() => onOpen(f.id)}>
              <Td stacked>
                <span className="font-medium text-text-base">
                  {f.packageName}
                  {f.observedVersions.length > 0 ? <span className="ml-1 text-text-muted">{f.observedVersions.join(", ")}</span> : null}
                  {f.buildOnly ? <span className="ml-1.5"><BuildOnlyBadge /></span> : null}
                </span>
                <span className="text-[11px] text-text-faint">
                  <Mono>{f.reports.map((r) => r.id).join(", ")}</Mono>
                </span>
              </Td>
              <Td className="text-text-muted" title={foundByText(f.foundBy)}>
                {foundByText(f.foundBy)}
              </Td>
              <Td className="text-text-muted">{f.lastShippedAt ? formatRelative(f.lastShippedAt) : " - "}</Td>
              <Td>
                {f.acknowledgement ? (
                  <AckBadge state={f.acknowledgement.state} />
                ) : current ? (
                  <Badge tone="danger">Remove now</Badge>
                ) : (
                  <Badge tone="warn">Rotate credentials</Badge>
                )}
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}
