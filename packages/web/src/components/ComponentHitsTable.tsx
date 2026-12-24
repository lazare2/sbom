import { seenInLabel } from "@sbom/shared";
import { FromSourceBadge, SourceSinceNote } from "./SourcePackages.tsx";
import { projectHref } from "../lib/projectPaths.ts";
import { Link } from "react-router";
import type { ComponentSearchHit, componentSearchSort } from "@sbom/shared";
import type { SortControl } from "../lib/useSort.ts";
import { exportDate, type ExportColumn } from "./ExportTable.tsx";
import { Badge, EcosystemBadge, StatusBadge, Table, TableWrap, Td, Th, Tr } from "./ui.tsx";
import { LastSeen } from "./LastSeen.tsx";

type HitSortField = (typeof componentSearchSort)["fields"][number];

/** The export columns for a page of hits; shared by both searches, like the table. */
export const COMPONENT_HIT_EXPORT_COLUMNS: ExportColumn<ComponentSearchHit>[] = [
  { header: "Project", value: (h) => h.projectName, width: 36 },
  {
    header: "Project Status",
    value: (h) =>
      h.projectStatus === "pending_confirmation" ? "Unconfirmed" : h.projectStatus === "active" ? "Active" : "Inactive",
    width: 16,
  },
  { header: "Environment", value: (h) => h.environmentName, width: 14 },
  { header: "Package", value: (h) => h.componentName, width: 32 },
  { header: "Version", value: (h) => h.componentVersion, width: 16 },
  { header: "Ecosystem", value: (h) => h.ecosystem, width: 12 },
  { header: "Usage", value: (h) => (h.usage === "current" ? "Current build" : h.sourceNotChecked ? "Source not checked" : "Earlier build only"), width: 18 },
  { header: "Seen In", value: (h) => seenInLabel[h.seenIn], width: 16 },
  { header: "Last Seen", value: (h) => exportDate(h.lastSeenAt), width: 18 },
  { header: "Last Seen In Build", value: (h) => h.lastSeenBuildNumber, width: 16 },
  { header: "Package URL", value: (h) => h.purl, width: 50 },
];

/**
 * The package × project result table.
 *
 * Shared by the single search and the bulk list search. Both produce the same
 * `ComponentSearchHit`, and rendering them through one component is what stops the
 * two views drifting apart in how they describe a hit - "current" meaning one
 * thing on one screen and something subtly different on the other is the kind of
 * inconsistency that makes people stop trusting a search.
 *
 * `sort` is optional so a caller that renders an unpaginated excerpt can omit it and get
 * plain headers. Where it is passed, both callers page server-side and the sort goes with
 * the query - sorting a page in the browser would reorder the rows on screen while leaving
 * the rest of the result set untouched.
 */
export function ComponentHitsTable({
  hits,
  sort,
}: {
  hits: readonly ComponentSearchHit[];
  sort?: SortControl<HitSortField>;
}) {
  /** Undefined when unsorted, so `<Th>` falls back to a plain header. */
  const on = (field: HitSortField) => (sort ? () => sort.toggle(field) : undefined);
  const at = (field: HitSortField) => (sort ? sort.stateOf(field) : undefined);

  return (
    <TableWrap>
      <Table>
        <thead>
          <tr>
            <Th onSort={on("projectName")} sorted={at("projectName")}>
              Project
            </Th>
            <Th onSort={on("projectStatus")} sorted={at("projectStatus")} width="120px">
              Status
            </Th>
            <Th onSort={on("componentName")} sorted={at("componentName")}>
              Package
            </Th>
            <Th onSort={on("componentVersion")} sorted={at("componentVersion")} width="170px">
              Version
            </Th>
            <Th onSort={on("ecosystem")} sorted={at("ecosystem")} width="110px">
              Ecosystem
            </Th>
            <Th onSort={on("usage")} sorted={at("usage")} width="130px">
              Usage
            </Th>
            <Th onSort={on("lastSeenAt")} sorted={at("lastSeenAt")} width="200px">
              Last Seen In
            </Th>
          </tr>
        </thead>
        <tbody>
          {hits.map((hit) => (
            <Tr key={`${hit.instanceId}:${hit.componentId}`}>
              <Td>
                <Link
                  to={projectHref(hit)}
                  className="font-medium text-accent hover:underline"
                >
                  {hit.projectName}
                </Link>
              </Td>
              <Td>
                <StatusBadge status={hit.projectStatus} />
              </Td>
              <Td className="font-medium">
                {hit.componentName} {hit.seenIn === "source" ? <FromSourceBadge /> : null}
              </Td>
              <Td className="nums font-mono text-xs text-text-muted">
                {hit.componentVersion ?? <span className="text-text-faint">unknown</span>}
              </Td>
              <Td>
                <EcosystemBadge ecosystem={hit.ecosystem} />
              </Td>
              <Td>
                {hit.usage === "current" ? (
                  <Badge tone="ok" title="Present in this project's latest scan.">
                    current
                  </Badge>
                ) : hit.sourceNotChecked ? (
                  <SourceSinceNote />
                ) : (
                  <Badge
                    tone="warn"
                    title="Present in an earlier build but absent from the latest scan - removed or upgraded away."
                  >
                    removed
                  </Badge>
                )}
              </Td>
              <Td>
                {/*
                  The concrete answer to "when did this app last ship this
                  package": build number plus date, linked to that exact scan.
                */}
                <LastSeen scanId={hit.lastSeenScanId} buildNumber={hit.lastSeenBuildNumber} at={hit.lastSeenAt} />
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}
