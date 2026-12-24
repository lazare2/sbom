import { Link } from "react-router";
import type { ScanDiff } from "@sbom/shared";
import { formatDateTime, formatNumber, shortSha, formatDayMonthYearTime } from "../lib/format.ts";
import { useClientSort } from "../lib/useSort.ts";

import { ExportTableButton, exportDate } from "./ExportTable.tsx";
import {
  Badge,
  Card,
  CardHeader,
  EcosystemBadge,
  EmptyState,
  Mono,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "./ui.tsx";
import { LastSeen } from "./LastSeen.tsx";

/**
 * Build-to-build dependency changes.
 *
 * Ordered removed → changed → added deliberately. A package disappearing is the
 * finding people come here for ("we dropped it, when?"); a version bump is
 * routine; a new dependency is worth knowing but rarely urgent. Sorting by what
 * matters beats sorting alphabetically across one merged list.
 */
/*
  Client-side on all three tables. A diff is returned whole (capped per side, and the
  response says when it was), so there is no page for a server sort to reorder.
*/
const DIFF_COLUMNS = { package: "text", version: "text", ecosystem: "text" } as const;
const CHANGED_COLUMNS = { package: "text", from: "text", to: "text", ecosystem: "text" } as const;

/**
 * `promotion`: the same comparison between (deploying one environment's build to another), two environments' builds. The header then names the
 * environments instead of the scans, and "last seen" (one project's history) is left out.
 */
export function DiffView({ diff, promotion }: { diff: ScanDiff; promotion?: { from: string; to: string } }) {
  const removedSort = useClientSort(
    diff.removed,
    DIFF_COLUMNS,
    { sortBy: "package" },
    (c, f) => (f === "version" ? c.version : f === "ecosystem" ? c.ecosystem : c.name),
    (c) => `${c.name}:${c.version ?? ""}`,
  );
  const changedSort = useClientSort(
    diff.changed,
    CHANGED_COLUMNS,
    { sortBy: "package" },
    (c, f) => (f === "from" ? c.fromVersion : f === "to" ? c.toVersion : f === "ecosystem" ? c.ecosystem : c.name),
    (c) => c.name,
  );
  const addedSort = useClientSort(
    diff.added,
    DIFF_COLUMNS,
    { sortBy: "package" },
    (c, f) => (f === "version" ? c.version : f === "ecosystem" ? c.ecosystem : c.name),
    (c) => `${c.name}:${c.version ?? ""}`,
  );

  const visible = diff.newlyVisible;
  const nothingChanged =
    visible.length === 0 && diff.notChecked === 0 && diff.added.length === 0 && diff.removed.length === 0 && diff.changed.length === 0;

  return (
    <>
      <Card className="mb-4">
        <CardHeader
          title={promotion ? "Package changes" : "Comparing builds"}
          subtitle={
            promotion ? (
              `What ${promotion.to} runs now, against the build arriving from ${promotion.from}.`
            ) : (
              <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <ScanChip label="From" scan={diff.fromScan} />
                <span aria-hidden="true">→</span>
                <ScanChip label="To" scan={diff.toScan} />
              </span>
            )
          }
          actions={
            <span className="flex flex-wrap items-center gap-2 text-xs">
              <Badge tone="danger">{formatNumber(diff.removed.length)} removed</Badge>
              <Badge tone="warn">{formatNumber(diff.changed.length)} changed</Badge>
              <Badge tone="ok">{formatNumber(diff.added.length)} added</Badge>
              {visible.length > 0 ? <Badge tone="info">{formatNumber(visible.length)} newly visible</Badge> : null}
              {diff.notChecked > 0 ? <Badge tone="neutral">{formatNumber(diff.notChecked)} not checked</Badge> : null}
              <Badge tone="neutral">{formatNumber(diff.unchangedCount)} unchanged</Badge>
            </span>
          }
        />

        {diff.truncated ? (
          <div className="border-t border-border-base px-4 py-2.5 text-xs text-warn">
            This comparison hit its size limit, so the lists below are partial. That normally means the
            runtime image changed and swapped out most of the OS packages at once.
          </div>
        ) : null}

        {diff.notChecked > 0 ? (
          <div className="border-t border-border-base px-4 py-2.5 text-xs text-text-muted">
            Source packages were not checked for {promotion ? `the build arriving from ${promotion.from}` : "the later build"}.{" "}
            {formatNumber(diff.notChecked)} {diff.notChecked === 1 ? "package" : "packages"} seen in the lock file before{" "}
            {diff.notChecked === 1 ? "is" : "are"} therefore not known to be removed.
          </div>
        ) : null}

        {nothingChanged ? (
          <EmptyState
            title="No dependency changes"
            hint="These two builds shipped exactly the same set of packages at the same versions."
          />
        ) : null}
      </Card>

      {diff.removed.length > 0 ? (
        <Card className="mb-4">
          <CardHeader
            title={`Removed (${formatNumber(diff.removed.length)})`}
            hint={
              promotion
                ? `In ${promotion.to} now, gone after the deployment - and not replaced by another version.`
                : "Present in the earlier build, gone from the later one - and not replaced by another version."
            }
            actions={
              <ExportTableButton
                title="Removed"
                filename="diff-removed"
                rows={removedSort.rows}
                columns={[
                  { header: "Package", value: (c) => c.name, width: 32 },
                  { header: "Version", value: (c) => c.version, width: 18 },
                  { header: "Ecosystem", value: (c) => c.ecosystem, width: 12 },
                  { header: "Last Seen", value: (c) => exportDate(c.lastSeenAt), width: 18 },
                  { header: "Last Seen In Build", value: (c) => c.lastSeenBuildNumber, width: 16 },
                  { header: "Package URL", value: (c) => c.purl, width: 50 },
                ]}
              />
            }
          />
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th onSort={() => removedSort.toggle("package")} sorted={removedSort.stateOf("package")}>
                    Package
                  </Th>
                  <Th onSort={() => removedSort.toggle("version")} sorted={removedSort.stateOf("version")} width="180px">
                    Version
                  </Th>
                  <Th
                    onSort={() => removedSort.toggle("ecosystem")}
                    sorted={removedSort.stateOf("ecosystem")}
                    width="120px"
                  >
                    Ecosystem
                  </Th>
                  {/* Every row in this table was last seen in the `from` scan by definition. */}
                  {promotion ? null : <Th>Last Seen In</Th>}
                </tr>
              </thead>
              <tbody>
                {removedSort.rows.map((c) => (
                  <Tr key={c.id}>
                    <Td>
                      <PackageLink name={c.name} />
                    </Td>
                    <Td className="nums font-mono text-xs text-danger">{c.version ?? "unknown"}</Td>
                    <Td>
                      <EcosystemBadge ecosystem={c.ecosystem} />
                    </Td>
                    {promotion ? null : (
                      <Td>
                        <LastSeen scanId={c.lastSeenScanId} buildNumber={c.lastSeenBuildNumber} at={c.lastSeenAt} />
                      </Td>
                    )}
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        </Card>
      ) : null}

      {diff.changed.length > 0 ? (
        <Card className="mb-4">
          <CardHeader
            title={`Version changes (${formatNumber(diff.changed.length)})`}
            subtitle="Same package, different version. Usually the bulk of a routine build."
            actions={
              <ExportTableButton
                title="Version changes"
                filename="diff-version-changes"
                rows={changedSort.rows}
                columns={[
                  { header: "Package", value: (c) => c.name, width: 32 },
                  { header: "Ecosystem", value: (c) => c.ecosystem, width: 12 },
                  { header: "From Version", value: (c) => c.fromVersion, width: 18 },
                  { header: "To Version", value: (c) => c.toVersion, width: 18 },
                ]}
              />
            }
          />
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th onSort={() => changedSort.toggle("package")} sorted={changedSort.stateOf("package")}>
                    Package
                  </Th>
                  <Th onSort={() => changedSort.toggle("from")} sorted={changedSort.stateOf("from")} width="180px">
                    From
                  </Th>
                  <Th onSort={() => changedSort.toggle("to")} sorted={changedSort.stateOf("to")} width="180px">
                    To
                  </Th>
                  <Th
                    onSort={() => changedSort.toggle("ecosystem")}
                    sorted={changedSort.stateOf("ecosystem")}
                    width="120px"
                  >
                    Ecosystem
                  </Th>
                </tr>
              </thead>
              <tbody>
                {changedSort.rows.map((c) => (
                  <Tr key={`${c.ecosystem}-${c.name}`}>
                    <Td>
                      <PackageLink name={c.name} />
                    </Td>
                    <Td className="nums font-mono text-xs text-text-muted">{c.fromVersion ?? "unknown"}</Td>
                    <Td className="nums font-mono text-xs text-text-base">{c.toVersion ?? "unknown"}</Td>
                    <Td>
                      <EcosystemBadge ecosystem={c.ecosystem} />
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        </Card>
      ) : null}

      {diff.added.length > 0 ? (
        <Card>
          <CardHeader
            title={`Added (${formatNumber(diff.added.length)})`}
            subtitle={
              promotion
                ? `Arriving with the deployment, with no version of the same package in ${promotion.to} now.`
                : "New in the later build, with no earlier version of the same package."
            }
            actions={
              <ExportTableButton
                title="Added"
                filename="diff-added"
                rows={addedSort.rows}
                columns={[
                  { header: "Package", value: (c) => c.name, width: 32 },
                  { header: "Version", value: (c) => c.version, width: 18 },
                  { header: "Ecosystem", value: (c) => c.ecosystem, width: 12 },
                  { header: "Package URL", value: (c) => c.purl, width: 50 },
                ]}
              />
            }
          />
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th onSort={() => addedSort.toggle("package")} sorted={addedSort.stateOf("package")}>
                    Package
                  </Th>
                  <Th onSort={() => addedSort.toggle("version")} sorted={addedSort.stateOf("version")} width="180px">
                    Version
                  </Th>
                  <Th
                    onSort={() => addedSort.toggle("ecosystem")}
                    sorted={addedSort.stateOf("ecosystem")}
                    width="120px"
                  >
                    Ecosystem
                  </Th>
                  <Th>Package URL</Th>
                </tr>
              </thead>
              <tbody>
                {addedSort.rows.map((c) => (
                  <Tr key={c.id}>
                    <Td>
                      <PackageLink name={c.name} />
                    </Td>
                    <Td className="nums font-mono text-xs text-ok">{c.version ?? "unknown"}</Td>
                    <Td>
                      <EcosystemBadge ecosystem={c.ecosystem} />
                    </Td>
                    <Td className="" title={c.purl ?? undefined}>
                      {c.purl ? <Mono>{c.purl}</Mono> : <span className="text-text-faint">-</span>}
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        </Card>
      ) : null}
      {visible.length > 0 ? (
        <Card className="mt-4">
          <CardHeader
            title={`Newly visible (${formatNumber(visible.length)})`}
            subtitle="In the project's lock file, which was not checked for the earlier build. They may well have been there before, so they are not counted as added."
          />
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th>Package</Th>
                  <Th width="180px">Version</Th>
                  <Th width="120px">Ecosystem</Th>
                </tr>
              </thead>
              <tbody>
                {visible.map((c) => (
                  <Tr key={c.id}>
                    <Td>
                      <PackageLink name={c.name} />
                    </Td>
                    <Td className="nums font-mono text-xs text-text-muted">{c.version ?? "unknown"}</Td>
                    <Td>
                      <EcosystemBadge ecosystem={c.ecosystem} />
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        </Card>
      ) : null}
    </>
  );
}

function ScanChip({ label, scan }: { label: string; scan: ScanDiff["fromScan"] }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="text-[11px] uppercase tracking-wide text-text-faint">{label}</span>
      <Link to={`/scans/${scan.id}`} className="text-accent hover:underline">
        {scan.buildNumber ? `build ${scan.buildNumber}` : formatDateTime(scan.createdAt)}
      </Link>
      {scan.commitSha ? <Mono title={scan.commitSha}>{shortSha(scan.commitSha)}</Mono> : null}
      <span className="text-text-faint" title={formatDateTime(scan.createdAt)}>
        {formatDayMonthYearTime(scan.createdAt)}
      </span>
    </span>
  );
}

/** Cross-link into global search: "which other projects ship this?" */
export function PackageLink({ name }: { name: string }) {
  return (
    <Link
      to={`/search?name=${encodeURIComponent(name)}&match=exact&scope=all`}
      className="font-medium text-accent hover:underline"
      title={`Find every project using ${name}`}
    >
      {name}
    </Link>
  );
}
