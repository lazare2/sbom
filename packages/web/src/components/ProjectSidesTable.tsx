import type { ReactNode } from "react";
import { Link } from "react-router";
import type { ProjectInEnvironment } from "@sbom/shared";

/** A list row: from an environment's project list (id is the project), or from a report that also names the project. */
export type SidesRow = ProjectInEnvironment & { projectId?: string };
import { formatDateTime, formatNumber, formatRelative } from "../lib/format.ts";
import { projectPath } from "../lib/projectPaths.ts";
import { SeverityCells, SeverityHeads, type ColumnSeverity } from "./Severity.tsx";
import { Table, TableWrap, Td, Th, Tr } from "./ui.tsx";
import { exportDate, type ExportColumn } from "./ExportTable.tsx";
import { RepositoryStateBadge } from "./RepositoryFinder.tsx";

/** The sortable fields this table offers; the same names as the projects list's sort keys. */
export type SidesSortField =
  | "name"
  | "squad"
  | "tribe"
  | `${"app" | "os"}${"Packages" | "Critical" | "High" | "Medium" | "Low" | "Exploited"}`
  | "lastScanAt";

export interface SidesSort {
  toggle: (field: SidesSortField) => void;
  stateOf: (field: SidesSortField) => "asc" | "desc" | false;
}

const GROUP_HEAD =
  "border-b border-l border-border-base bg-bg-subtle px-3 pt-2 pb-1 text-center text-[11px] font-semibold tracking-wide text-text-base uppercase";

const cap = (s: string) => `${s[0]!.toUpperCase()}${s.slice(1)}`;

/**
 * Projects with their own dependencies and their runtime image side by side: the overview's
 * vulnerable-projects table, with the last scan at the end. Used by the projects list and by
 * each squad on My Teams. The two halves are never added together.
 */
export function ProjectSidesTable({
  rows,
  severities,
  offset = 0,
  sort,
  extra,
  repositories = false,
}: {
  rows: SidesRow[];
  severities: ColumnSeverity[];
  /** Rows on earlier pages, so the # column keeps counting. */
  offset?: number;
  sort?: SidesSort;
  /** More for the project cell: badges, the row popup's parts. */
  extra?: (row: SidesRow) => ReactNode;
  /** A column with each project's GitLab repositories. */
  repositories?: boolean;
}) {
  const sortable = (field: SidesSortField) =>
    sort ? { onSort: () => sort.toggle(field), sorted: sort.stateOf(field) } : {};
  const half = (prefix: "app" | "os") => (
    <>
      <Th align="right" width="60px" className="border-l" {...sortable(`${prefix}Packages`)}>
        <span title="Packages" className="normal-case">PKGs</span>
      </Th>
      <SeverityHeads
        severities={severities}
        narrow={severities.length > 2}
        onSort={sort ? (sev) => sort.toggle(`${prefix}${cap(sev)}` as SidesSortField) : undefined}
        sorted={sort ? (sev) => sort.stateOf(`${prefix}${cap(sev)}` as SidesSortField) : undefined}
      />
      <Th align="right" width="64px" {...sortable(`${prefix}Exploited`)}>
        <span title="Findings known to be exploited in real attacks">Expl</span>
      </Th>
    </>
  );
  return (
    <TableWrap>
      <Table>
        <thead>
          <tr>
            <th colSpan={repositories ? 5 : 4} className="border-b border-border-base bg-bg-subtle" />
            <th colSpan={2 + severities.length} className={GROUP_HEAD} title="The application's own dependencies">
              App
            </th>
            <th colSpan={2 + severities.length} className={GROUP_HEAD} title="The runtime (base) image the application is built on">
              Runtime image
            </th>
            <th className="border-b border-l border-border-base bg-bg-subtle" />
          </tr>
          <tr>
            <Th width="36px" fit className="!px-2">#</Th>
            <Th wide {...sortable("name")}>Project</Th>
            <Th width="120px" {...sortable("squad")}>Squad</Th>
            <Th width="110px" {...sortable("tribe")}>Tribe</Th>
            {repositories ? <Th>Repository</Th> : null}
            {half("app")}
            {half("os")}
            <Th width="110px" className="border-l" {...sortable("lastScanAt")}>Last Scan</Th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <Tr key={row.id}>
              <Td className="nums !px-2 text-xs text-text-faint">{offset + i + 1}</Td>
              <Td>
                <Link to={projectPath(row.projectId ?? row.id, row.environment.id)} className="font-medium text-accent hover:underline">
                  {row.name}
                </Link>
                {extra?.(row)}
              </Td>
              <Names names={row.squads} />
              <Names names={row.tribes} />
              {repositories ? <Repositories row={row} /> : null}
              <HalfCells row={row} half="app" severities={severities} />
              <HalfCells row={row} half="os" severities={severities} />
              <Td className="border-l text-text-muted" title={formatDateTime(row.lastScanAt)}>
                {row.lastScanAt ? formatRelative(row.lastScanAt) : <span className="text-text-faint">never</span>}
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}

function Names({ names }: { names: string[] }) {
  return names.length === 0 ? (
    <Td className="text-text-faint">–</Td>
  ) : (
    <Td className="truncate text-text-muted" title={names.join(", ")}>
      {names.join(", ")}
    </Td>
  );
}

/** The first repository with a link to GitLab, and how many more; a dash when none is linked. */
function Repositories({ row }: { row: SidesRow }) {
  const repos = row.repositories ?? [];
  if (repos.length === 0) return <Td className="text-text-faint">–</Td>;
  const first = repos[0]!;
  const problem = repos.find((r) => r.state !== "ok");
  return (
    <Td title={repos.map((r) => r.path).join("\n")}>
      {/* The name only: the group is in the tooltip and on the project page. */}
      <a href={first.webUrl} target="_blank" rel="noreferrer" className="text-text-muted hover:text-accent hover:underline">
        {first.path.split("/").pop()}
      </a>
      {repos.length > 1 ? <span className="ml-1 text-[11px] text-text-faint">+{repos.length - 1}</span> : null}
      {problem ? <RepositoryStateBadge state={problem.state} short /> : null}
    </Td>
  );
}

/** Packages, each shown severity and exploited findings of one half; dashes when not checked. */
function HalfCells({ row, half, severities }: { row: SidesRow; half: "app" | "os"; severities: ColumnSeverity[] }) {
  const v = row.vulnerabilities;
  if (!v) {
    const why = row.latestScanId ? "Not checked yet" : "No build yet";
    return (
      <>
        <Td align="right" className="border-l text-text-faint" title={why}>–</Td>
        <SeverityCells severities={severities} counts={null} title={why} detail="skip" />
        <Td align="right" className="text-text-faint" title={why}>–</Td>
      </>
    );
  }
  // Null on summaries written before each half kept its own severities: dashes, not zeros.
  const counts = v.bySide?.[half] ?? null;
  const packages = v.packages?.[half];
  const exploited = v.exploited[half];
  return (
    <>
      <Td align="right" className="nums border-l text-text-muted">
        {packages === undefined ? "–" : formatNumber(packages)}
      </Td>
      <SeverityCells severities={severities} counts={counts} detail="skip" />
      <Td
        align="right"
        title="Findings known to be exploited in real attacks"
        className={`nums ${exploited > 0 ? "font-semibold text-danger" : "text-text-faint"}`}
      >
        {formatNumber(exploited)}
      </Td>
    </>
  );
}

/** The table's columns for a download: the same figures, each half apart. */
export function sidesExportColumns(severities: ColumnSeverity[]): ExportColumn<SidesRow>[] {
  const half = (h: "app" | "os", label: string): ExportColumn<SidesRow>[] => [
    { header: `${label}: Packages`, value: (r) => r.vulnerabilities?.packages?.[h] ?? null, width: 14 },
    ...severities.map((sev) => ({
      header: `${label}: ${sev}`,
      value: (r: SidesRow) => r.vulnerabilities?.bySide?.[h][sev] ?? null,
      width: 14,
    })),
    { header: `${label}: Exploited`, value: (r) => r.vulnerabilities?.exploited[h] ?? null, width: 14 },
  ];
  return [
    { header: "Project", value: (r) => r.name, width: 30 },
    { header: "Squad", value: (r) => r.squads.join(", ") || null, width: 18 },
    { header: "Tribe", value: (r) => r.tribes.join(", ") || null, width: 18 },
    ...half("app", "App"),
    ...half("os", "Runtime Image"),
    { header: "Last Scan", value: (r) => exportDate(r.lastScanAt), width: 20 },
  ];
}
