import { ScanDate } from "./ScanDate.tsx";
import type { ReactNode } from "react";
import { Link } from "react-router";
import type { ProjectInEnvironment, ProjectRepositoryRef } from "@sbom/shared";

/** A list row: from an environment's project list (id is the project), or from a report that also names the project. */
export type SidesRow = ProjectInEnvironment & { projectId?: string };
import { formatDateTime } from "../lib/format.ts";
import { projectPath } from "../lib/projectPaths.ts";
import type { ColumnSeverity } from "./Severity.tsx";
import { EXPORT_SIDE, NO_FIGURES, SideCells, SideGroups, SideHeads, VulnerabilitiesPart, type SideColumn, type SideFigures } from "./VulnerabilitySides.tsx";
import { Table, TableWrap, Td, Th, Tr } from "./ui.tsx";
import { exportDate, severityColumns, type ExportColumn } from "./ExportTable.tsx";
import { RepositoryStateBadge } from "./RepositoryFinder.tsx";
import { TeamCell } from "./TeamCell.tsx";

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
  /** Each project's GitLab repository, in grey under its name. */
  repositories?: boolean;
}) {
  const sortable = (field: SidesSortField) =>
    sort ? { onSort: () => sort.toggle(field), sorted: sort.stateOf(field) } : {};
  const FIELD = { packages: "Packages", critical: "Critical", high: "High", medium: "Medium", low: "Low", kev: "Exploited" } as const;
  const sortSide = (half: "app" | "os") =>
    sort ? { toggle: (c: SideColumn) => sort.toggle(`${half}${FIELD[c]}`), stateOf: (c: SideColumn) => sort.stateOf(`${half}${FIELD[c]}`) } : undefined;
  return (
    <TableWrap>
      <Table>
        <thead>
          <tr>
            <th colSpan={4} className="border-b border-border-base bg-bg-subtle" />
            <SideGroups severities={severities} />
            <th className="border-b border-l border-border-base bg-bg-subtle" />
          </tr>
          <tr>
            <Th fit align="right" className="!pl-3 !pr-0">#</Th>
            <Th wide className="!pl-2.5" {...sortable("name")}>Project</Th>
            <Th width="120px" {...sortable("squad")}>Squad</Th>
            <Th width="110px" {...sortable("tribe")}>Tribe</Th>
            <SideHeads severities={severities} sort={sortSide("app")} />
            <SideHeads severities={severities} sort={sortSide("os")} />
            <Th width="110px" className="border-l" {...sortable("lastScanAt")}>Last Scan</Th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <Tr key={row.id}>
              <Td align="right" className="nums !pl-3 !pr-0 text-xs text-text-faint">{offset + i + 1}</Td>
              <Td className={`!pl-2.5 ${repositories ? withRepositoryLine(row.repositories) : ""}`}>
                <Link to={projectPath(row.projectId ?? row.id, row.environment.id)} className="font-medium leading-[18px] text-accent hover:underline">
                  {row.name}
                </Link>
                {extra?.(row)}
                {repositories ? <RepositoryLine repositories={row.repositories} /> : null}
                <VulnerabilitiesPart {...figures(row)} note={row.vulnerabilities ? undefined : notChecked(row)} />
              </Td>
              <TeamCell names={row.squads} kind="squad" />
              <TeamCell names={row.tribes} kind="tribe" />
              {(["app", "os"] as const).map((h) => (
                <SideCells key={h} side={figures(row)[h]} severities={severities} title={row.vulnerabilities ? undefined : notChecked(row)} />
              ))}
              <Td className="border-l text-text-muted" title={formatDateTime(row.lastScanAt)}>
                <ScanDate iso={row.lastScanAt} />
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}

/** The name cell's classes when it carries a repository line: the name moves up so both lines fit the row. */
export function withRepositoryLine(repositories: ProjectRepositoryRef[] | undefined): string {
  return repositories?.length ? "!py-1 leading-[18px] [&>span>span]:!py-0 [&>span>span]:!leading-[16px]" : "";
}

/** Everything in a repository's address after the server: "storefront/checkout-web". */
export function repositoryPath(webUrl: string): string {
  try {
    return decodeURIComponent(new URL(webUrl).pathname).replace(/^\/+|\/+$/g, "");
  } catch {
    return webUrl;
  }
}

/**
 * The project's GitLab repository, in grey under its name: the address without the server, as a
 * link to the full address, ending in "…" at the column's edge. It never widens the column (it is
 * left out while the table measures), and the name and this line fit the usual row height. More
 * repositories: "+N". The row popup lists every repository by its full address.
 */
export function RepositoryLine({ repositories }: { repositories: ProjectRepositoryRef[] | undefined }) {
  const repos = repositories ?? [];
  if (repos.length === 0) return null;
  const first = repos[0]!;
  const problem = repos.find((r) => r.state !== "ok");
  return (
    <>
      <span data-no-fit="" data-detail-hide="" className="grid grid-flow-col items-center justify-start [grid-template-columns:minmax(0,auto)] text-[11px] leading-[13px] [[data-measuring]_&]:hidden">
        <a
          href={first.webUrl}
          target="_blank"
          rel="noreferrer"
          title={repos.map((r) => r.webUrl).join("\n")}
          className="block min-w-0 truncate text-text-faint hover:text-accent hover:underline"
        >
          {repositoryPath(first.webUrl)}
        </a>
        {repos.length > 1 ? <span className="ml-1 shrink-0 text-text-faint">+{repos.length - 1}</span> : null}
        {problem ? (
          <span className="shrink-0 [&>span]:py-0 [&>span]:leading-[13px]">
            <RepositoryStateBadge state={problem.state} short />
          </span>
        ) : null}
      </span>
      <span data-detail-part="left" data-detail-label={repos.length === 1 ? "Repository" : "Repositories"} hidden>
        {repos.map((r) => (
          <span key={r.webUrl} className="block">
            <a href={r.webUrl} target="_blank" rel="noreferrer" className="break-all text-accent hover:underline">
              {r.webUrl}
            </a>
            {r.state !== "ok" ? <RepositoryStateBadge state={r.state} short /> : null}
          </span>
        ))}
      </span>
    </>
  );
}

const notChecked = (row: SidesRow) => (row.latestScanId ? "Not checked yet" : "No build yet");

/** Both halves of the current build, for the row and its popup. */
function figures({ vulnerabilities: v }: SidesRow): { app: SideFigures; os: SideFigures } {
  const half = (h: "app" | "os"): SideFigures =>
    // Null on summaries written before each half kept its own severities: dashes, not zeros.
    v ? { packages: v.packages?.[h] ?? null, counts: v.bySide?.[h] ?? null, kev: v.exploited[h] } : NO_FIGURES;
  return { app: half("app"), os: half("os") };
}

/** The table's columns for a download: the same figures, each half apart. */
export function sidesExportColumns(severities: ColumnSeverity[]): ExportColumn<SidesRow>[] {
  const half = (h: "app" | "os"): ExportColumn<SidesRow>[] => [
    { header: `${EXPORT_SIDE[h]} Packages`, value: (r) => r.vulnerabilities?.packages?.[h] ?? null, width: 24 },
    ...severityColumns<SidesRow>(EXPORT_SIDE[h], (r) => r.vulnerabilities?.bySide?.[h], { levels: severities }),
    { header: `${EXPORT_SIDE[h]} KEV`, value: (r) => r.vulnerabilities?.exploited[h] ?? null, width: 20 },
  ];
  return [
    { header: "Project", value: (r) => r.name, width: 30 },
    { header: "Squad", value: (r) => r.squads.join(", ") || null, width: 18 },
    { header: "Tribe", value: (r) => r.tribes.join(", ") || null, width: 18 },
    ...half("app"),
    ...half("os"),
    { header: "Last Scan", value: (r) => exportDate(r.lastScanAt), width: 20 },
  ];
}
