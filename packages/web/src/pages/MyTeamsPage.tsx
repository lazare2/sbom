import { shownId } from "@sbom/shared";
import { projectHref } from "../lib/projectPaths.ts";
import { Link } from "react-router";
import { useState } from "react";
import { type MyTeam, type MyTeamsSquad, type TeamAcceptedRisk } from "@sbom/shared";
import { ExportTableButton, type ExportColumn } from "../components/ExportTable.tsx";
import { Badge, Card, CardHeader, EmptyState, ErrorBanner, LoadingBlock, PageHeader, Table, TableWrap, Td, Th, Tr } from "../components/ui.tsx";
import { withEnvironment } from "../lib/api.ts";
import { useMyTeam, useMyTeamsIndex, useRoleName } from "../lib/queries.ts";
import { formatNumber } from "../lib/format.ts";
import { useClientSort } from "../lib/useSort.ts";
import { ProjectSidesTable, sidesExportColumns, sideTotals, type SidesRow, type SidesSortField } from "../components/ProjectSidesTable.tsx";
import { useShownSeverities, type ColumnSeverity } from "../components/Severity.tsx";

const SEVERITY_TEXT: Record<ColumnSeverity, string> = {
  critical: "text-danger",
  high: "text-danger",
  medium: "text-warn",
  low: "text-info",
};

const date = (iso: string | null) =>
  iso ? new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "";

const RISK_COLUMNS: ExportColumn<TeamAcceptedRisk>[] = [
  { header: "Ends", value: (r) => r.expiresAt ?? "no end date", width: 20 },
  { header: "Advisory", value: (r) => shownId(r), width: 22 },
  { header: "Project", value: (r) => r.projectName, width: 28 },
  { header: "Package", value: (r) => r.packageLabel ?? "every package", width: 30 },
  { header: "Why", value: (r) => r.reason, width: 60 },
  { header: "Accepted By", value: (r) => r.acceptedBy, width: 30 },
];

/**
 * My teams: the squads a team lead leads (every squad for an administrator, theirs first), each
 * with its projects by status, late actions, accepted risks (those ending soon first) and the last
 * four weeks. The list is light; a squad's report loads when it is opened, so the page works for
 * any number of squads. Team leads land here.
 */
const SIDES_SORT = {
  name: "text",
  squad: "text",
  tribe: "text",
  appPackages: "number",
  appCritical: "number",
  appHigh: "number",
  appMedium: "number",
  appLow: "number",
  appExploited: "number",
  osPackages: "number",
  osCritical: "number",
  osHigh: "number",
  osMedium: "number",
  osLow: "number",
  osExploited: "number",
  lastScanAt: "date",
} as const satisfies Record<SidesSortField, "text" | "number" | "date">;

/** One cell's value for sorting; null (sorted last) where nothing was checked. */
function sideValue(row: SidesRow, field: SidesSortField): string | number | null {
  const v = row.vulnerabilities;
  switch (field) {
    case "name":
      return row.name.toLowerCase();
    case "squad":
      return row.squads[0]?.toLowerCase() ?? null;
    case "tribe":
      return row.tribes[0]?.toLowerCase() ?? null;
    case "lastScanAt":
      return row.lastScanAt;
    default: {
      if (!v) return null;
      const half = field.startsWith("app") ? "app" : "os";
      const what = field.replace(/^(app|os)/, "").toLowerCase();
      if (what === "packages") return v.packages?.[half] ?? null;
      if (what === "exploited") return v.exploited[half];
      return v.bySide?.[half][what as ColumnSeverity] ?? null;
    }
  }
}


/**
 * The squad at a glance: how many projects, and the findings of all of them added up, the
 * projects' own dependencies and their runtime images on separate lines (never one sum).
 */
function TeamCards({ team, severities }: { team: MyTeam; severities: ColumnSeverity[] }) {
  const totals = sideTotals(team.projectRows);
  const label = "text-[11px] font-semibold tracking-wide text-text-faint uppercase";
  const line = (name: string, counts: Record<ColumnSeverity, number>) => (
    <>
      <span className="self-center text-xs text-text-muted">{name}</span>
      {severities.map((sev) => (
        <span key={sev} className={`nums text-right text-lg font-semibold ${counts[sev] > 0 ? SEVERITY_TEXT[sev] : "text-text-faint"}`}>
          {totals.checked === 0 ? "–" : formatNumber(counts[sev])}
        </span>
      ))}
    </>
  );
  return (
    <div className="grid gap-3 sm:grid-cols-3">
      <Card className="p-3">
        <div className={label}>Projects</div>
        <div className="nums mt-1 text-2xl font-semibold text-text-base">{team.projectRows.length}</div>
        {totals.notChecked > 0 ? (
          <div className="mt-1 text-xs text-text-muted">{totals.notChecked} not checked yet</div>
        ) : null}
      </Card>
      <Card className="p-3 sm:col-span-2">
        <div className={label}>Vulnerabilities</div>
        <div
          className="mt-1 grid w-fit items-baseline gap-x-5"
          style={{ gridTemplateColumns: `auto repeat(${severities.length}, minmax(3rem, auto))` }}
        >
          <span />
          {severities.map((sev) => (
            <span key={sev} className="text-right text-[11px] font-medium text-text-faint" title={sev}>
              {sev[0]!.toUpperCase()}
            </span>
          ))}
          {line("App", totals.app)}
          {line("Runtime image", totals.os)}
        </div>
      </Card>
    </div>
  );
}

export function MyTeamsPage() {
  const roleName = useRoleName();
  const { data, isLoading, error, refetch } = useMyTeamsIndex();
  const [search, setSearch] = useState("");
  const allSquads = data?.squads ?? [];
  const needle = search.trim().toLowerCase();
  const squads = needle ? allSquads.filter((s) => s.name.toLowerCase().includes(needle)) : allSquads;
  // A lead with a few squads sees them open; a longer list (every squad, for an admin) starts closed.
  const openFirst = (s: MyTeamsSquad) => (data?.viewAs === "admin" ? s.led : true) && allSquads.filter((x) => x.led).length <= 3;
  return (
    <>
      <PageHeader
        title="My Teams"
        subtitle={
          data?.viewAs === "admin"
            ? `Every squad, as ${roleName("admin").toLowerCase()}${allSquads.some((x) => x.led) ? "; the squads you lead first" : ""}. Open one for its projects, accepted risks and last four weeks.`
            : `The squads you lead as ${roleName("squad_lead").toLowerCase()} or ${roleName("tribe_manager").toLowerCase()}. The numbers are the same as on each project's page.`
        }
        actions={
          allSquads.length > 0 ? (
            <a href={withEnvironment("/api/v1/my-teams/pdf")} className="rounded-md border border-border-strong bg-bg-raised px-3 py-1.5 text-sm font-medium text-text-base hover:bg-bg-subtle">
              Download PDF
            </a>
          ) : null
        }
      />
      {isLoading ? <LoadingBlock /> : null}
      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}
      {data && allSquads.length === 0 ? (
        <Card>
          <EmptyState
            title={data.viewAs === "admin" ? "No squads yet" : "You lead no squad"}
            hint={
              data.viewAs === "admin"
                ? "Create squads under Administration → People & access → Squads."
                : `An administrator gives the ${roleName("squad_lead")} or ${roleName("tribe_manager")} role under Administration → People & access → Users.`
            }
          />
        </Card>
      ) : null}
      {allSquads.length > 0 ? (
        <div className="mb-3 flex items-center gap-3">
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search squads"
            aria-label="Search squads"
            className="w-72 rounded-md border border-border-strong bg-bg-raised px-3 py-1.5 text-sm"
          />
          {needle ? (
            <span className="text-xs text-text-muted">
              {squads.length} of {allSquads.length} squads
            </span>
          ) : null}
        </div>
      ) : null}
      {allSquads.length > 0 && squads.length === 0 ? (
        <Card>
          <EmptyState title="No squad matches this search" />
        </Card>
      ) : null}
      <div className="space-y-3">
        {squads.map((squad) => (
          <SquadPanel key={squad.squadId} squad={squad} defaultOpen={openFirst(squad)} />
        ))}
      </div>
    </>
  );
}

/** One squad: a header that opens it, and its report, fetched when first opened. */
function SquadPanel({ squad, defaultOpen }: { squad: MyTeamsSquad; defaultOpen: boolean }) {
  const roleName = useRoleName();
  const [open, setOpen] = useState(defaultOpen);
  const report = useMyTeam(squad.squadId, open);
  return (
    <Card>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className={`flex w-full items-center gap-2 px-4 py-3 text-left ${open ? "border-b border-border-base" : ""}`}
      >
        <span aria-hidden className={`inline-block w-3 text-xs text-text-muted transition-transform ${open ? "rotate-90" : ""}`}>
          ▶
        </span>
        <h2 className="text-base font-semibold text-text-base">Squad {squad.name}</h2>
        {squad.led ? <Badge tone="info">You are {roleName("squad_lead").toLowerCase()}</Badge> : null}
        <span className="text-xs text-text-muted">
          {squad.projectCount} project{squad.projectCount === 1 ? "" : "s"} in this environment
        </span>
      </button>
      {open ? (
        <div className="p-4">
          {report.isLoading ? <LoadingBlock /> : null}
          {report.error ? <ErrorBanner error={report.error} onRetry={() => void report.refetch()} /> : null}
          {report.data ? <TeamSection team={report.data} /> : null}
        </div>
      ) : null}
    </Card>
  );
}

function TeamSection({ team }: { team: MyTeam }) {
  const soon = team.acceptedRisks.filter((r) => r.endingSoon).length;
  const severities = useShownSeverities();
  const sort = useClientSort(
    team.projectRows,
    SIDES_SORT,
    // The overview's order: critical in the project's own dependencies first.
    { sortBy: "appCritical", sortDir: "desc" },
    sideValue,
    (row) => row.name.toLowerCase(),
  );
  return (
    <section className="space-y-3">
      <TeamCards team={team} severities={severities} />

      <Card>
        <CardHeader
          title="Projects"
          subtitle="Each project's own dependencies and its runtime image, apart. Open one for its action plan."
          actions={
            <ExportTableButton
              title={`Squad ${team.name}: projects`}
              filename={`squad-${team.name}-projects`}
              columns={sidesExportColumns(severities)}
              rows={sort.rows}
            />
          }
        />
        {team.projectRows.length === 0 ? (
          <EmptyState title="No projects in this environment" />
        ) : (
          <ProjectSidesTable rows={sort.rows} severities={severities} sort={sort} />
        )}
      </Card>

      <Card>
        <CardHeader
          title={`Accepted risks (${team.acceptedRisks.length})`}
          subtitle={soon > 0 ? `${soon} ending within 14 days.` : "In force on these projects, ending soonest first."}
          actions={team.acceptedRisks.length > 0 ? <ExportTableButton title={`Squad ${team.name}: accepted risks`} filename={`squad-${team.name}-accepted-risks`} columns={RISK_COLUMNS} rows={team.acceptedRisks} /> : null}
        />
        {team.acceptedRisks.length === 0 ? (
          <EmptyState title="No accepted risks" />
        ) : (
          <ul className="divide-y divide-border-base">
            {team.acceptedRisks.map((r) => (
              <li key={r.id} className="px-4 py-2 text-sm">
                <span className="font-mono text-xs">{shownId(r)}</span> in{" "}
                <Link to={projectHref(r)} className="text-accent hover:underline">{r.projectName}</Link>
                {r.packageLabel ? <span className="text-text-muted"> ({r.packageLabel})</span> : null}
                {r.endingSoon ? <span className="ml-2"><Badge tone="warn">ends soon</Badge></span> : null}
                <div className="text-xs text-text-muted">
                  {r.expiresAt ? `Until ${date(r.expiresAt)}` : "No end date"} · {r.reason}
                  {r.acceptedBy ? ` · ${r.acceptedBy}` : ""}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Last Four Weeks"
          subtitle="Critical and high in the build each project had at the end of each week, as known today. Accepted risks left out."
        />
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th>Week Ending</Th>
                <Th align="right">Critical</Th>
                <Th align="right">High</Th>
                <Th align="right">Projects With A Build</Th>
              </tr>
            </thead>
            <tbody>
              {team.trend.map((t, i) => {
                const prev = team.trend[i - 1];
                const delta = prev ? t.critical + t.high - (prev.critical + prev.high) : null;
                return (
                  <Tr key={t.weekEnding}>
                    <Td>{i === team.trend.length - 1 ? "Now" : date(t.weekEnding)}</Td>
                    <Td align="right" className="nums">{t.critical}</Td>
                    <Td align="right" className="nums">
                      {t.high}
                      {delta !== null && delta !== 0 ? (
                        <span className={`ml-2 text-xs ${delta < 0 ? "text-ok" : "text-danger"}`}>{delta > 0 ? `+${delta}` : delta} total</span>
                      ) : null}
                    </Td>
                    <Td align="right" className="nums text-text-muted">{t.projectsCounted}</Td>
                  </Tr>
                );
              })}
            </tbody>
          </Table>
        </TableWrap>
      </Card>
    </section>
  );
}
