import { shownId } from "@sbom/shared";
import { projectHref } from "../lib/projectPaths.ts";
import { Link } from "react-router";
import { useState } from "react";
import { PROJECT_STATUS_LABELS, projectStatuses, type MyProject, type MyTeam, type MyTeamsSquad, type TeamAcceptedRisk, type TeamLateAction } from "@sbom/shared";
import { ProjectStatusBadge } from "../components/ActionPlan.tsx";
import { ExportTableButton, type ExportColumn } from "../components/ExportTable.tsx";
import { Badge, Card, CardHeader, EmptyState, ErrorBanner, LoadingBlock, PageHeader, Table, TableWrap, Td, Th, Tr } from "../components/ui.tsx";
import { withEnvironment } from "../lib/api.ts";
import { formatRelative } from "../lib/format.ts";
import { useMyTeam, useMyTeamsIndex, useRoleName } from "../lib/queries.ts";

const date = (iso: string | null) =>
  iso ? new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "";

const PROJECT_COLUMNS: ExportColumn<MyProject>[] = [
  { header: "Status", value: (p) => PROJECT_STATUS_LABELS[p.status], width: 16 },
  { header: "Project", value: (p) => p.name, width: 28 },
  { header: "Why", value: (p) => p.reason, width: 70 },
  { header: "Vulnerabilities Past Target", value: (p) => p.counts.late, width: 14 },
  { header: "Fix Now", value: (p) => p.counts.now, width: 8 },
  { header: "Fix Soon", value: (p) => p.counts.soon, width: 8 },
  { header: "Vulnerabilities", value: (p) => p.counts.total, width: 12 },
  { header: "Last Build", value: (p) => p.lastBuildAt, width: 20 },
];
const LATE_COLUMNS: ExportColumn<TeamLateAction>[] = [
  { header: "Project", value: (a) => a.projectName, width: 28 },
  { header: "Action", value: (a) => a.title, width: 60 },
  { header: "Was Due", value: (a) => a.dueAt, width: 20 },
  { header: "Rule", value: (a) => a.dueRule, width: 40 },
  { header: "Clears", value: (a) => a.clears, width: 8 },
];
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
export function MyTeamsPage() {
  const roleName = useRoleName();
  const { data, isLoading, error, refetch } = useMyTeamsIndex();
  const squads = data?.squads ?? [];
  // A lead with a few squads sees them open; a longer list (every squad, for an admin) starts closed.
  const openFirst = (s: MyTeamsSquad) => (data?.viewAs === "admin" ? s.led : true) && squads.filter((x) => x.led).length <= 3;
  return (
    <>
      <PageHeader
        title="My Teams"
        subtitle={
          data?.viewAs === "admin"
            ? `Every squad, as ${roleName("admin").toLowerCase()}${squads.some((x) => x.led) ? "; the squads you lead first" : ""}. Open one for its projects, late actions, accepted risks and last four weeks.`
            : `The squads you lead as ${roleName("squad_lead").toLowerCase()} or ${roleName("tribe_manager").toLowerCase()}. The numbers are the same as on each project's page.`
        }
        actions={
          squads.length > 0 ? (
            <a href={withEnvironment("/api/v1/my-teams/pdf")} className="rounded-md border border-border-strong bg-bg-raised px-3 py-1.5 text-sm font-medium text-text-base hover:bg-bg-subtle">
              Download PDF
            </a>
          ) : null
        }
      />
      {isLoading ? <LoadingBlock /> : null}
      {error ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : null}
      {data && squads.length === 0 ? (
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
  return (
    <section className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-5">
        {projectStatuses.map((s) => (
          <Card key={s} className="p-3">
            <div className="text-[11px] font-semibold tracking-wide text-text-faint uppercase">{PROJECT_STATUS_LABELS[s]}</div>
            <div className="nums mt-1 text-2xl font-semibold text-text-base">{team.statusCounts[s]}</div>
          </Card>
        ))}
        <Card className="p-3">
          <div className="text-[11px] font-semibold tracking-wide text-text-faint uppercase">Late actions</div>
          <div className={`nums mt-1 text-2xl font-semibold ${team.lateActions.length > 0 ? "text-danger" : "text-text-base"}`}>
            {team.lateActions.length}
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Projects"
          subtitle="Most urgent first. Open one for its action plan."
          actions={<ExportTableButton title={`Squad ${team.name}: projects`} filename={`squad-${team.name}-projects`} columns={PROJECT_COLUMNS} rows={team.projects} />}
        />
        {team.projects.length === 0 ? (
          <EmptyState title="No projects in this environment" />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th width="140px">Status</Th>
                  <Th width="220px">Project</Th>
                  <Th>Why</Th>
                  <Th width="150px" align="right">Vulnerabilities Past Target</Th>
                  <Th width="130px">Last Build</Th>
                </tr>
              </thead>
              <tbody>
                {team.projects.map((p) => (
                  <Tr key={p.instanceId}>
                    <Td><ProjectStatusBadge status={p.status} /></Td>
                    <Td>
                      <Link to={projectHref(p)} className="font-medium text-accent hover:underline">{p.name}</Link>
                    </Td>
                    <Td className="text-sm text-text-muted">{p.reason}</Td>
                    <Td align="right" className={`nums ${p.counts.late > 0 ? "font-medium text-danger" : "text-text-muted"}`}>{p.counts.late}</Td>
                    <Td className="text-sm text-text-muted">{p.lastBuildAt ? formatRelative(p.lastBuildAt) : "never"}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            title={`Late actions (${team.lateActions.length})`}
            subtitle="Past their target date, earliest due first."
            actions={team.lateActions.length > 0 ? <ExportTableButton title={`Squad ${team.name}: late actions`} filename={`squad-${team.name}-late`} columns={LATE_COLUMNS} rows={team.lateActions} /> : null}
          />
          {team.lateActions.length === 0 ? (
            <EmptyState title="Nothing late" />
          ) : (
            <ul className="divide-y divide-border-base">
              {team.lateActions.map((a, i) => (
                <li key={`${a.instanceId}:${i}`} className="px-4 py-2 text-sm">
                  <Link to={projectHref(a)} className="font-medium text-accent hover:underline">{a.projectName}</Link>
                  <span className="text-text-base">: {a.title}</span>
                  <div className="text-xs text-danger">Was due {date(a.dueAt)} ({a.dueRule})</div>
                </li>
              ))}
            </ul>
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
      </div>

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
