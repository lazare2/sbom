import { MajorUpgradeBadge } from "../components/ScannerSources.tsx";
import { projectHref, type ProjectRow } from "../lib/projectPaths.ts";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import {
  MAX_REPORT_PERIODS,
  sourceNotCheckedText,
  type ManagementReport,
  type ReportPeriodFlow,
  type ReportPeriodPreset,
  type ReportPeriodRange,
  type ReportSquadFixes,
  type SeverityFour,
  type TeamFilter,
  staysOpenShort, staysOpenText, smallerStepsText,
} from "@sbom/shared";
import { StatTile } from "../components/StatTile.tsx";
import { KEV_TITLE, KevBadge, useShownSeverities } from "../components/Severity.tsx";
import { TeamFilterBanner, TeamFilterBar, teamFilterQuery } from "../components/TeamFilter.tsx";
import { formatDate, formatDateTime, formatDayMonthYear, formatNumber } from "../lib/format.ts";
import { managementReportPdfUrl, useManagementReport } from "../lib/queries.ts";
import { useEnvironment } from "../environments/EnvironmentProvider.tsx";
import { EnvironmentMultiPicker } from "../components/EnvironmentMultiPicker.tsx";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Modal,
  Mono,
  Table,
  TableWrap,
  TextInput,
  Td,
  Th,
  Tr,
  Select,
} from "../components/ui.tsx";
import { TeamNames } from "../components/TeamCell.tsx";

/**
 * The management report: where the estate stood at the end of a period, what changed during
 * it, and the same movement for a few earlier periods. Read from the nightly history, so a
 * finished period reads the same whenever it is opened.
 *
 * Laid out as the report reads on paper: overview, projects, packages and CVEs, teams.
 */

export interface ReportSettings {
  period: ReportPeriodPreset;
  from: string;
  to: string;
  history: number;
  /** Environment id; empty means the header's selection. */
  environment: string;
}

const PRESETS: Array<{ value: ReportPeriodPreset; label: string }> = [
  { value: "last_month", label: "Last month" },
  { value: "last_2_weeks", label: "Last 2 weeks" },
  { value: "last_90_days", label: "Last 90 days" },
  { value: "custom", label: "Custom" },
];

const SEV = [
  { key: "critical", label: "Critical", fill: "var(--sev-critical)" },
  { key: "high", label: "High", fill: "var(--sev-high)" },
  { key: "medium", label: "Medium", fill: "var(--sev-medium)" },
  { key: "low", label: "Low", fill: "var(--sev-low)" },
] as const;

export function ManagementReportView({
  settings,
  onSettings,
  filter,
  onFilter,
}: {
  settings: ReportSettings;
  onSettings: (patch: Partial<ReportSettings>) => void;
  filter: TeamFilter;
  onFilter: (next: TeamFilter) => void;
}) {
  /*
    The two dates are kept here as well as in the address, and both are written together:
    two quick address updates in a row would each start from the address before the other.
  */
  const [dates, setDates] = useState({ from: settings.from, to: settings.to });
  const setDate = (key: "from" | "to", value: string) => {
    const next = { ...dates, [key]: value };
    setDates(next);
    onSettings(next);
  };
  const customReady = settings.period !== "custom" || (settings.from !== "" && settings.to !== "");
  const { environments, current } = useEnvironment();
  // Named explicitly, so the report (and its PDF, a plain link) is for this environment.
  const environmentId = environments.some((e) => e.id === settings.environment) ? settings.environment : current.id;
  const params = {
    environment: environmentId,
    period: settings.period,
    history: settings.history,
    ...(settings.period === "custom" ? { from: settings.from, to: settings.to } : {}),
    ...teamFilterQuery(filter),
  };
  const query = useManagementReport(params, customReady);
  const report = query.data;

  return (
    <>
      {/* Which environment the report describes: its own row, as on Inventory, apart from the settings. */}
      {environments.length >= 2 ? (
        <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="w-[100px] text-sm font-medium text-text-base">Environment</span>
          <EnvironmentMultiPicker
            multiple={false}
            environments={environments}
            selected={[environmentId]}
            onChange={([id]) => onSettings({ environment: id! })}
          />
          <span className="text-xs text-text-faint">The report and its PDF describe this environment only.</span>
        </div>
      ) : null}

      <Card className="mb-4">
        <div className="flex flex-col gap-3 p-3">
          <div className="flex flex-wrap items-center gap-3">
            <div role="group" aria-label="Report period" className="flex overflow-hidden rounded-md border border-border-strong">
              {PRESETS.map((p) => (
                <button
                  key={p.value}
                  type="button"
                  onClick={() => onSettings({ period: p.value })}
                  aria-pressed={settings.period === p.value}
                  className={`px-2.5 py-1.5 text-xs font-medium transition-colors ${
                    settings.period === p.value
                      ? "bg-accent text-white"
                      : "bg-bg-raised text-text-muted hover:bg-bg-subtle hover:text-text-base"
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
            {settings.period === "custom" ? (
              <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
                <label className="flex items-center gap-1.5">
                  From
                  <input
                    id="report-from"
                    type="date"
                    value={dates.from}
                    onChange={(e) => setDate("from", e.target.value)}
                    className="rounded-md border border-border-strong bg-bg-raised px-2 py-1 text-xs text-text-base"
                  />
                </label>
                <label className="flex items-center gap-1.5">
                  to
                  <input
                    id="report-to"
                    type="date"
                    value={dates.to}
                    onChange={(e) => setDate("to", e.target.value)}
                    className="rounded-md border border-border-strong bg-bg-raised px-2 py-1 text-xs text-text-base"
                  />
                </label>
              </div>
            ) : null}
            <label className="flex items-center gap-1.5 text-xs text-text-muted">
              History
              <div className="w-[130px] [&_[data-select]]:w-full [&_[data-select]]:min-w-0">
                <Select
                  id="report-history"
                  value={String(settings.history)}
                  onChange={(v) => onSettings({ history: Number(v) })}
                  options={Array.from({ length: MAX_REPORT_PERIODS - 1 }, (_, i) => i + 2).map((n) => ({ value: String(n), label: `${n} periods` }))}
                />
              </div>
            </label>
            {/* A plain anchor: the endpoint returns a PDF and the browser knows how to save one. */}
            {customReady ? (
              <a
                href={managementReportPdfUrl(params)}
                download
                className="ml-auto inline-flex items-center justify-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-sm font-medium text-white transition-colors hover:bg-accent-hover"
              >
                Download PDF
              </a>
            ) : null}
          </div>
          <TeamFilterBar filter={filter} onChange={onFilter} />
        </div>
      </Card>

      {!customReady ? (
        <EmptyState title="Choose the dates" hint="A custom period needs a first and a last day." />
      ) : query.isLoading ? (
        <LoadingBlock label="Building report" />
      ) : query.error ? (
        <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />
      ) : report ? (
        <ReportBody report={report} updating={query.isFetching} />
      ) : null}
    </>
  );
}

// ---------------------------------------------------------------------------
// labels
// ---------------------------------------------------------------------------

const utcDate = (day: string) => new Date(`${day}T00:00:00Z`);
const monthFmt = new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
const shortMonthFmt = new Intl.DateTimeFormat("en-GB", { month: "short", timeZone: "UTC" });
const dayMonthFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const fullDayFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** "October 2026", or "29 Oct – 11 Nov 2026". */
export function periodLabel(p: ReportPeriodRange): string {
  if (p.kind === "month") return monthFmt.format(utcDate(p.from));
  return `${dayMonthFmt.format(utcDate(p.from))} – ${fullDayFmt.format(utcDate(p.to))}`;
}

/** A label short enough for a chart axis: "Oct", or "11 Nov". */
function axisLabel(p: ReportPeriodRange): string {
  return p.kind === "month" ? shortMonthFmt.format(utcDate(p.from)) : dayMonthFmt.format(utcDate(p.to));
}

const total = (s: SeverityFour) => s.critical + s.high + s.medium + s.low;

// ---------------------------------------------------------------------------
// body
// ---------------------------------------------------------------------------

function ReportBody({ report, updating }: { report: ManagementReport; updating: boolean }) {
  const p = report.period;
  const label = periodLabel(p.period);
  const sourceNote = sourceNotCheckedText(report.periods, axisLabel);
  const [projectList, setProjectList] = useState<"new" | "removed" | null>(null);
  // Medium and low columns follow the admin's severity display setting, as every other table does.
  const showMediumLow = useShownSeverities().includes("medium");

  if (!report.meta.vulnScanningEnabled && !report.meta.historyFrom) {
    return (
      <EmptyState
        title="No vulnerability history yet"
        hint="The report is built from a nightly record of vulnerability scanning. Switch scanning on under Administration, and the first record is taken the night after."
      />
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {projectList ? (
        <ProjectListModal kind={projectList} report={report} periodLabel={label} onClose={() => setProjectList(null)} />
      ) : null}
      <TeamFilterBanner label={report.meta.filterLabel} />
      <p className="text-xs text-text-muted">
        <strong className="font-medium text-text-base">{label}</strong> in {report.meta.environmentName}, compared with the end
        of {dayLabel(dayBefore(p.period.from))} · generated {formatDateTime(report.meta.generatedAt)}
        {report.meta.dbBuiltAt ? <> · vulnerability database of {formatDate(report.meta.dbBuiltAt)}</> : null}
        {updating ? <span className="ml-2 text-text-faint">updating…</span> : null}
      </p>
      <HistoryNote report={report} />

      {/* ---------------- overview ---------------- */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-[1fr_1fr_2fr_1.2fr]">
        <StatTile label="Projects Scanned" value={p.projectsAtEnd} hint={`was ${formatNumber(p.projectsAtStart)} at the start`} />
        <StatTile
          label="New Projects"
          value={report.newProjects.length}
          hint={report.newProjects.length > 0 ? `first scanned in ${label} · click to list` : `first scanned in ${label}`}
          onClick={report.newProjects.length > 0 ? () => setProjectList("new") : undefined}
        />
        <div className="col-span-2 rounded-lg border border-border-base bg-bg-raised px-4 py-3 lg:col-span-1">
          <p className="text-[11px] font-medium uppercase tracking-wide text-text-faint">Open vulnerabilities · change in the period</p>
          <div className="mt-1 grid grid-cols-4 gap-2">
            {SEV.map((s) => {
              const delta = p.end[s.key] - p.start[s.key];
              return (
                <div key={s.key} className="min-w-0">
                  <p className="nums text-xl font-semibold text-text-base">{formatNumber(p.end[s.key])}</p>
                  <p className="flex items-center gap-1 text-[11px] text-text-muted">
                    <span aria-hidden="true" className="inline-block h-2 w-2 rounded-sm" style={{ background: s.fill }} />
                    {s.label}
                  </p>
                  <p className={`nums text-[11px] font-semibold ${delta < 0 ? "text-ok" : delta > 0 ? "text-danger" : "text-text-faint"}`}>
                    {delta < 0 ? "▼ " : delta > 0 ? "▲ " : ""}
                    {formatNumber(Math.abs(delta))}
                  </p>
                </div>
              );
            })}
          </div>
        </div>
        <div className="col-span-2 lg:col-span-1">
          <StatTile
            label="KEV Findings"
            value={report.exploited.findings}
            hint={`${formatNumber(report.exploited.vulnerabilities)} CVEs in ${formatNumber(report.exploited.projects)} projects`}
            tone={report.exploited.findings > 0 ? "danger" : "ok"}
          />
        </div>
      </div>

      <Card>
        <CardHeader
          title={`What changed in ${label}`}
          subtitle={`Added and fixed count only the ${formatNumber(projectsAtBothEnds(report))} projects that existed for the whole period. New and removed projects have their own lines, so they never count as added or fixed.`}
        />
        <BridgeTable flow={p} newCount={report.newProjects.length} removedCount={report.removedProjects.length} />
        <p className="px-4 py-2 text-xs text-text-muted">
          Of the {formatNumber(total(p.fixed))} fixed, {formatNumber(p.fixedBreakdown.fixed)} were fixed by an upgrade or removal
          {p.fixedBreakdown.accepted > 0 ? `, ${formatNumber(p.fixedBreakdown.accepted)} were accepted as a risk` : ""}
          {p.fixedBreakdown.withdrawn > 0 ? `, ${formatNumber(p.fixedBreakdown.withdrawn)} were advisories withdrawn by the database` : ""}.
        </p>
        {report.removedProjects.length > 0 ? (
          <div className="flex flex-wrap items-center gap-2 border-t border-border-base px-4 py-2 text-xs text-text-muted">
            <Button size="sm" onClick={() => setProjectList("removed")}>
              Removed projects ({formatNumber(report.removedProjects.length)})
            </Button>
          </div>
        ) : null}
      </Card>

      <Card>
        <CardHeader
          title={`Last ${report.periods.length} periods`}
          subtitle="Open at the end of each period, and what was added and fixed during it in projects that existed for the whole period."
          actions={<Legend marked={sourceNote !== null} />}
        />
        <div className="grid gap-4 p-4 md:grid-cols-3">
          <SeverityBars title="Open" caption="At the end of each period" periods={report.periods} pick={(f) => f.end} marked />
          <SeverityBars title="Added" caption="In existing projects" periods={report.periods} pick={(f) => f.added} shared="flow" />
          <SeverityBars title="Fixed" caption="In existing projects" periods={report.periods} pick={(f) => f.fixed} shared="flow" />
        </div>
        {sourceNote ? <p className="px-4 pb-4 text-xs text-text-muted">{sourceNote}</p> : null}
      </Card>

      {/* ---------------- projects ---------------- */}
      <Card>
        <CardHeader title="Top 10 Projects By Critical + High" subtitle={`Open findings at the end of ${label}.`} />
        {report.topProjects.length === 0 ? (
          <EmptyState title="No critical or high findings" />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th width="2.5rem">#</Th>
                  <Th>Project</Th>
                  <Th>Squad</Th>
                  <Th>Tribe</Th>
                  <Th align="right">Critical</Th>
                  <Th align="right">High</Th>
                  {showMediumLow ? (
                    <>
                      <Th align="right">Medium</Th>
                      <Th align="right">Low</Th>
                    </>
                  ) : null}
                  <Th align="right"><span title={KEV_TITLE}>KEV</span></Th>
                </tr>
              </thead>
              <tbody>
                {report.topProjects.map((r, i) => (
                  <Tr key={r.instanceId}>
                    <Td className="text-text-faint">{i + 1}</Td>
                    <Td>
                      <ProjectLink project={r} />
                    </Td>
                    <Td><TeamNames names={r.squads} kind="squad" /></Td>
                    <Td className="text-text-muted"><TeamNames names={r.tribes} kind="tribe" /></Td>
                    <Td align="right" className="nums font-semibold text-sev-critical-text">{num(r.critical)}</Td>
                    <Td align="right" className="nums">{num(r.high)}</Td>
                    {showMediumLow ? (
                      <>
                        <Td align="right" className="nums text-text-muted">{num(r.medium)}</Td>
                        <Td align="right" className="nums text-text-muted">{num(r.low)}</Td>
                      </>
                    ) : null}
                    <Td align="right" className="nums">{num(r.exploited)}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Top 10 Projects With KEV Findings"
          subtitle="Findings on CISA's list of Known Exploited Vulnerabilities (used in real attacks), most first."
        />
        {report.exploitedProjects.length === 0 ? (
          <EmptyState title="None" hint="No project has an open finding on the KEV list." />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th width="2.5rem">#</Th>
                  <Th>Project</Th>
                  <Th>Squad</Th>
                  <Th>Tribe</Th>
                  <Th align="right"><span title={KEV_TITLE}>KEV</span></Th>
                </tr>
              </thead>
              <tbody>
                {report.exploitedProjects.map((r, i) => (
                  <Tr key={r.instanceId}>
                    <Td className="text-text-faint">{i + 1}</Td>
                    <Td>
                      <ProjectLink project={r} />
                    </Td>
                    <Td><TeamNames names={r.squads} kind="squad" /></Td>
                    <Td className="text-text-muted"><TeamNames names={r.tribes} kind="tribe" /></Td>
                    <Td align="right" className="nums font-semibold">{formatNumber(r.exploited)}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      {/* ---------------- packages, then CVEs ---------------- */}
      <Card>
        <CardHeader
          title="Top 10 Vulnerable Packages"
          subtitle="By critical and high CVEs on the versions in use. System packages built from one source (libssl3 and libcrypto3 from openssl) are one row."
        />
        {report.topPackages.length === 0 ? (
          <EmptyState title="No critical or high findings" />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th width="2.5rem">#</Th>
                  <Th>Package</Th>
                  <Th>Type</Th>
                  <Th align="right">Versions</Th>
                  <Th align="right">Critical</Th>
                  <Th align="right">High</Th>
                  {showMediumLow ? (
                    <>
                      <Th align="right">Medium</Th>
                      <Th align="right">Low</Th>
                    </>
                  ) : null}
                  <Th align="right">Projects</Th>
                  <Th>Fixed In</Th>
                </tr>
              </thead>
              <tbody>
                {report.topPackages.map((r, i) => (
                  <Tr key={`${r.ecosystem}/${r.name}`}>
                    <Td className="text-text-faint">{i + 1}</Td>
                    <Td>
                      <Mono>{r.name}</Mono>
                    </Td>
                    <Td className="text-text-muted">{r.ecosystem}</Td>
                    <Td align="right" className="nums">{formatNumber(r.versions)}</Td>
                    <Td align="right" className="nums font-semibold text-sev-critical-text">{num(r.critical)}</Td>
                    <Td align="right" className="nums">{num(r.high)}</Td>
                    {showMediumLow ? (
                      <>
                        <Td align="right" className="nums text-text-muted">{num(r.medium)}</Td>
                        <Td align="right" className="nums text-text-muted">{num(r.low)}</Td>
                      </>
                    ) : null}
                    <Td align="right" className="nums font-semibold">{formatNumber(r.projects)}</Td>
                    <Td>
                      {r.fixVersions.length > 0 ? (
                        <span className="flex flex-col items-start gap-0.5">
                          <Mono>{r.fixVersions.join(", ")}</Mono>
                          {r.majorUpgrade ? <MajorUpgradeBadge /> : null}
                          {r.staysOpen ? <span className="text-xs text-text-muted" title={staysOpenText(r.staysOpen) ?? undefined}>{staysOpenShort(r.staysOpen)}</span> : null}
                          {r.smallerSteps ? <span className="text-xs text-text-muted">{smallerStepsText(r.smallerSteps, r.fixVersions.length)}</span> : null}
                        </span>
                      ) : (
                        <span className="text-xs text-text-muted">{r.noFix ?? "No fix yet"}</span>
                      )}
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <Card>
        <CardHeader title="Top 10 CVEs" subtitle="Critical and high, by how many projects have them." />
        {report.topVulnerabilities.length === 0 ? (
          <EmptyState title="No critical or high findings" />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th width="2.5rem">#</Th>
                  <Th>CVE</Th>
                  <Th>Severity</Th>
                  <Th><span title={KEV_TITLE}>KEV</span></Th>
                  <Th>Package</Th>
                  <Th align="right">Projects</Th>
                  <Th width="3.5rem">Fix</Th>
                </tr>
              </thead>
              <tbody>
                {report.topVulnerabilities.map((r, i) => (
                  <Tr key={r.vulnerabilityId}>
                    <Td className="text-text-faint">{i + 1}</Td>
                    <Td>
                      <Link to={`/vulnerabilities/${encodeURIComponent(r.vulnerabilityId)}`} className="font-mono text-xs whitespace-nowrap text-accent hover:underline">
                        {r.id}
                      </Link>
                    </Td>
                    <Td>
                      <Badge tone={r.severity === "critical" ? "danger" : "warn"}>{r.severity === "critical" ? "Critical" : "High"}</Badge>
                    </Td>
                    <Td>{r.exploited ? <KevBadge /> : <span className="text-text-faint">–</span>}</Td>
                    <Td>
                      <Mono>{r.packages.join(", ")}</Mono>
                    </Td>
                    <Td align="right" className="nums font-semibold">{formatNumber(r.projects)}</Td>
                    <Td className="whitespace-nowrap">{r.fixAvailable ? "Yes" : r.needsDecision ? "Needs a decision" : <span className="text-text-faint">Not yet</span>}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      {/* ---------------- teams ---------------- */}
      <Card>
        <CardHeader
          title="Top 10 Squads By Critical + High"
          subtitle="With how many of each squad's projects have at least one critical or high finding. A project on two squads counts in both."
        />
        {report.topSquads.length === 0 ? (
          <EmptyState title="No squads" hint="No project in this view belongs to a squad." />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th width="2.5rem">#</Th>
                  <Th>Squad</Th>
                  <Th>Tribe</Th>
                  <Th align="right">Projects</Th>
                  <Th align="right">With Crit. / High</Th>
                  <Th align="right">Critical</Th>
                  <Th align="right">High</Th>
                  {showMediumLow ? (
                    <>
                      <Th align="right">Medium</Th>
                      <Th align="right">Low</Th>
                    </>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {report.topSquads.map((r, i) => (
                  <Tr key={r.name}>
                    <Td className="text-text-faint">{i + 1}</Td>
                    <Td className="font-medium">{r.name}</Td>
                    <Td className="text-text-muted"><TeamNames names={r.tribes} kind="tribe" /></Td>
                    <Td align="right" className="nums">{formatNumber(r.projects)}</Td>
                    <Td align="right" className="nums">
                      {formatNumber(r.projectsWithCriticalHigh)} of {formatNumber(r.projects)}
                    </Td>
                    <Td align="right" className="nums font-semibold text-sev-critical-text">{num(r.critical)}</Td>
                    <Td align="right" className="nums">{num(r.high)}</Td>
                    {showMediumLow ? (
                      <>
                        <Td align="right" className="nums text-text-muted">{num(r.medium)}</Td>
                        <Td align="right" className="nums text-text-muted">{num(r.low)}</Td>
                      </>
                    ) : null}
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <Card>
        <CardHeader title="Tribes" />
        {report.tribes.length === 0 ? (
          <EmptyState title="No tribes" hint="No project in this view belongs to a tribe." />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th>Tribe</Th>
                  <Th align="right">Squads</Th>
                  <Th align="right">Projects</Th>
                  <Th align="right">Critical</Th>
                  <Th align="right">High</Th>
                  {showMediumLow ? (
                    <>
                      <Th align="right">Medium</Th>
                      <Th align="right">Low</Th>
                    </>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {report.tribes.map((r) => (
                  <Tr key={r.name}>
                    <Td className="font-medium">{r.name}</Td>
                    <Td align="right" className="nums">{formatNumber(r.squads)}</Td>
                    <Td align="right" className="nums">{formatNumber(r.projects)}</Td>
                    <Td align="right" className="nums font-semibold text-sev-critical-text">{num(r.critical)}</Td>
                    <Td align="right" className="nums">{num(r.high)}</Td>
                    {showMediumLow ? (
                      <>
                        <Td align="right" className="nums text-text-muted">{num(r.medium)}</Td>
                        <Td align="right" className="nums text-text-muted">{num(r.low)}</Td>
                      </>
                    ) : null}
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <Card>
        <CardHeader
          title={`Fixes in ${label}`}
          subtitle="All four severities, in projects that existed for the whole period. Accepted risks are not fixes. “Of open” is the share of the squad's open findings at the start that were fixed."
        />
        <div className="grid gap-4 p-4 md:grid-cols-2">
          <FixTable title="Most fixed" rows={report.fixes.most} empty="No squad fixed anything in this period." />
          <FixTable title="Fewest fixed" rows={report.fixes.fewest} empty="Every squad with open findings is in the list on the left." />
        </div>
      </Card>

      <p className="text-xs leading-relaxed text-text-muted">
        <strong className="font-medium text-text-base">How to read this.</strong> Every figure is the state at the end of a day in the
        report time zone ({report.meta.timeZone}), from each project's latest build, judged by that day's vulnerability database.
        A vulnerability is counted once per package, whatever number of versions of it a project carries. Critical, high, medium and
        low only; accepted risks are left out. Added and fixed compare the end of one period with the end of the next, so a finding
        added and fixed inside the same period is not counted.
      </p>
    </div>
  );
}

function HistoryNote({ report }: { report: ManagementReport }) {
  const { historyFrom, backfilledThrough } = report.meta;
  const first = report.periods[0];
  const missing = report.periods.filter((x) => !x.hasData).length;
  if (!historyFrom) {
    return (
      <p role="note" className="rounded-md border border-border-base bg-bg-subtle px-3 py-2 text-xs text-text-muted">
        No history has been recorded yet. The first record is taken tonight; until then every figure is zero.
      </p>
    );
  }
  const notes: ReactNode[] = [];
  if (backfilledThrough && first && first.period.from <= backfilledThrough) {
    notes.push(
      <span key="bf">
        Up to {dayLabel(backfilledThrough)} the history was rebuilt from each project's builds and judged by a later vulnerability
        database than the one in use at the time.
      </span>,
    );
  }
  if (missing > 0) {
    notes.push(
      <span key="missing">
        {" "}
        {missing === 1 ? "One period ends" : `${missing} periods end`} before the history starts on {dayLabel(historyFrom)} and{" "}
        {missing === 1 ? "is" : "are"} shown as no data.
      </span>,
    );
  }
  if (notes.length === 0) return null;
  return (
    <p role="note" className="rounded-md border border-border-base bg-bg-subtle px-3 py-2 text-xs text-text-muted">
      {notes}
    </p>
  );
}

function BridgeTable({ flow, newCount, removedCount }: { flow: ReportPeriodFlow; newCount: number; removedCount: number }) {
  const rows: Array<{ label: string; counts: SeverityFour; sign: "" | "+" | "−"; strong?: boolean }> = [
    { label: `Open at the end of ${dayLabel(dayBefore(flow.period.from))}`, counts: flow.start, sign: "", strong: true },
    { label: "+ Added in existing projects", counts: flow.added, sign: "+" },
    { label: "− Fixed in existing projects", counts: flow.fixed, sign: "−" },
    ...(flow.newlyVisible && total(flow.newlyVisible) > 0
      ? [{ label: "+ Newly visible: source packages checked", counts: flow.newlyVisible, sign: "+" as const }]
      : []),
    ...(flow.notChecked && total(flow.notChecked) > 0
      ? [{ label: "− Out of sight: source not checked", counts: flow.notChecked, sign: "−" as const }]
      : []),
    { label: `+ Came with ${plural(newCount, "new project")}`, counts: flow.newProjects, sign: "+" },
    { label: `− Left with ${plural(removedCount, "removed project")}`, counts: flow.removedProjects, sign: "−" },
    { label: `Open at the end of ${dayLabel(flow.period.to)}`, counts: flow.end, sign: "", strong: true },
  ];
  return (
    <TableWrap>
      <Table>
        <thead>
          <tr>
            <Th>{" "}</Th>
            {SEV.map((s) => (
              <Th key={s.key} align="right">
                {s.label}
              </Th>
            ))}
            <Th align="right">Total</Th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <Tr key={r.label}>
              <Td className={r.strong ? "font-semibold" : "text-text-muted"}>{r.label}</Td>
              {[...SEV.map((s) => r.counts[s.key]), total(r.counts)].map((v, i) => (
                <Td key={i} align="right" className={`nums ${r.strong ? "font-semibold" : ""}`}>
                  {r.sign && v !== 0 ? `${r.sign}${formatNumber(v)}` : formatNumber(v)}
                </Td>
              ))}
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}

const sourceOff = (f: ReportPeriodFlow) => f.hasData && (f.sourceNotChecked ?? 0) > 0;

/** The "source not checked" mark: hollow, so it never reads as a fifth severity. */
const diamond = (cx: number, cy: number, r = 3.5) => `M${cx} ${cy - r}L${cx + r} ${cy}L${cx} ${cy + r}L${cx - r} ${cy}Z`;

function Legend({ marked }: { marked: boolean }) {
  return (
    <div className="flex flex-wrap gap-3 text-xs text-text-muted">
      {SEV.map((s) => (
        <span key={s.key} className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: s.fill }} />
          {s.label}
        </span>
      ))}
      {marked ? (
        <span className="inline-flex items-center gap-1.5">
          <svg aria-hidden="true" width={10} height={10}>
            <path d={diamond(5, 5)} fill="none" stroke="var(--text-muted)" strokeWidth={1.2} />
          </svg>
          Source not checked in some projects
        </span>
      ) : null}
    </div>
  );
}

/** A round axis maximum at or above `v`. */
function niceMax(v: number): number {
  if (v <= 0) return 10;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const m = [1, 2, 2.5, 5, 10].find((x) => x * p >= v) ?? 10;
  return m * p;
}

/**
 * Four narrow bars per period, one per severity, on one scale per chart. Added and fixed share
 * their scale (`shared="flow"`) so the two can be compared by eye.
 */
function SeverityBars({
  title,
  caption,
  periods,
  pick,
  shared,
  marked = false,
}: {
  title: string;
  caption: string;
  periods: ReportPeriodFlow[];
  pick: (f: ReportPeriodFlow) => SeverityFour;
  shared?: "flow";
  /** Marks the periods in which some projects' source was not checked. */
  marked?: boolean;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const peak = (sel: (f: ReportPeriodFlow) => SeverityFour) =>
    Math.max(0, ...periods.flatMap((f) => (f.hasData ? SEV.map((s) => sel(f)[s.key]) : [0])));
  const max = niceMax(shared === "flow" ? Math.max(peak((f) => f.added), peak((f) => f.fixed)) : peak(pick));

  const W = 300;
  const H = 170;
  const L = 36;
  const R = 6;
  const T = 10;
  const B = 22;
  const slot = (W - L - R) / Math.max(1, periods.length);
  const bw = Math.max(2, Math.min(10, slot * 0.17));
  const gap = Math.min(2, bw / 3);
  const y = (v: number) => T + (1 - v / max) * (H - T - B);
  const hovered = hover === null ? null : periods[hover];

  return (
    <figure className="relative min-w-0">
      <figcaption>
        <p className="text-sm font-semibold text-text-base">{title}</p>
        <p className="text-xs text-text-muted">{caption}</p>
      </figcaption>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="mt-1 block h-auto w-full overflow-visible"
        role="img"
        aria-label={`${title} per period: ${periods
          .map((f) => `${periodLabel(f.period)} ${f.hasData ? total(pick(f)) : "no data"}`)
          .join("; ")}`}
      >
        {[0, max / 2, max].map((t) => (
          <g key={t}>
            <line x1={L} x2={W - R} y1={y(t)} y2={y(t)} stroke="var(--border)" strokeWidth={1} />
            <text x={L - 5} y={y(t) + 3} textAnchor="end" fontSize={10} fill="var(--text-faint)">
              {formatNumber(t)}
            </text>
          </g>
        ))}
        {periods.map((f, i) => {
          const cx = L + slot * (i + 0.5);
          const counts = pick(f);
          const groupW = 4 * bw + 3 * gap;
          return (
            <g key={f.period.from} onPointerEnter={() => setHover(i)} onPointerLeave={() => setHover(null)}>
              <rect x={cx - slot / 2} y={0} width={slot} height={H} fill={hover === i ? "var(--bg-subtle)" : "transparent"} />
              {f.hasData ? (
                SEV.map((s, k) => {
                  const v = counts[s.key];
                  const h = Math.max(0, y(0) - y(v));
                  return (
                    <rect
                      key={s.key}
                      x={cx - groupW / 2 + k * (bw + gap)}
                      y={y(v)}
                      width={bw}
                      height={h}
                      rx={Math.min(1.5, bw / 3)}
                      fill={s.fill}
                    />
                  );
                })
              ) : (
                <text x={cx} y={y(0) - 4} textAnchor="middle" fontSize={9} fill="var(--text-faint)">
                  no data
                </text>
              )}
              <text x={cx} y={H - 6} textAnchor="middle" fontSize={10} fill="var(--text-faint)">
                {axisLabel(f.period)}
              </text>
              {marked && sourceOff(f) ? (
                <path d={diamond(cx, H + 1)} fill="none" stroke="var(--text-muted)" strokeWidth={1.2} />
              ) : null}
            </g>
          );
        })}
      </svg>
      {hovered ? (
        <div className="pointer-events-none absolute right-0 top-0 z-10 rounded-md bg-text-base px-2.5 py-1.5 text-[11px] leading-snug text-bg shadow">
          <p className="font-semibold">{periodLabel(hovered.period)}</p>
          {hovered.hasData ? (
            <>
              {SEV.map((s) => (
                <p key={s.key} className="nums">
                  {s.label}: {formatNumber(pick(hovered)[s.key])}
                </p>
              ))}
              <p className="nums">Total: {formatNumber(total(pick(hovered)))}</p>
              {marked && sourceOff(hovered) ? <p>Source not checked: {plural(hovered.sourceNotChecked, "project")}</p> : null}
            </>
          ) : (
            <p>No data</p>
          )}
        </div>
      ) : null}
    </figure>
  );
}

function FixTable({ title, rows, empty }: { title: string; rows: ReportSquadFixes[]; empty: string }) {
  return (
    <div className="min-w-0">
      <p className="mb-1 text-sm font-semibold text-text-base">{title}</p>
      {rows.length === 0 ? (
        <p className="text-xs text-text-muted">{empty}</p>
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th width="2.5rem">#</Th>
                <Th>Squad</Th>
                <Th align="right">Fixed</Th>
                <Th align="right">Of Open</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <Tr key={r.name}>
                  <Td className="text-text-faint">{i + 1}</Td>
                  <Td className="font-medium">{r.name}</Td>
                  <Td align="right" className="nums font-semibold">{formatNumber(r.fixed)}</Td>
                  <Td align="right" className="nums">
                    {r.openAtStart > 0 ? `${Math.round((100 * r.fixed) / r.openAtStart)} %` : "–"}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

function ProjectLink({ project }: { project: ProjectRow & { name: string } }) {
  return (
    <Link to={projectHref(project)} className="font-medium text-accent hover:underline">
      {project.name}
    </Link>
  );
}

function num(n: number): ReactNode {
  return n === 0 ? <span className="text-text-faint">0</span> : formatNumber(n);
}

function plural(n: number, word: string): string {
  return `${formatNumber(n)} ${word}${n === 1 ? "" : "s"}`;
}

/** A `YYYY-MM-DD` day as "30 Sept 2026", the same in every viewer's time zone. */
function dayLabel(day: string): string {
  return fullDayFmt.format(utcDate(day));
}

function dayBefore(day: string): string {
  const d = utcDate(day);
  d.setUTCDate(d.getUTCDate() - 1);
  return d.toISOString().slice(0, 10);
}

function projectsAtBothEnds(report: ManagementReport): number {
  return Math.max(0, report.period.projectsAtEnd - report.newProjects.length);
}

/**
 * The new or removed projects of the period, as a searchable table in a popup. Screen only:
 * the generated PDF report deliberately leaves these names out.
 */
function ProjectListModal({
  kind,
  report,
  periodLabel,
  onClose,
}: {
  kind: "new" | "removed";
  report: ManagementReport;
  periodLabel: string;
  onClose: () => void;
}) {
  const [search, setSearch] = useState("");
  const rows = kind === "new" ? report.newProjects : report.removedProjects;
  const needle = search.trim().toLowerCase();
  const shown = rows.filter(
    (r) =>
      needle === "" ||
      r.name.toLowerCase().includes(needle) ||
      r.squads.some((x) => x.toLowerCase().includes(needle)) ||
      (r.tribes ?? []).some((x) => x.toLowerCase().includes(needle)) ||
      (r.createdBy ?? "").toLowerCase().includes(needle),
  );
  return (
    <Modal
      open
      wide
      onClose={onClose}
      title={`${kind === "new" ? "New" : "Removed"} projects · ${periodLabel}`}
      footer={<Button onClick={onClose}>Close</Button>}
    >
      <div className="flex flex-col gap-3">
        <p className="text-xs text-text-muted">
          {kind === "new"
            ? "Projects first scanned in this period."
            : "Projects that were present at the start of the period and gone by its end."}{" "}
          <strong className="font-medium text-text-base">Not included in the generated report.</strong>
        </p>
        <div className="flex items-center gap-3">
          <div className="flex-1">
            <TextInput value={search} onChange={setSearch} placeholder="Search by name, squad, tribe or creator…" ariaLabel="Search projects" />
          </div>
          <span className="nums text-xs text-text-muted">
            {needle ? `${formatNumber(shown.length)} of ` : ""}
            {formatNumber(rows.length)}
          </span>
        </div>
        <div className="max-h-[55vh] overflow-y-auto rounded-md border border-border-base">
          {shown.length === 0 ? (
            <EmptyState title="No projects match" hint="Try a shorter search." />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Project</Th>
                  <Th>Squad</Th>
                  <Th>Tribe</Th>
                  <Th>Created</Th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <Tr key={r.instanceId}>
                    <Td>
                      {r.exists === false ? (
                        <span title="Deleted from the platform">{r.name}</span>
                      ) : (
                        <Link to={projectHref(r)} className="font-medium text-accent hover:underline">
                          {r.name}
                        </Link>
                      )}
                    </Td>
                    <Td className="text-text-muted"><TeamNames names={r.squads} kind="squad" /></Td>
                    <Td className="text-text-muted"><TeamNames names={r.tribes ?? []} kind="tribe" /></Td>
                    <Td className="text-text-muted">
                      {r.exists === false ? (
                        "Deleted"
                      ) : (
                        <>
                          {formatDayMonthYear(r.createdAt ?? null)}
                          {r.createdBy ? <span className="block text-[11px] text-text-faint">by {r.createdBy}</span> : null}
                        </>
                      )}
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </div>
      </div>
    </Modal>
  );
}
