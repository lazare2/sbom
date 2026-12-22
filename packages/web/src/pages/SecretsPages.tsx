import { ScanDate } from "../components/ScanDate.tsx";
import { useAuth } from "../auth/AuthProvider.tsx";
import { useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";
import {
  SECRET_HIDDEN_LABELS,
  SECRET_STATUS_LABELS,
  type SecretFindingBranch,
  type SecretFindingRow,
  type SecretHiddenBy,
  type SecretFindingStatus,
  type SecretFindingsQuery,
  type SecretProjectRow,
  type SecretRepositoryRow,
  type SecretScanState,
} from "@sbom/shared";
import { ExportTableButton, exportDate, exportList, fetchAllPages } from "../components/ExportTable.tsx";
import { StatTile } from "../components/StatTile.tsx";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Modal,
  PageNumbers,
  Pagination,
  Select,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../components/ui.tsx";
import { formatDateTime, formatDayMonthYear, formatNumber, formatDayMonthYearTime } from "../lib/format.ts";
import { useDecideSecret, useScanSecrets } from "../lib/mutations.ts";
import {
  useSecretFinding,
  useSecretFindings,
  useSecretProject,
  useSecretProjects,
  useEnvironments,
  useSecretRepositories,
  useSecretsOverview,
} from "../lib/queries.ts";
import { readNumber, readString, useUrlState } from "../lib/useUrlState.ts";

/*
  The Secrets area: what gitleaks found in the GitLab repositories linked to projects. Pages show
  no title of their own (the menu names them); each has a hidden heading for screen readers.
  The secret itself is never shown or stored: a masked hint only.
*/

const STATUS_TONE: Record<SecretFindingStatus, "danger" | "ok" | "neutral"> = {
  open: "danger",
  revoked: "ok",
  false_positive: "neutral",
  test_data: "neutral",
};

function HiddenTitle({ children }: { children: string }) {
  return <h1 className="sr-only">{children}</h1>;
}

function StatusBadge({ status }: { status: SecretFindingStatus }) {
  return <Badge tone={STATUS_TONE[status]}>{SECRET_STATUS_LABELS[status]}</Badge>;
}

export function WhereBadge({ inCurrent }: { inCurrent: boolean | null }) {
  if (inCurrent === null) return <span className="text-text-faint"> - </span>;
  return inCurrent ? (
    <Badge tone="danger" title="Still in the current code of the default branch">
      Current code
    </Badge>
  ) : (
    <Badge tone="info" title="Deleted since, but still in the history: rotate it">
      History only
    </Badge>
  );
}

export function KindBadge({ kind }: { kind: "known" | "generic" }) {
  return kind === "known" ? (
    <Badge tone="warn" title="A token format gitleaks knows, such as a GitLab or AWS key">
      Known format
    </Badge>
  ) : (
    <Badge title="A value that looks like a key; more often a false positive">Generic match</Badge>
  );
}

export function AllowedBadge({ how }: { how: "comment" | "ignore_file" | null }) {
  return how === "ignore_file" ? (
    <Badge tone="accent" title="Listed in the repository's .gitleaksignore. Reported anyway: the platform does not use that file.">
      In .gitleaksignore
    </Badge>
  ) : (
    <Badge tone="accent" title="The line carries gitleaks:allow. Reported anyway.">
      Allowed in code
    </Badge>
  );
}

function HiddenBadge({ by }: { by: SecretHiddenBy }) {
  return (
    <Badge tone="neutral" title="Hidden by the detection rules in Administration › Secret Scanning. Not counted anywhere.">
      Hidden: {SECRET_HIDDEN_LABELS[by].toLowerCase()}
    </Badge>
  );
}

const SCAN_STATE: Record<SecretScanState, { label: string; tone: "ok" | "neutral" | "danger" | "warn" | "info" }> = {
  ok: { label: "Scanned", tone: "ok" },
  waiting: { label: "Waiting for first scan", tone: "neutral" },
  running: { label: "Scanning…", tone: "info" },
  failed: { label: "Failed", tone: "danger" },
  too_large: { label: "Too large", tone: "warn" },
};

function ScanStateBadge({ state, problem }: { state: SecretScanState; problem: string | null }) {
  const s = SCAN_STATE[state];
  return (
    <Badge tone={s.tone} {...(problem ? { title: problem } : {})}>
      {s.label}
    </Badge>
  );
}

/**
 * The last scan: its date and time, and under them what went wrong, if anything. A failed or
 * skipped scan is never shown as a clean one.
 */
function LastScan({ at, state, problem }: { at: string | null; state: SecretScanState; problem: string | null }) {
  return (
    <span className="inline-block align-middle">
      {at ? <ScanDate iso={at} /> : state === "ok" ? <span className="text-text-faint">never</span> : null}
      {state !== "ok" ? (
        <span className="block">
          <ScanStateBadge state={state} problem={problem} />
        </span>
      ) : null}
    </span>
  );
}

/** "Scan now" for one repository or a project's repositories; administrators only. */
function ScanButton({ target, running = false }: { target: { repositoryId: string } | { projectId: string }; running?: boolean }) {
  const scan = useScanSecrets();
  const [asked, setAsked] = useState(false);
  return (
    // The span keeps the click from also opening the table row.
    <span className="inline-flex flex-col items-start gap-0.5" onClick={(e) => e.stopPropagation()}>
      <Button
        size="sm"
        disabled={running || asked || scan.isPending}
        onClick={() => {
          setAsked(true);
          scan.mutate(target, { onError: () => setAsked(false) });
        }}
      >
        {running ? "Scanning…" : asked ? "In the queue" : "Scan now"}
      </Button>
      {scan.error ? <span className="text-[11px] text-danger">{scan.error instanceof Error ? scan.error.message : "Could not start"}</span> : null}
    </span>
  );
}

/** The environments a finding's branches belong to, each once. */
function environmentsOf(branches: SecretFindingBranch[]): string[] {
  return [...new Set(branches.flatMap((b) => b.environments))];
}

/** Where a finding is on one branch, in words. */
function branchWhere(b: SecretFindingBranch): string {
  if (b.stale) return "no longer scanned";
  return b.inCurrent ? "current code" : b.inCurrent === false ? "history only" : "not checked yet";
}

/** Hover text for the Branch column: each branch with its environments and where it is. */
function branchesTitle(branches: SecretFindingBranch[]): string | undefined {
  if (branches.length === 0) return undefined;
  return branches.map((b) => `${b.name} (${b.environments.join(", ") || "no environment"}): ${branchWhere(b)}`).join("\n");
}

/** "src/config/" in grey and "client.ts" in bold, for the file column. */
export function FilePath({ file }: { file: string }) {
  const cut = file.lastIndexOf("/");
  return (
    <span className="font-mono text-xs" title={file}>
      {cut >= 0 ? <span className="text-text-muted">{file.slice(0, cut + 1)}</span> : null}
      <span className="font-semibold text-text-base">{file.slice(cut + 1)}</span>
    </span>
  );
}

function ignoreNote(files: string[]): string {
  return files.length > 0 ? `Has its own ${files.join(" and ")}: not used.` : "";
}

export function shortSha(sha: string | null): string {
  return sha ? sha.slice(0, 7) : " - ";
}

function projectNames(projects: { name: string }[]): string {
  return projects.length === 0 ? "No project" : projects.map((p) => p.name).join(", ");
}

// ---- Overview and My Teams' Secrets -------------------------------------------------------------

export function SecretsOverviewPage({ mine = false }: { mine?: boolean }) {
  const overview = useSecretsOverview(mine);
  const o = overview.data;
  return (
    <div className="flex flex-col gap-5">
      <HiddenTitle>{mine ? "My Teams' Secrets" : "Secrets Overview"}</HiddenTitle>
      {overview.isLoading ? (
        <LoadingBlock />
      ) : overview.error ? (
        <ErrorBanner error={overview.error} onRetry={() => void overview.refetch()} />
      ) : o ? (
        <>
          {mine ? <p className="text-sm text-text-muted">The projects of your squads and tribes.</p> : null}
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
            <StatTile
              label="Open findings"
              value={o.totals.open}
              tone={o.totals.open > 0 ? "danger" : "ok"}
              {...(o.totals.hidden > 0 ? { hint: `${formatNumber(o.totals.hidden)} more hidden by detection rules` } : {})}
              to={`/secrets/findings${mine ? "?mine=1" : ""}`}
            />
            <StatTile
              label="In current code"
              value={o.totals.inCurrent}
              hint="Still in the default branch"
              tone={o.totals.inCurrent > 0 ? "danger" : undefined}
              to={`/secrets/findings?where=current${mine ? "&mine=1" : ""}`}
            />
            <StatTile label="Known token formats" value={o.totals.known} hint={`${formatNumber(o.totals.generic)} generic matches`} to={`/secrets/findings?kind=known${mine ? "&mine=1" : ""}`} />
            <StatTile label="Projects affected" value={o.totals.projects} hint={`${formatNumber(o.totals.repositories)} repositories`} to="/secrets/projects" />
            <StatTile
              label="Allowed in code"
              value={o.totals.allowed}
              hint="gitleaks:allow or .gitleaksignore"
              tone={o.totals.allowed > 0 ? "warn" : undefined}
              to={`/secrets/findings?allowed=yes${mine ? "&mine=1" : ""}`}
            />
          </div>
          <div className="grid gap-5 lg:grid-cols-2">
            <NewAndClosedCard months={o.months} last30={o.last30} />
            <CoverageCard coverage={o.coverage} lastScanAt={o.lastScanAt} />
          </div>
          <ProjectsCard mine={mine} pageSize={10} title="Projects" />
        </>
      ) : null}
    </div>
  );
}

function NewAndClosedCard({ months, last30 }: { months: { month: string; found: number; closed: number }[]; last30: { found: number; closed: number } }) {
  const max = Math.max(1, ...months.flatMap((m) => [m.found, m.closed]));
  const name = (m: string) => new Date(`${m}-01T00:00:00`).toLocaleString("en-US", { month: "short" });
  return (
    <Card>
      <CardHeader
        title="New and Closed"
        subtitle="Findings first found each month, and findings marked Revoked, False positive or Test data."
      />
      <div className="px-4 py-3">
        <p className="text-sm text-text-muted">
          Last 30 days: <span className="nums font-semibold text-text-base">{formatNumber(last30.found)}</span> new,{" "}
          <span className="nums font-semibold text-text-base">{formatNumber(last30.closed)}</span> closed
        </p>
        <div className="mt-3 flex h-36 items-end gap-4" role="img" aria-label="New and closed findings per month">
          {months.map((m) => (
            <div key={m.month} className="flex flex-1 flex-col items-center gap-1">
              <div className="flex h-28 items-end gap-1">
                <div title={`${m.found} new`} className="w-4 rounded-t bg-warn" style={{ height: `${Math.round((m.found / max) * 104) + 2}px` }} />
                <div title={`${m.closed} closed`} className="w-4 rounded-t bg-accent" style={{ height: `${Math.round((m.closed / max) * 104) + 2}px` }} />
              </div>
              <span className="text-[11px] text-text-muted">{name(m.month)}</span>
            </div>
          ))}
        </div>
        <div className="mt-2 flex gap-4 text-xs text-text-muted">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2.5 rounded-sm bg-warn" /> New
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2.5 rounded-sm bg-accent" /> Closed
          </span>
        </div>
      </div>
    </Card>
  );
}

function CoverageCard({
  coverage,
  lastScanAt,
}: {
  coverage: { inScope: number; scanned: number; waiting: number; failed: number; tooLarge: number };
  lastScanAt: string | null;
}) {
  const rows: { label: string; value: number; tone?: "danger" | "warn"; to?: string }[] = [
    { label: "Scanned", value: coverage.scanned },
    { label: "Waiting for first scan", value: coverage.waiting },
    { label: "Failed", value: coverage.failed, tone: "danger", to: "/secrets/projects" },
    { label: "Too large", value: coverage.tooLarge, tone: "warn", to: "/secrets/projects" },
  ];
  return (
    <Card>
      <CardHeader title="Scan Coverage" subtitle="Repositories in scope and how their last scan went. Not scanned is never counted as clean." />
      <div className="px-4 py-3">
        <p className="text-sm text-text-muted">
          <span className="nums text-2xl font-semibold text-text-base">{formatNumber(coverage.inScope)}</span> repositories in scope
          {lastScanAt ? <span className="ml-2">· last scan {formatDayMonthYearTime(lastScanAt)}</span> : null}
        </p>
        <ul className="mt-3 divide-y divide-border-base text-sm">
          {rows.map((r) => (
            <li key={r.label} className="flex items-center justify-between py-1.5">
              <span className="text-text-muted">{r.label}</span>
              <span className={`nums font-medium ${r.value > 0 && r.tone === "danger" ? "text-danger" : r.value > 0 && r.tone === "warn" ? "text-warn" : "text-text-base"}`}>
                {r.to && r.value > 0 ? (
                  <Link to={r.to} className="hover:underline">
                    {formatNumber(r.value)}
                  </Link>
                ) : (
                  formatNumber(r.value)
                )}
              </span>
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

// ---- Projects ------------------------------------------------------------------------------------

function ProjectsCard({ mine, pageSize, title, search = false }: { mine: boolean; pageSize: number; title: string; search?: boolean }) {
  const { isAdmin } = useAuth();
  const [page, setPage] = useState(1);
  const [q, setQ] = useState("");
  const navigate = useNavigate();
  const query = { page, pageSize, ...(mine ? { mine: "1" as const } : {}), ...(q.trim() ? { q: q.trim() } : {}) };
  const projects = useSecretProjects(query);
  const data = projects.data;
  const open = (p: SecretProjectRow) => navigate(`/secrets/projects/${p.id}`);
  return (
    <Card>
      <CardHeader
        title={title}
        subtitle="Projects with scanned repositories, most open findings in the current code first. Click a project for its findings."
        actions={
          <>
            {search ? (
              <div className="w-56">
                <TextInput
                  value={q}
                  onChange={(v) => {
                    setQ(v);
                    setPage(1);
                  }}
                  placeholder="Find a project…"
                  ariaLabel="Find a project"
                />
              </div>
            ) : null}
            <ExportTableButton
              title="Secrets by project"
              filename="secrets-projects"
              fetchRows={(progress) => fetchAllPages<SecretProjectRow>("/secrets/projects", { ...(mine ? { mine: "1" } : {}), ...(q.trim() ? { q: q.trim() } : {}) }, progress)}
              columns={[
                { header: "Project", value: (p) => p.name, width: 32 },
                { header: "Squad", value: (p) => exportList(p.squads), width: 20 },
                { header: "Tribe", value: (p) => exportList(p.tribes), width: 20 },
                { header: "Repositories", value: (p) => exportList(p.repositories.map((r) => r.webUrl)), width: 50 },
                { header: "Open", value: (p) => p.open, width: 8 },
                { header: "In Current Code", value: (p) => p.inCurrent, width: 10 },
                { header: "Known Format", value: (p) => p.known, width: 10 },
                { header: "Generic", value: (p) => p.generic, width: 10 },
                { header: "Allowed in Code", value: (p) => p.allowed, width: 10 },
                { header: "Closed", value: (p) => p.closed, width: 8 },
                { header: "Last Scan", value: (p) => exportDate(p.lastScanAt), width: 16 },
                { header: "Scan Problem", value: (p) => (p.scanState === "ok" ? "" : SCAN_STATE[p.scanState].label), width: 16 },
              ]}
            />
          </>
        }
      />
      {projects.isLoading ? (
        <LoadingBlock />
      ) : projects.error ? (
        <ErrorBanner error={projects.error} onRetry={() => void projects.refetch()} />
      ) : !data || data.items.length === 0 ? (
        <EmptyState
          title={q ? "No project matches" : "No project with a scanned repository yet"}
          hint={q ? undefined : "Link GitLab repositories to projects in Admin > Integrations > GitLab; they are scanned on the next round."}
        />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th fit align="right">
                  #
                </Th>
                <Th wide>Project</Th>
                <Th>Squad</Th>
                <Th>Tribe</Th>
                <Th align="right">Open</Th>
                <Th align="right">In Current Code</Th>
                <Th align="right">Known Format</Th>
                <Th align="right">Generic</Th>
                <Th align="right">Allowed in Code</Th>
                <Th align="right">Closed</Th>
                <Th>Last Scan</Th>
                {isAdmin ? <Th /> : null}
              </tr>
            </thead>
            <tbody>
              {data.items.map((p, i) => (
                <Tr key={p.id} onClick={() => open(p)} title="Open this project's findings">
                  <Td align="right" className="nums text-text-muted">
                    {(page - 1) * pageSize + i + 1}
                  </Td>
                  <Td>
                    <Link to={`/secrets/projects/${p.id}`} className="font-medium text-accent hover:underline" onClick={(e) => e.stopPropagation()}>
                      {p.name}
                    </Link>
                    {p.repositories[0] ? (
                      <span data-no-fit="" className="block truncate text-[11px] leading-[13px] text-text-faint" title={p.repositories.map((r) => r.webUrl).join("\n")}>
                        {p.repositories[0].path}
                        {p.repositories.length > 1 ? ` +${p.repositories.length - 1}` : ""}
                      </span>
                    ) : null}
                  </Td>
                  <Td title={p.squads.join(", ") || undefined}>
                    {p.squads.length > 0 ? p.squads.join(", ") : <span className="text-text-faint">Not set</span>}
                  </Td>
                  <Td title={p.tribes.join(", ") || undefined}>
                    {p.tribes.length > 0 ? p.tribes.join(", ") : <span className="text-text-faint">Not set</span>}
                  </Td>
                  <Td align="right" className={`nums ${p.open > 0 ? "font-semibold text-danger" : ""}`}>
                    {formatNumber(p.open)}
                  </Td>
                  <Td align="right" className="nums">
                    {formatNumber(p.inCurrent)}
                  </Td>
                  <Td align="right" className="nums">
                    {formatNumber(p.known)}
                  </Td>
                  <Td align="right" className="nums">
                    {formatNumber(p.generic)}
                  </Td>
                  <Td align="right" className={`nums ${p.allowed > 0 ? "text-warn" : ""}`}>
                    {formatNumber(p.allowed)}
                  </Td>
                  <Td align="right" className="nums text-text-muted">
                    {formatNumber(p.closed)}
                  </Td>
                  <Td>
                    <LastScan at={p.lastScanAt} state={p.scanState} problem={p.scanProblem} />
                  </Td>
                  {isAdmin ? (
                    <Td>
                      <ScanButton target={{ projectId: p.id }} running={p.scanState === "running"} />
                    </Td>
                  ) : null}
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
      {data ? <PageNumbers page={page} pageSize={pageSize} total={data.total} onPageChange={setPage} label="Projects pages" /> : null}
    </Card>
  );
}

export function SecretsProjectsPage() {
  return (
    <div className="flex flex-col gap-5">
      <HiddenTitle>Secrets by Project</HiddenTitle>
      <ProjectsCard mine={false} pageSize={25} title="Projects" search />
      <UnlinkedRepositoriesCard />
    </div>
  );
}

export function SecretsProjectPage() {
  const { id = "" } = useParams();
  const project = useSecretProject(id);
  const scan = useScanSecrets();
  const p = project.data;
  return (
    <div className="flex flex-col gap-5">
      {project.isLoading ? (
        <LoadingBlock />
      ) : project.error ? (
        <ErrorBanner error={project.error} onRetry={() => void project.refetch()} />
      ) : p ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <Link to="/secrets/projects" className="text-xs text-accent hover:underline">
                ← Projects
              </Link>
              <h1 className="text-xl font-semibold tracking-tight text-text-base">{p.project.name}</h1>
            </div>
            <div className="flex items-center gap-2">
              {scan.data ? <span className="text-xs text-text-muted">{scan.data.queued} in the queue</span> : null}
              {p.canScan ? (
                <Button variant="primary" disabled={scan.isPending || p.repositories.length === 0} onClick={() => scan.mutate({ projectId: p.project.id })}>
                  {scan.isPending ? "Starting…" : "Scan now"}
                </Button>
              ) : null}
            </div>
          </div>
          {scan.error ? <ErrorBanner error={scan.error} /> : null}
          <RepositoryCards rows={p.repositories} canScan={p.canScan} />
          <FindingsCard fixed={{ project: p.project.id }} title="Findings" />
        </>
      ) : null}
    </div>
  );
}

// ---- Repositories --------------------------------------------------------------------------------

/**
 * A project's repositories as cards, so a long path is shown in full: where it is, its findings,
 * its last scan and what went wrong.
 */
function RepositoryCards({ rows, canScan }: { rows: SecretRepositoryRow[]; canScan: boolean }) {
  return (
    <Card>
      <CardHeader title="Repositories and Last Scans" subtitle="Each repository's last scan. A failed or skipped repository is never counted as clean." />
      {rows.length === 0 ? (
        <EmptyState title="No repository" hint="Link GitLab repositories to projects in Admin > Integrations > GitLab." />
      ) : (
        <div className="grid gap-3 p-4 md:grid-cols-2 xl:grid-cols-3">
          {rows.map((r) => (
            <div key={r.id} className="flex flex-col gap-2 rounded-md border border-border-base p-3">
              <div>
                <a href={r.webUrl} target="_blank" rel="noreferrer" className="break-all text-sm font-medium text-accent hover:underline">
                  {r.path}
                </a>
                <span className="block text-[11px] text-text-faint">
                  {r.serverName}
                  {r.defaultBranch ? ` · default branch ${r.defaultBranch}` : ""}
                </span>
                {r.branches.length > 0 ? (
                  <span className="mt-0.5 block text-[11px] text-text-muted">
                    Branches scanned: <span className="font-mono">{r.branches.map((b) => b.name).join(", ")}</span>
                  </span>
                ) : null}
              </div>
              <dl className="grid grid-cols-3 gap-2 text-xs">
                <div>
                  <dt className="text-[11px] uppercase tracking-wide text-text-faint">Open</dt>
                  <dd className={`nums text-sm ${r.open > 0 ? "font-semibold text-danger" : ""}`}>
                    {r.lastScanAt || r.open > 0 ? (
                      <Link to={`/secrets/findings?repository=${r.id}`} className="hover:underline">
                        {formatNumber(r.open)}
                      </Link>
                    ) : (
                      " - "
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="text-[11px] uppercase tracking-wide text-text-faint">Closed</dt>
                  <dd className="nums text-sm text-text-muted">{r.lastScanAt || r.closed > 0 ? formatNumber(r.closed) : " - "}</dd>
                </div>
                <div>
                  <dt className="text-[11px] uppercase tracking-wide text-text-faint">Last Scan</dt>
                  <dd className="text-sm">
                    <LastScan at={r.lastScanAt} state={r.scanState} problem={r.scanProblem} />
                  </dd>
                </div>
              </dl>
              {r.scanProblem ? <p className="text-xs text-text-muted">{r.scanProblem}</p> : null}
              {r.ignoreFiles.length > 0 ? <p className="text-xs text-warn">{ignoreNote(r.ignoreFiles)}</p> : null}
              {canScan ? (
                <div>
                  <ScanButton target={{ repositoryId: r.id }} running={r.scanState === "running"} />
                </div>
              ) : null}
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

/**
 * Repositories linked to no project, shown while every repository of the GitLab servers is in
 * scope: their findings belong to no project, so this is the one place they are listed.
 */
function UnlinkedRepositoriesCard() {
  const { isAdmin } = useAuth();
  const [page, setPage] = useState(1);
  const [q, setQ] = useState("");
  const pageSize = 25;
  const repos = useSecretRepositories({ page, pageSize, unlinked: "1", ...(q.trim() ? { q: q.trim() } : {}) });
  const data = repos.data;
  if (repos.error) return <ErrorBanner error={repos.error} onRetry={() => void repos.refetch()} />;
  if (!data || !data.scopeAll) return null;
  return (
    <Card>
      <CardHeader
        title="Repositories Without a Project"
        subtitle="More than linked repositories are scanned (Admin > Security > Secret Scanning). These are linked to no project; link them in Admin > Integrations > GitLab."
        actions={
          <div className="w-56">
            <TextInput
              value={q}
              onChange={(v) => {
                setQ(v);
                setPage(1);
              }}
              placeholder="Find a repository…"
              ariaLabel="Find a repository without a project"
            />
          </div>
        }
      />
      {data.items.length === 0 ? (
        <EmptyState title={q ? "No repository matches" : "Every repository is linked to a project"} />
      ) : (
        <TableWrap>
          <Table rowPopup={false}>
            <thead>
              <tr>
                <Th wide>Repository</Th>
                <Th align="right">Open</Th>
                <Th align="right">Closed</Th>
                <Th>Last Scan</Th>
                <Th wide>Problem</Th>
                {isAdmin ? <Th /> : null}
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <Tr key={r.id}>
                  <Td>
                    <a href={r.webUrl} target="_blank" rel="noreferrer" className="font-medium text-accent hover:underline" title={r.webUrl}>
                      {r.path}
                    </a>
                    <span data-no-fit="" className="block text-[11px] leading-[13px] text-text-faint">
                      {r.serverName}
                      {r.defaultBranch ? ` · ${r.defaultBranch}` : ""}
                    </span>
                  </Td>
                  <Td align="right" className={`nums ${r.open > 0 ? "font-semibold text-danger" : ""}`}>
                    {r.lastScanAt || r.open > 0 ? (
                      <Link to={`/secrets/findings?repository=${r.id}`} className="hover:underline">
                        {formatNumber(r.open)}
                      </Link>
                    ) : (
                      " - "
                    )}
                  </Td>
                  <Td align="right" className="nums text-text-muted">
                    {r.lastScanAt || r.closed > 0 ? formatNumber(r.closed) : " - "}
                  </Td>
                  <Td>
                    <LastScan at={r.lastScanAt} state={r.scanState} problem={r.scanProblem} />
                  </Td>
                  <Td title={[r.scanProblem, ignoreNote(r.ignoreFiles)].filter(Boolean).join(" ") || undefined} className="text-xs text-text-muted">
                    {r.scanProblem ?? ""}
                    {r.ignoreFiles.length > 0 ? <span className="block text-warn">{ignoreNote(r.ignoreFiles)}</span> : null}
                  </Td>
                  {isAdmin ? (
                    <Td>
                      <ScanButton target={{ repositoryId: r.id }} running={r.scanState === "running"} />
                    </Td>
                  ) : null}
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
      <Pagination page={page} pageSize={pageSize} total={data.total} totalPages={data.totalPages} onPageChange={setPage} isFetching={repos.isFetching} />
    </Card>
  );
}

// ---- Findings ------------------------------------------------------------------------------------

type FindingFilters = {
  status: string;
  q: string;
  rule: string;
  kind: string;
  where: string;
  allowed: string;
  mine: string;
  repository: string;
  branch: string;
  environmentId: string;
  page: number;
};

const FILTER_DEFAULTS: FindingFilters = { status: "open", q: "", rule: "", kind: "", where: "", allowed: "", mine: "", repository: "", branch: "", environmentId: "", page: 1 };

const FILTER_SPEC = {
  defaults: FILTER_DEFAULTS,
  parse: (p: URLSearchParams): FindingFilters => ({
    status: readString(p, "status", "open"),
    q: readString(p, "q"),
    rule: readString(p, "rule"),
    kind: readString(p, "kind"),
    where: readString(p, "where"),
    allowed: readString(p, "allowed"),
    mine: readString(p, "mine"),
    repository: readString(p, "repository"),
    branch: readString(p, "branch"),
    environmentId: readString(p, "environmentId"),
    page: readNumber(p, "page", 1),
  }),
};

export function SecretsFindingsPage() {
  return (
    <div className="flex flex-col gap-5">
      <HiddenTitle>Secret Findings</HiddenTitle>
      <FindingsCard title="Findings" inUrl />
    </div>
  );
}

/** Findings with filters, export and the finding popup. In the address on the Findings page. */
function FindingsCard({ title, fixed, inUrl = false }: { title: string; fixed?: { project?: string }; inUrl?: boolean }) {
  const url = useUrlState(FILTER_SPEC);
  const [local, setLocal] = useState<FindingFilters>(FILTER_DEFAULTS);
  const f = inUrl ? url.state : local;
  const set = (patch: Partial<FindingFilters>) => {
    if (inUrl) url.setState(patch);
    else setLocal((was) => ({ ...was, ...patch, ...("page" in patch ? {} : { page: 1 }) }));
  };
  const [selected, setSelected] = useState<string | null>(null);
  const pageSize = 50;

  const params = useMemo(() => {
    const out: Partial<SecretFindingsQuery> = { status: f.status as SecretFindingsQuery["status"] };
    if (f.q.trim()) out.q = f.q.trim();
    if (f.rule) out.rule = f.rule;
    if (f.kind) out.kind = f.kind as "known" | "generic";
    if (f.where) out.where = f.where as "current" | "history";
    if (f.allowed) out.allowed = f.allowed as "yes" | "no";
    if (f.mine === "1") out.mine = "1";
    if (f.repository) out.repository = f.repository;
    if (f.branch) out.branch = f.branch;
    if (f.environmentId) out.environmentId = f.environmentId;
    if (fixed?.project) out.project = fixed.project;
    return out;
  }, [f.status, f.q, f.rule, f.kind, f.where, f.allowed, f.mine, f.repository, f.branch, f.environmentId, fixed?.project]);
  const environments = useEnvironments();

  const findings = useSecretFindings({ ...params, page: f.page, pageSize });
  const data = findings.data;
  const filtered = f.q || f.rule || f.kind || f.where || f.allowed || f.mine || f.repository || f.branch || f.environmentId || f.status !== "open";

  return (
    <Card>
      <CardHeader
        title={title}
        subtitle="Every secret gitleaks found, one row per secret, file and rule. The secret itself is never stored: a masked hint only."
        actions={
          <ExportTableButton
            title="Secret findings"
            filename="secrets-findings"
            label={data ? `Export ${formatNumber(data.total)} ${data.total === 1 ? "row" : "rows"}` : "Export"}
            fetchRows={(progress) => fetchAllPages<SecretFindingRow>("/secrets/findings", params, progress)}
            columns={[
              { header: "Rule", value: (r) => r.ruleId, width: 24 },
              { header: "Kind", value: (r) => (r.kind === "known" ? "Known format" : "Generic match"), width: 14 },
              { header: "State", value: (r) => SECRET_STATUS_LABELS[r.status], width: 14 },
              { header: "Projects", value: (r) => projectNames(r.projects), width: 28 },
              { header: "Repository", value: (r) => r.repository.webUrl, width: 44 },
              { header: "Branches", value: (r) => exportList(r.branches.map((b) => b.name)), width: 24 },
              { header: "Environments", value: (r) => exportList(environmentsOf(r.branches)), width: 24 },
              { header: "File Path", value: (r) => r.file, width: 44 },
              { header: "Line", value: (r) => r.startLine, width: 8 },
              { header: "Link to the Line in GitLab", value: (r) => r.lineUrl, width: 60 },
              { header: "Where", value: (r) => (r.inCurrent === null ? "" : r.inCurrent ? "Current code" : "History only"), width: 14 },
              { header: "Allowed in Code", value: (r) => (r.allowedHow === "ignore_file" ? ".gitleaksignore" : r.allowedInCode ? "gitleaks:allow" : "no"), width: 14 },
              { header: "Hidden by Rules", value: (r) => (r.hiddenBy ? SECRET_HIDDEN_LABELS[r.hiddenBy] : ""), width: 16 },
              { header: "Author", value: (r) => r.authorName ?? "", width: 22 },
              { header: "Author Email", value: (r) => r.authorEmail ?? "", width: 30 },
              { header: "Commit", value: (r) => r.commit ?? "", width: 42 },
              { header: "Commit Date", value: (r) => exportDate(r.committedAt), width: 16 },
              { header: "Masked Hint", value: (r) => r.hint, width: 22 },
            ]}
          />
        }
      />
      <div className="flex flex-wrap items-end gap-2 border-b border-border-base px-4 py-3">
        <div className="w-64">
          <TextInput value={f.q} onChange={(v) => set({ q: v })} placeholder="File, rule, repository, author…" ariaLabel="Search findings" />
        </div>
        <Select
          ariaLabel="State"
          value={f.status}
          onChange={(v) => set({ status: v })}
          options={[
            { value: "open", label: "Open" },
            { value: "closed", label: "Closed (any decision)" },
            { value: "all", label: "All states" },
            { value: "revoked", label: "Revoked" },
            { value: "false_positive", label: "False positive" },
            { value: "test_data", label: "Test data" },
            { value: "hidden", label: "Hidden by detection rules" },
          ]}
        />
        <Select
          ariaLabel="Where"
          value={f.where}
          onChange={(v) => set({ where: v })}
          options={[
            { value: "", label: "Current code and history" },
            { value: "current", label: "Current code" },
            { value: "history", label: "History only" },
          ]}
        />
        <Select
          ariaLabel="Kind"
          value={f.kind}
          onChange={(v) => set({ kind: v })}
          options={[
            { value: "", label: "Every kind" },
            { value: "known", label: "Known formats" },
            { value: "generic", label: "Generic matches" },
          ]}
        />
        <Select
          ariaLabel="Rule"
          value={f.rule}
          onChange={(v) => set({ rule: v })}
          options={[{ value: "", label: "Every rule" }, ...(data?.rules ?? []).map((r) => ({ value: r, label: r }))]}
        />
        <Select
          ariaLabel="Branch"
          value={f.branch}
          onChange={(v) => set({ branch: v })}
          options={[{ value: "", label: "Every branch" }, ...(data?.branches ?? []).map((b) => ({ value: b, label: b }))]}
        />
        <Select
          ariaLabel="Environment"
          value={f.environmentId}
          onChange={(v) => set({ environmentId: v })}
          options={[
            { value: "", label: "Every environment" },
            ...(environments.data?.environments ?? []).map((e) => ({ value: e.id, label: e.name })),
          ]}
        />
        <Select
          ariaLabel="Allowed in code"
          value={f.allowed}
          onChange={(v) => set({ allowed: v })}
          options={[
            { value: "", label: "Allowed or not" },
            { value: "yes", label: "Allowed in code" },
            { value: "no", label: "Not allowed in code" },
          ]}
        />
        {fixed?.project ? null : (
          <Select
            ariaLabel="Teams"
            value={f.mine}
            onChange={(v) => set({ mine: v })}
            options={[
              { value: "", label: "All projects I can see" },
              { value: "1", label: "My teams' projects" },
            ]}
          />
        )}
        {filtered ? (
          <Button size="sm" variant="ghost" onClick={() => (inUrl ? url.reset() : setLocal(FILTER_DEFAULTS))}>
            Clear filters
          </Button>
        ) : null}
      </div>
      {findings.isLoading ? (
        <LoadingBlock />
      ) : findings.error ? (
        <ErrorBanner error={findings.error} onRetry={() => void findings.refetch()} />
      ) : !data || data.items.length === 0 ? (
        <EmptyState title={filtered ? "No finding matches these filters" : "No open finding"} hint={filtered ? undefined : "Nothing found in the scanned repositories, or none scanned yet: see Scan Coverage."} />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th>Rule</Th>
                <Th wide>Project</Th>
                <Th>Branch</Th>
                <Th wide>File</Th>
                <Th align="right">Line</Th>
                <Th>Where</Th>
                <Th>Introduced By</Th>
                <Th>State</Th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <Tr key={r.id} onClick={() => setSelected(r.id)} title="Open this finding">
                  <Td>
                    <span className="font-medium text-accent">{r.ruleId}</span>
                    <span data-no-fit="" className="block truncate text-[10px] leading-[13px] [&>span]:mr-1 [&>span]:px-1 [&>span]:py-0 [&>span]:text-[10px] [&>span]:leading-[13px]">
                      <KindBadge kind={r.kind} />
                      {r.allowedInCode ? <AllowedBadge how={r.allowedHow} /> : null}
                      {r.hiddenBy ? <HiddenBadge by={r.hiddenBy} /> : null}
                    </span>
                  </Td>
                  <Td title={`${projectNames(r.projects)} · ${r.repository.path}`}>
                    <span className="font-medium">{projectNames(r.projects)}</span>
                    <span data-no-fit="" className="block truncate text-[11px] leading-[13px] text-text-faint">
                      {r.repository.path}
                    </span>
                  </Td>
                  <Td title={branchesTitle(r.branches)}>
                    {r.branches.length === 0 ? (
                      <span className="text-text-faint">Not known</span>
                    ) : (
                      <span className="font-mono text-xs">
                        {r.branches[0]!.name}
                        {r.branches.length > 1 ? <span className="text-text-faint"> +{r.branches.length - 1}</span> : null}
                      </span>
                    )}
                    <span data-no-fit="" className="block truncate text-[11px] leading-[13px] text-text-faint">
                      {environmentsOf(r.branches).join(", ") || "No environment"}
                    </span>
                  </Td>
                  <Td>
                    <FilePath file={r.file} />
                    <span data-no-fit="" className="block font-mono text-[11px] leading-[13px] text-text-faint">
                      {r.hint}
                    </span>
                  </Td>
                  <Td align="right" className="nums font-mono text-xs">
                    {r.startLine}
                  </Td>
                  <Td>
                    <WhereBadge inCurrent={r.inCurrent} />
                  </Td>
                  <Td>
                    {r.authorName ?? <span className="text-text-faint">Not known</span>}
                    <span data-no-fit="" className="block text-[11px] leading-[13px] text-text-faint">
                      {r.committedAt ? formatDayMonthYear(r.committedAt) : ""} {r.commit ? `· ${shortSha(r.commit)}` : ""}
                    </span>
                  </Td>
                  <Td>
                    <StatusBadge status={r.status} />
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
      {data ? (
        <Pagination page={f.page} pageSize={pageSize} total={data.total} totalPages={data.totalPages} onPageChange={(page) => set({ page })} isFetching={findings.isFetching} />
      ) : null}
      {selected ? <FindingDialog id={selected} onClose={() => setSelected(null)} /> : null}
    </Card>
  );
}

// ---- One finding ---------------------------------------------------------------------------------

function Section({ title, children, tone }: { title: string; children: ReactNode; tone?: "accent" }) {
  return (
    <section className={`rounded-lg border p-3 ${tone === "accent" ? "border-accent/30 bg-accent-subtle/40" : "border-border-base"}`}>
      <h3 className="text-[11px] font-semibold tracking-wide text-text-muted uppercase">{title}</h3>
      <div className="mt-1.5 text-sm">{children}</div>
    </section>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 py-0.5">
      <span className="w-24 shrink-0 text-text-muted">{label}</span>
      <span className="min-w-0 break-all">{children}</span>
    </div>
  );
}

function FindingDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const finding = useSecretFinding(id);
  const decide = useDecideSecret(id);
  const scan = useScanSecrets();
  const [reason, setReason] = useState("");
  const [everywhere, setEverywhere] = useState(false);
  const f = finding.data;
  const folder = f && f.file.includes("/") ? f.file.slice(0, f.file.lastIndexOf("/") + 1) : "(top folder)";
  const name = f ? f.file.slice(f.file.lastIndexOf("/") + 1) : "";
  const mark = (status: SecretFindingStatus) =>
    decide.mutate({ status, reason: reason.trim(), everywhere }, { onSuccess: () => setReason("") });

  return (
    <Modal
      open
      onClose={onClose}
      wide
      title={
        f ? (
          <span className="flex flex-wrap items-center gap-2">
            {f.ruleId} <KindBadge kind={f.kind} /> <StatusBadge status={f.status} /> {f.allowedInCode ? <AllowedBadge how={f.allowedHow} /> : null}
            {f.hiddenBy ? <HiddenBadge by={f.hiddenBy} /> : null}
          </span>
        ) : (
          "Finding"
        )
      }
      footer={
        f ? (
          <div className="flex w-full flex-col gap-2">
            {f.canDecide ? (
              <div className="flex flex-wrap items-end gap-2">
                <div className="min-w-64 flex-1">
                  <TextInput value={reason} onChange={setReason} placeholder="Reason, e.g. Rotated in AWS on 18-12-2026" ariaLabel="Reason for the decision" />
                </div>
                <Button disabled={!reason.trim() || decide.isPending} onClick={() => mark("revoked")}>
                  Revoked
                </Button>
                <Button disabled={!reason.trim() || decide.isPending} onClick={() => mark("false_positive")}>
                  False positive
                </Button>
                <Button disabled={!reason.trim() || decide.isPending} onClick={() => mark("test_data")}>
                  Test data
                </Button>
                {f.status !== "open" ? (
                  <Button disabled={decide.isPending} onClick={() => mark("open")}>
                    Reopen
                  </Button>
                ) : null}
                {f.canDecideEverywhere ? (
                  <div className="basis-full">
                    <Checkbox
                      checked={everywhere}
                      onChange={setEverywhere}
                      label={`For every repository with this same value${f.elsewhere.length > 0 ? ` (${f.elsewhere.length} more now)` : ""}, and those found later`}
                    />
                  </div>
                ) : null}
              </div>
            ) : (
              <p className="text-xs text-text-muted">Administrators and the leads of this project's squads can mark a finding.</p>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-text-muted">Deleting the line is not a fix: the secret stays in the history. Rotate it, then mark it Revoked.</p>
              <Button variant="primary" disabled={scan.isPending || scan.isSuccess} onClick={() => scan.mutate({ repositoryId: f.repository.id })}>
                {scan.isSuccess ? "In the queue" : "Scan this repository now"}
              </Button>
            </div>
            {decide.error ? <ErrorBanner error={decide.error} /> : null}
          </div>
        ) : null
      }
    >
      {finding.isLoading ? (
        <LoadingBlock />
      ) : finding.error ? (
        <ErrorBanner error={finding.error} />
      ) : f ? (
        <div className="flex flex-col gap-3">
          <p className="text-sm text-text-muted">
            {projectNames(f.projects)} · {f.description}
          </p>
          {f.hiddenBy ? (
            <p className="rounded-md bg-bg-subtle px-3 py-2 text-xs text-text-muted">
              Hidden by the detection rules ({SECRET_HIDDEN_LABELS[f.hiddenBy].toLowerCase()}): not counted or listed anywhere else. Administration › Secret
              Scanning sets the rules.
            </p>
          ) : null}
          {f.repositoryIgnoreFiles.length > 0 ? (
            <p className="rounded-md bg-warn-subtle px-3 py-2 text-xs text-warn">
              This repository has its own {f.repositoryIgnoreFiles.join(" and ")}. The platform does not use{" "}
              {f.repositoryIgnoreFiles.length > 1 ? "them" : "it"}: nothing in the repository can hide a finding.
            </p>
          ) : null}
          <div className="grid gap-3 md:grid-cols-2">
            <Section title="Where in the Code">
              <Row label="Repository">
                <a href={f.repository.webUrl} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                  {f.repository.path} ↗
                </a>
              </Row>
              <Row label="Folder">
                <span className="font-mono text-xs">{folder}</span>
              </Row>
              <Row label="File">
                <span className="font-mono text-xs font-semibold">{name}</span>
              </Row>
              <Row label="Full path">
                <span className="font-mono text-xs">
                  {f.repository.path}/{f.file}
                </span>
              </Row>
              <Row label="Line">
                <span className="font-mono text-xs">
                  {f.startLine}
                  {f.endLine > f.startLine ? `-${f.endLine}` : ""}, columns {f.startColumn}-{f.endColumn}
                </span>
              </Row>
              <Row label="Commit">
                <span className="font-mono text-xs">{f.commit ?? "Not known (found in the current code only)"}</span>
              </Row>
              <Row label="Branches">
                {f.branches.length === 0 ? (
                  <span className="text-text-faint">Not known</span>
                ) : (
                  <span className="flex flex-col gap-0.5">
                    {f.branches.map((b) => (
                      <span key={b.name}>
                        <span className="font-mono text-xs font-semibold">{b.name}</span>
                        <span className="text-xs text-text-muted">
                          {" "}
                          · {b.environments.length > 0 ? b.environments.join(", ") : "no environment"} · {branchWhere(b)}
                        </span>
                      </span>
                    ))}
                  </span>
                )}
              </Row>
              <div className="mt-2 flex flex-wrap gap-2">
                <a href={f.lineUrl} target="_blank" rel="noreferrer" className="rounded-md border border-border-strong px-2.5 py-1 text-xs hover:bg-bg-subtle">
                  Open line {f.startLine} {f.commit ? `at commit ${shortSha(f.commit)}` : "in the default branch"} ↗
                </a>
                {f.currentUrl ? (
                  <a href={f.currentUrl} target="_blank" rel="noreferrer" className="rounded-md border border-border-strong px-2.5 py-1 text-xs hover:bg-bg-subtle">
                    Open in {f.branches.find((b) => b.inCurrent && !b.stale)?.name ?? f.repository.defaultBranch ?? "the default branch"} ↗
                  </a>
                ) : null}
              </div>
              <div className="mt-2">
                <WhereBadge inCurrent={f.inCurrent} />
              </div>
              <div className="mt-2 rounded-md bg-bg-subtle px-2 py-1.5 font-mono text-xs">{f.hint}</div>
              <p className="mt-1 text-[11px] text-text-muted">The secret itself is never stored: only this masked hint and a hash.</p>
            </Section>
            <Section title="Introduced By">
              {f.authorName ? (
                <>
                  <p className="font-semibold">
                    {f.authorName} {f.authorEmail ? <span className="font-normal text-text-muted">({f.authorEmail})</span> : null}
                  </p>
                  <p className="mt-1 text-text-muted">
                    Commit{" "}
                    {f.commitUrl ? (
                      <a href={f.commitUrl} target="_blank" rel="noreferrer" className="font-mono text-xs text-accent hover:underline">
                        {shortSha(f.commit)} ↗
                      </a>
                    ) : null}{" "}
                    · {formatDayMonthYear(f.committedAt)}
                    {f.commitMessage ? ` · "${f.commitMessage}"` : ""}
                  </p>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {f.authorHasAccount ? <Badge tone="info">Platform account</Badge> : <Badge>No platform account with this email</Badge>}
                  </div>
                  {f.committerName && f.committerName !== f.authorName ? (
                    <p className="mt-1.5 text-xs text-warn">Committed by {f.committerName}: the author and committer differ.</p>
                  ) : null}
                  <p className="mt-1.5 text-[11px] text-text-muted">Git authorship is what the developer's computer claimed. Usually right, not proof.</p>
                </>
              ) : (
                <p className="text-text-muted">Not known: found in the current code only.</p>
              )}
            </Section>
            {f.allowed ? (
              <Section title="Allowed in Code" tone="accent">
                {f.allowedHow === "ignore_file" ? (
                  <p>
                    Listed in the repository's <span className="font-mono text-xs">.gitleaksignore</span>. Reported anyway.
                  </p>
                ) : (
                  <p>
                    The line carries <span className="font-mono text-xs">gitleaks:allow</span>. Reported anyway.
                  </p>
                )}
                {f.allowed.authorName ? (
                  <p className="mt-1">
                    {f.allowedHow === "ignore_file" ? "Listed by" : "Added by"} <strong>{f.allowed.authorName}</strong>
                    {f.allowed.commitUrl ? (
                      <>
                        {" "}
                        in{" "}
                        <a href={f.allowed.commitUrl} target="_blank" rel="noreferrer" className="font-mono text-xs text-accent hover:underline">
                          {shortSha(f.allowed.commit)} ↗
                        </a>
                      </>
                    ) : null}
                    {f.allowed.at ? ` on ${formatDayMonthYear(f.allowed.at)}` : ""}
                    {f.allowed.message ? ` · "${f.allowed.message}"` : ""}
                  </p>
                ) : null}
              </Section>
            ) : null}
            {f.elsewhere.length > 0 ? (
              <Section title="Same Secret Elsewhere">
                {f.elsewhere.map((e) => (
                  <p key={`${e.repositoryPath}/${e.file}`} className="py-0.5">
                    <a href={e.webUrl} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                      {e.repositoryPath}
                    </a>{" "}
                    <span className="font-mono text-xs text-text-muted">{e.file}</span>
                  </p>
                ))}
                <p className="mt-1 text-[11px] text-text-muted">One secret to rotate, recognized by its hash.</p>
              </Section>
            ) : null}
            {f.decision && f.status !== "open" ? (
              <Section title="Decision">
                <p>
                  {SECRET_STATUS_LABELS[f.decision.status]}: {f.decision.reason}
                </p>
                <p className="mt-1 text-[11px] text-text-muted">
                  By {f.decision.by ?? "someone"} on {formatDayMonthYear(f.decision.at)}
                  {f.decision.everywhere ? ", for every repository with this value" : ""}. Recorded in the audit log.
                </p>
              </Section>
            ) : null}
          </div>
        </div>
      ) : null}
    </Modal>
  );
}
