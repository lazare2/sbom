import { useState } from "react";
import { Link } from "react-router";
import { ONE_OFF_KEPT_DAYS, REPOSITORY_SEARCH_MIN_CHARS, secretBranchNameSchema, type OneOffFinding, type OneOffScan, type RepositoryHitWithLinks } from "@sbom/shared";
import { useAuth } from "../auth/AuthProvider.tsx";
import { exportDate, ExportTableButton, fetchAllPages } from "../components/ExportTable.tsx";
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBanner, FormError, LoadingBlock, Modal, Pagination, Select, Table, TableWrap, Td, TextInput, Th, Tr } from "../components/ui.tsx";
import { formatDayMonthYear, formatDayMonthYearTime, formatNumber } from "../lib/format.ts";
import { useDeleteOneOffScan, useRequestOneOffScan } from "../lib/mutations.ts";
import { useOneOffFindings, useOneOffScans, useScannedRegularly } from "../lib/queries.ts";
import { useRepositorySearch, useRepositoryServers } from "../lib/repositories.ts";
import { useDebounced } from "../lib/useDebounced.ts";
import { AllowedBadge, FilePath, KindBadge, shortSha, WhereBadge } from "./SecretsPages.tsx";

const STATE: Record<OneOffScan["status"], { label: string; tone: "ok" | "neutral" | "danger" | "warn" | "info" }> = {
  waiting: { label: "Waiting", tone: "neutral" },
  running: { label: "Scanning…", tone: "info" },
  done: { label: "Done", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  too_large: { label: "Too large", tone: "warn" },
};

/** Secrets > One-Off Scan: one repository, once, for administrators. Counted nowhere else. */
export function SecretsOneOffPage() {
  const { isAdmin } = useAuth();
  const [selected, setSelected] = useState<string | null>(null);
  if (!isAdmin) return <EmptyState title="One-off scans are for administrators" />;
  return (
    <div className="flex flex-col gap-5">
      <h1 className="sr-only">One-Off Scan</h1>
      <RequestCard onAsked={setSelected} />
      <Scans selected={selected} onSelect={setSelected} />
    </div>
  );
}

function RequestCard({ onAsked }: { onAsked: (id: string) => void }) {
  const servers = useRepositoryServers();
  const list = servers.data ?? [];
  const [chosenServer, setChosenServer] = useState("");
  const server = list.find((s) => s.id === chosenServer) ?? list[0];
  const [q, setQ] = useState("");
  const [repo, setRepo] = useState<RepositoryHitWithLinks | null>(null);
  const [branch, setBranch] = useState("");
  const term = useDebounced(q, 400);
  const searching = repo === null && term.trim().length >= REPOSITORY_SEARCH_MIN_CHARS;
  const found = useRepositorySearch(searching ? (server?.id ?? null) : null, term, 1);
  const regular = useScannedRegularly(server?.id ?? null, repo?.id ?? null);
  const ask = useRequestOneOffScan();
  const badBranch = branch.trim() !== "" && !secretBranchNameSchema.safeParse(branch).success;
  return (
    <Card>
      <CardHeader title="One-Off Scan" subtitle="Scans one repository once, for administrators only. Only repositories on a connected GitLab server." />
      <div className="flex flex-col gap-3 px-4 py-4 text-sm">
        {servers.error ? <ErrorBanner error={servers.error} onRetry={() => void servers.refetch()} /> : null}
        {servers.data && list.length === 0 ? (
          <p className="text-warn">
            No GitLab server is connected yet. Add one in <Link to="/admin/repositories" className="underline">Integrations › GitLab</Link>.
          </p>
        ) : null}
        <div className="grid items-end gap-3 md:grid-cols-[12rem_minmax(0,1fr)_11rem_auto]">
          <div className="min-w-0">
            <span className="mb-1 block text-[11px] font-medium text-text-muted">GitLab server</span>
            <Select
              ariaLabel="GitLab server"
              value={server?.id ?? ""}
              onChange={(v) => {
                setChosenServer(v);
                setRepo(null);
              }}
              options={list.map((s) => ({ value: s.id, label: s.name }))}
              disabled={list.length < 2}
            />
          </div>
          <div className="min-w-0">
            <span className="mb-1 block text-[11px] font-medium text-text-muted">Repository</span>
            <TextInput
              value={repo ? repo.path : q}
              onChange={(v) => {
                setRepo(null);
                setQ(v);
              }}
              placeholder="Name, path or address of the repository"
              ariaLabel="Repository"
            />
          </div>
          <div className="min-w-0">
            <span className="mb-1 block text-[11px] font-medium text-text-muted">Branch</span>
            <TextInput value={branch} onChange={setBranch} placeholder={repo?.defaultBranch ? `Default: ${repo.defaultBranch}` : "Default branch"} ariaLabel="Branch" />
          </div>
          <Button
            variant="primary"
            disabled={!repo || !server || badBranch || ask.isPending}
            onClick={() =>
              ask.mutate(
                { serverId: server!.id, repoId: repo!.id, ...(branch.trim() ? { branch: branch.trim() } : {}) },
                {
                  onSuccess: (scan) => {
                    setRepo(null);
                    setQ("");
                    setBranch("");
                    onAsked(scan.id);
                  },
                },
              )
            }
          >
            {ask.isPending ? "Asking…" : "Scan"}
          </Button>
        </div>
        {searching ? (
          found.isLoading ? (
            <p className="text-xs text-text-muted">Searching…</p>
          ) : found.error ? (
            <FormError error={found.error} />
          ) : (found.data?.items ?? []).length === 0 ? (
            <p className="text-xs text-text-muted">No repository matches “{term.trim()}”, or the token cannot see it.</p>
          ) : (
            <ul className="max-h-56 divide-y divide-border-base overflow-y-auto rounded-md border border-border-base">
              {(found.data?.items ?? []).map((r) => (
                <li key={r.id}>
                  <button type="button" onClick={() => setRepo(r)} className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left hover:bg-bg-subtle">
                    <span className="break-all">{r.path}</span>
                    <span className="shrink-0 text-xs text-text-muted">{r.linkedTo.length > 0 ? `Linked to ${r.linkedTo[0]!.projectName}` : "No project"}</span>
                  </button>
                </li>
              ))}
            </ul>
          )
        ) : null}
        {badBranch ? <p className="text-xs text-danger">This is not a branch name: letters, digits and . _ / - only.</p> : null}
        {ask.error ? <FormError error={ask.error} /> : null}
        {repo && regular.data ? (
          <p className="rounded-md bg-info-subtle px-3 py-2 text-xs">
            <span className="font-semibold">This repository is already scanned regularly.</span> Its findings are in{" "}
            <Link to={`/secrets/findings?q=${encodeURIComponent(repo.path)}`} className="text-accent hover:underline">
              Findings
            </Link>
            ; a one-off scan is only useful for another branch.
          </p>
        ) : null}
        <p className="text-xs text-text-muted">The results stay on this page: they are not in Overview, Findings or Trends, and are deleted after {ONE_OFF_KEPT_DAYS} days.</p>
      </div>
    </Card>
  );
}

function Scans({ selected, onSelect }: { selected: string | null; onSelect: (id: string | null) => void }) {
  const scans = useOneOffScans();
  const remove = useDeleteOneOffScan();
  const [deleting, setDeleting] = useState<OneOffScan | null>(null);
  const list = scans.data ?? [];
  const shown = list.find((s) => s.id === selected) ?? list[0];
  return (
    <>
      <Card>
        <CardHeader title="Scans" subtitle="Click a scan for its results." />
        {scans.isLoading ? (
          <LoadingBlock />
        ) : scans.error ? (
          <ErrorBanner error={scans.error} onRetry={() => void scans.refetch()} />
        ) : list.length === 0 ? (
          <EmptyState title="No one-off scan in the last 30 days" />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th wide>Repository</Th>
                  <Th>Branch</Th>
                  <Th>Asked By</Th>
                  <Th>When</Th>
                  <Th>State</Th>
                  <Th align="right">Findings</Th>
                  <Th>Deleted On</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {list.map((s) => (
                  <Tr key={s.id} onClick={() => onSelect(s.id)} title="Show its results">
                    <Td title={s.webUrl}>
                      <span className={s.id === shown?.id ? "font-semibold text-accent" : "font-medium"}>{s.path}</span>
                      <span data-no-fit="" className="block text-[11px] leading-[13px] text-text-faint">
                        {s.serverName}
                      </span>
                    </Td>
                    <Td>{s.branch ?? <span className="text-text-muted">Default branch</span>}</Td>
                    <Td>{s.requestedBy ?? <span className="text-text-faint">Not known</span>}</Td>
                    <Td>{formatDayMonthYearTime(s.requestedAt)}</Td>
                    <Td>
                      <Badge tone={STATE[s.status].tone} {...(s.problem ? { title: s.problem } : {})}>
                        {STATE[s.status].label}
                      </Badge>
                    </Td>
                    <Td align="right" className={`nums ${s.findings ? "font-semibold text-danger" : ""}`}>
                      {s.findings === null ? <span className="text-text-muted">Not scanned</span> : formatNumber(s.findings)}
                    </Td>
                    <Td>{s.deletedOn ? formatDayMonthYear(s.deletedOn) : <span className="text-text-faint"> - </span>}</Td>
                    <Td>
                      <Button size="sm" onClick={() => setDeleting(s)}>
                        Delete
                      </Button>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>
      {shown ? <Results key={shown.id} scan={shown} /> : null}
      <Modal open={deleting !== null} onClose={() => setDeleting(null)} title="Delete This Scan?">
        <p className="text-sm">
          The results of <span className="font-medium">{deleting?.path}</span> are deleted now. The repository can be scanned again.
        </p>
        {remove.error ? <FormError error={remove.error} /> : null}
        <div className="mt-4 flex justify-end gap-2">
          <Button onClick={() => setDeleting(null)}>Cancel</Button>
          <Button variant="danger" disabled={remove.isPending} onClick={() => remove.mutate(deleting!.id, { onSuccess: () => setDeleting(null) })}>
            {remove.isPending ? "Deleting…" : "Delete"}
          </Button>
        </div>
      </Modal>
    </>
  );
}

function Results({ scan }: { scan: OneOffScan }) {
  const [page, setPage] = useState(1);
  const done = scan.status === "done";
  const found = useOneOffFindings(done ? scan.id : null, page);
  const data = found.data;
  return (
    <Card>
      <CardHeader
        title={`Results: ${scan.path}${scan.branch ? `, ${scan.branch}` : ""}`}
        {...(done && scan.finishedAt ? { subtitle: `Branch ${scan.branch} with its whole history, scanned ${formatDayMonthYearTime(scan.finishedAt)}. The secret itself is never stored: a masked hint only.` } : {})}
        actions={
          done && scan.findings ? (
            <ExportTableButton<OneOffFinding>
              title={`One-off secret scan of ${scan.path}, branch ${scan.branch}`}
              filename={`secrets-one-off-${scan.path.replace(/[^A-Za-z0-9]+/g, "-")}`}
              fetchRows={(progress) => fetchAllPages<OneOffFinding>(`/secrets/one-off/${scan.id}/findings`, {}, progress)}
              columns={[
                { header: "Rule", value: (r) => r.ruleId, width: 24 },
                { header: "Kind", value: (r) => (r.kind === "known" ? "Known format" : "Generic match"), width: 14 },
                { header: "File Path", value: (r) => r.file, width: 44 },
                { header: "Line", value: (r) => r.startLine, width: 8 },
                { header: "Link to the Line in GitLab", value: (r) => r.lineUrl, width: 60 },
                { header: "Masked Hint", value: (r) => r.hint, width: 22 },
                { header: "Where", value: (r) => (r.inCurrent ? "Current code" : "History only"), width: 14 },
                { header: "Allowed in Code", value: (r) => (r.allowedHow === "ignore_file" ? ".gitleaksignore" : r.allowedHow ? "gitleaks:allow" : "no"), width: 14 },
                { header: "Author", value: (r) => r.authorName ?? "", width: 22 },
                { header: "Author Email", value: (r) => r.authorEmail ?? "", width: 30 },
                { header: "Commit", value: (r) => r.commit ?? "", width: 42 },
                { header: "Commit Date", value: (r) => exportDate(r.committedAt), width: 16 },
              ]}
            />
          ) : null
        }
      />
      {!done ? (
        <p className={`px-4 py-4 text-sm ${scan.problem ? "text-danger" : "text-text-muted"}`}>
          {scan.problem ? `${scan.problem} The repository was not scanned, which is not the same as clean.` : scan.status === "running" ? "Scanning now…" : "Waiting for a free place in the queue…"}
        </p>
      ) : found.isLoading ? (
        <LoadingBlock />
      ) : found.error ? (
        <ErrorBanner error={found.error} onRetry={() => void found.refetch()} />
      ) : !data || data.items.length === 0 ? (
        <EmptyState title="No secrets found" />
      ) : (
        <TableWrap>
          <Table rowPopup={false}>
            <thead>
              <tr>
                <Th>Rule</Th>
                <Th wide>File</Th>
                <Th align="right">Line</Th>
                <Th>Where</Th>
                <Th>Introduced By</Th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <Tr key={r.id}>
                  <Td>
                    <span className="font-medium">{r.ruleId}</span>
                    <span data-no-fit="" className="block truncate text-[10px] leading-[13px] [&>span]:mr-1 [&>span]:px-1 [&>span]:py-0 [&>span]:text-[10px] [&>span]:leading-[13px]">
                      <KindBadge kind={r.kind} />
                      {r.allowedHow ? <AllowedBadge how={r.allowedHow} /> : null}
                    </span>
                  </Td>
                  <Td title={r.file}>
                    <a href={r.lineUrl} target="_blank" rel="noreferrer" className="hover:underline">
                      <FilePath file={r.file} />
                    </a>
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
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
      {done && scan.hidden ? <p className="px-4 py-2 text-xs text-text-muted">{formatNumber(scan.hidden)} more hidden by the detection rules in Admin.</p> : null}
      {data && data.totalPages > 1 ? <Pagination page={page} pageSize={data.pageSize} total={data.total} totalPages={data.totalPages} onPageChange={setPage} isFetching={found.isFetching} /> : null}
    </Card>
  );
}
