import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { REPOSITORY_SEARCH_MIN_CHARS, type RepositoryHitWithLinks, type RepositoryServer } from "@sbom/shared";
import { useRepositorySearch } from "../lib/repositories.ts";
import { formatRelative } from "../lib/format.ts";
import { useDebounced } from "../lib/useDebounced.ts";
import { Button, ErrorBanner, LoadingBlock, Mono, Select, Table, TableWrap, Td, TextInput, Th, Tr } from "./ui.tsx";

/**
 * Searching a GitLab server's repositories: by name from three letters (after a pause in typing),
 * or one by its pasted address. One page of 20 at a time. Each hit shows the projects it is
 * already linked to; `action` adds a button to each row.
 */
export function RepositoryFinder({
  servers,
  action,
  compact = false,
  initial = "",
}: {
  servers: RepositoryServer[];
  action?: (hit: RepositoryHitWithLinks, serverId: string) => ReactNode;
  /** Fewer columns, for a popup. */
  compact?: boolean;
  initial?: string;
}) {
  const [serverId, setServerId] = useState(servers[0]!.id);
  const server = servers.find((s) => s.id === serverId) ?? servers[0]!;
  const [q, setQ] = useState(initial);
  const term = useDebounced(q, 400);
  const [page, setPage] = useState(1);
  const found = useRepositorySearch(server.id, term, page);
  const short = term.trim().length < REPOSITORY_SEARCH_MIN_CHARS;
  const data = found.data;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {servers.length > 1 ? (
          <Select
            ariaLabel="Server"
            value={server.id}
            onChange={(v) => {
              setServerId(v);
              setPage(1);
            }}
            options={servers.map((s) => ({ value: s.id, label: s.name }))}
          />
        ) : null}
        <div className="min-w-0 flex-1">
          <TextInput
            value={q}
            onChange={(v) => {
              setQ(v);
              setPage(1);
            }}
            placeholder={`Search ${server.name}: a repository name, or paste its address`}
            ariaLabel="Search repositories"
          />
        </div>
      </div>
      {short ? (
        <p className="text-sm text-text-muted">Type at least {REPOSITORY_SEARCH_MIN_CHARS} letters.</p>
      ) : found.isLoading ? (
        <LoadingBlock />
      ) : found.error ? (
        <ErrorBanner error={found.error} onRetry={() => void found.refetch()} />
      ) : !data || data.items.length === 0 ? (
        <p className="text-sm text-text-muted">
          {data?.exact ? `No repository at “${term.trim()}”, or the token cannot see it.` : `No repository name contains “${term.trim()}”.`}
        </p>
      ) : (
        <div>
          <TableWrap>
            <Table rowPopup={false}>
              <thead>
                <tr>
                  <Th wide>Repository</Th>
                  {compact ? null : <Th wide>Description</Th>}
                  {compact ? null : <Th>Default branch</Th>}
                  <Th>Last activity</Th>
                  <Th wide>Linked to</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {data.items.map((r) => (
                  <Tr key={r.id}>
                    <Td>
                      <a href={r.webUrl} target="_blank" rel="noreferrer" className="block font-medium text-text-base hover:text-accent hover:underline">
                        {r.name} ↗
                      </a>
                      <span className="block text-[11px] text-text-faint">{r.path}</span>
                    </Td>
                    {compact ? null : <Td title={r.description ?? undefined}>{r.description ?? <span className="text-text-faint">-</span>}</Td>}
                    {compact ? null : <Td>{r.defaultBranch ? <Mono>{r.defaultBranch}</Mono> : <span className="text-text-faint">-</span>}</Td>}
                    <Td title={r.lastActivityAt ?? undefined}>{r.lastActivityAt ? formatRelative(r.lastActivityAt) : "-"}</Td>
                    <Td>
                      {r.linkedTo.length === 0 ? (
                        <span className="text-text-faint">Not linked</span>
                      ) : (
                        <span className="flex flex-wrap gap-x-2 gap-y-0.5">
                          {r.linkedTo.map((l) => (
                            <Link key={l.linkId} to={`/projects/${l.projectId}`} className="text-accent hover:underline">
                              {l.projectName}
                            </Link>
                          ))}
                        </span>
                      )}
                    </Td>
                    <Td>{action ? action(r, server.id) : null}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
          {data.exact ? null : (
            <div className="flex flex-wrap items-center justify-between gap-3 px-1 pt-2.5">
              <p className="nums text-xs text-text-muted">
                {(data.page - 1) * data.pageSize + 1}-{(data.page - 1) * data.pageSize + data.items.length}
                {data.total !== null ? ` of ${data.total.toLocaleString()}` : " of more than 10,000"}
                {found.isFetching ? <span className="ml-2 text-text-faint">updating…</span> : null}
              </p>
              <div className="flex items-center gap-1.5">
                <Button size="sm" onClick={() => setPage(page - 1)} disabled={page <= 1}>
                  ← Prev
                </Button>
                <span className="nums px-1 text-xs text-text-muted">
                  {data.page}
                  {data.total !== null ? ` / ${Math.max(1, Math.ceil(data.total / data.pageSize))}` : ""}
                </span>
                <Button size="sm" onClick={() => setPage(page + 1)} disabled={!data.hasNext}>
                  Next →
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** A repository's state as a badge; nothing when it is fine. */
export function RepositoryStateBadge({ state, short = false }: { state: string; short?: boolean }) {
  if (state === "ok") return null;
  const text = state === "archived" ? "Archived" : state === "pending_deletion" ? (short ? "Deleting" : "Being deleted") : short ? "Gone" : "Not found";
  const help =
    state === "archived"
      ? "GitLab says this repository is archived: read only, no new commits."
      : state === "pending_deletion"
        ? "GitLab has marked this repository for deletion."
        : "GitLab no longer finds this repository, or the token can no longer see it.";
  return (
    <span title={help} className="ml-1 rounded bg-warn-subtle px-1 py-0.5 text-[10px] font-medium text-warn">
      {text}
    </span>
  );
}
