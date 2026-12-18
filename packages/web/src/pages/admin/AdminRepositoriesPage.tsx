import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { REPOSITORY_SEARCH_MIN_CHARS, type RepositoryDiagnosis, type RepositoryServer } from "@sbom/shared";
import {
  useAddRepositoryServer,
  useRemoveRepositoryServer,
  useRepositorySearch,
  useRepositoryServers,
  useTestRepositoryServer,
  useUpdateRepositoryServer,
} from "../../lib/repositories.ts";
import { formatRelative } from "../../lib/format.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import {
  Badge,
  Button,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Mono,
  PageHeader,
  Select,
  Table,
  TableWrap,
  Td,
  Textarea,
  TextInput,
  Th,
  Tr,
} from "../../components/ui.tsx";
import { Part, PartsLayout } from "../../components/PartsLayout.tsx";

/**
 * Administration > Integrations > Repositories: GitLab servers the platform reads repositories
 * from, read only, and a search over their repositories by name.
 *
 * Laid out like Directory: Search first, then each server, then "Add GitLab Server".
 */
export function AdminRepositoriesPage() {
  const servers = useRepositoryServers();
  const [params, setParams] = useSearchParams();
  const list = servers.data ?? [];
  const asked = params.get("part");
  const known = asked === "search" || asked === "add" || list.some((s) => `server:${s.id}` === asked);
  const selected = known ? asked! : list.length > 0 ? "search" : "add";
  const select = (id: string) =>
    setParams(
      (p) => {
        const next = new URLSearchParams(p);
        next.set("part", id);
        return next;
      },
      { replace: true },
    );
  return (
    <div className="space-y-4">
      <PageHeader title="Repositories" subtitle="Connect GitLab with a read-only token to find repositories by name." />
      {servers.isLoading ? (
        <LoadingBlock />
      ) : servers.error ? (
        <ErrorBanner error={servers.error} onRetry={() => void servers.refetch()} />
      ) : (
        <PartsLayout selected={selected} onSelect={select} label="Repositories">
          {list.length > 0 ? (
            <SearchPart servers={list} />
          ) : (
            <Part id="search" order={0} title="Search" subtitle="Find repositories by name." unavailable="Add a GitLab server first" />
          )}
          {list.map((server, i) => (
            <Part
              key={server.id}
              id={`server:${server.id}`}
              order={10 + i}
              title={server.name}
              subtitle="A read-only token is enough (read_api): the platform never changes anything in GitLab."
              summary={serverSummary(server)}
            >
              <ServerForm server={server} onSaved={() => undefined} onRemoved={() => select("search")} />
            </Part>
          ))}
          <Part
            id="add"
            order={1000}
            title="Add GitLab Server"
            subtitle="A read-only token is enough (read_api): the platform never changes anything in GitLab."
            summary="Its address and a read-only token"
          >
            <ServerForm server={null} onSaved={(s) => select(`server:${s.id}`)} onRemoved={() => undefined} />
          </Part>
        </PartsLayout>
      )}
    </div>
  );
}

function serverSummary(server: RepositoryServer): React.ReactNode {
  const host = (() => {
    try {
      return new URL(server.url).host;
    } catch {
      return server.url;
    }
  })();
  const test = server.lastTest;
  return (
    <>
      {test ? <Badge tone={test.ok ? "ok" : "danger"}>{test.ok ? "Connected" : "Last test failed"}</Badge> : "Not tested"} {host}
    </>
  );
}

// ---- a server: add, change, test, remove ----------------------------------------------------------

function ServerForm({
  server,
  onSaved,
  onRemoved,
}: {
  server: RepositoryServer | null;
  onSaved: (server: RepositoryServer) => void;
  onRemoved: () => void;
}) {
  const add = useAddRepositoryServer();
  const update = useUpdateRepositoryServer();
  const remove = useRemoveRepositoryServer();
  const test = useTestRepositoryServer();

  const [name, setName] = useState(server?.name ?? "");
  const [url, setUrl] = useState(server?.url ?? "");
  const [token, setToken] = useState("");
  const [caCertificate, setCaCertificate] = useState(server?.caCertificate ?? "");

  // Seeded again when the saved server changes, never on every render.
  useEffect(() => {
    if (!server) return;
    setName(server.name);
    setUrl(server.url);
    setCaCertificate(server.caCertificate ?? "");
  }, [server?.updatedAt]); // eslint-disable-line react-hooks/exhaustive-deps

  const trimmedUrl = url.trim().replace(/\/+$/, "");
  const complete = name.trim() !== "" && /^https?:\/\/\S+$/i.test(trimmedUrl) && (server !== null || token.trim() !== "");
  const connectionChanged =
    server === null || trimmedUrl !== server.url || token.trim() !== "" || caCertificate.trim() !== (server.caCertificate ?? "");
  const changed = connectionChanged || name.trim() !== (server?.name ?? "");

  // A saved change to the connection is tested at once, so the list shows whether it works.
  async function onSave() {
    if (server) {
      const retest = connectionChanged;
      await update.mutateAsync({
        id: server.id,
        name: name.trim(),
        url: trimmedUrl,
        caCertificate: caCertificate.trim(),
        ...(token.trim() ? { token: token.trim() } : {}),
      });
      setToken("");
      test.reset();
      if (retest) void test.mutateAsync({ id: server.id }).catch(() => undefined);
      return;
    } else {
      const created = await add.mutateAsync({ kind: "gitlab", name: name.trim(), url: trimmedUrl, token: token.trim(), caCertificate: caCertificate.trim() });
      setName("");
      setUrl("");
      setToken("");
      setCaCertificate("");
      test.reset();
      onSaved(created);
      void test.mutateAsync({ id: created.id }).then(() => test.reset()).catch(() => undefined);
    }
  }

  function onTest() {
    const connection = { kind: "gitlab" as const, url: trimmedUrl, caCertificate: caCertificate.trim(), ...(token.trim() ? { token: token.trim() } : {}) };
    void test
      .mutateAsync(server ? (connectionChanged ? { id: server.id, connection } : { id: server.id }) : { connection })
      .catch(() => undefined);
  }

  const verdict = test.data ?? (connectionChanged ? null : server?.lastTest ?? null);
  const unsaved = !!test.data && connectionChanged;
  const id = server?.id ?? "new";

  return (
    <div className="space-y-4 p-4 pt-0">
      <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <FormRow label="Name" htmlFor={`repo-name-${id}`} hint="Shown wherever this server is, e.g. GitLab or GitLab Payments.">
          <TextInput id={`repo-name-${id}`} value={name} onChange={setName} placeholder="GitLab" autoComplete="off" />
        </FormRow>
        <FormRow label="Address" htmlFor={`repo-url-${id}`} hint="The address you open GitLab at in the browser.">
          <TextInput id={`repo-url-${id}`} value={url} onChange={setUrl} placeholder="https://gitlab.example.com" autoComplete="off" />
        </FormRow>
      </div>
      <FormRow
        label="Token"
        htmlFor={`repo-token-${id}`}
        hint={
          server?.tokenConfigured
            ? "A token is stored. Leave this blank to keep it; it is never shown again."
            : "A personal, group or project access token with the read_api scope. Stored encrypted. Pick a long expiry date: searches stop when it expires."
        }
      >
        <TextInput
          id={`repo-token-${id}`}
          type="password"
          value={token}
          onChange={setToken}
          autoComplete="new-password"
          placeholder={server?.tokenConfigured ? "•••••••• (stored)" : "glpat-…"}
        />
      </FormRow>
      <FormRow
        label="CA certificate (optional)"
        htmlFor={`repo-ca-${id}`}
        hint="The certificates in the installation's ca folder are trusted already. Paste one here only if GitLab's certificate is signed by another internal authority."
      >
        <Textarea id={`repo-ca-${id}`} value={caCertificate} onChange={setCaCertificate} rows={3} placeholder="-----BEGIN CERTIFICATE-----" />
      </FormRow>

      <FormError error={add.error ?? update.error ?? test.error ?? remove.error} />

      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" disabled={!complete || !changed || add.isPending || update.isPending} onClick={() => void onSave().catch(() => undefined)}>
          {add.isPending || update.isPending ? "Saving…" : server ? "Save" : "Add server"}
        </Button>
        <Button disabled={!complete || test.isPending} onClick={onTest}>
          {test.isPending ? "Testing…" : "Test connection"}
        </Button>
        {server ? (
          <Button
            variant="danger"
            disabled={remove.isPending}
            onClick={() => {
              if (window.confirm(`Remove ${server.name} and its stored token?`)) {
                void remove.mutateAsync(server.id).then(onRemoved).catch(() => undefined);
              }
            }}
          >
            Remove
          </Button>
        ) : null}
        {connectionChanged && complete && server ? (
          <span className="text-xs text-text-faint">Tests what is on the form. Nothing is saved until you click Save.</span>
        ) : null}
      </div>

      {verdict ? <Verdict verdict={verdict} unsaved={unsaved} /> : null}
    </div>
  );
}

function Verdict({ verdict, unsaved }: { verdict: RepositoryDiagnosis; unsaved: boolean }) {
  return (
    <div className="space-y-1 rounded-md border border-border-base p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={verdict.ok ? "ok" : "danger"}>{verdict.ok ? "Working" : "Failed"}</Badge>
        {verdict.unencrypted ? <Badge tone="warn">Not encrypted</Badge> : null}
        {unsaved ? <Badge tone="neutral">Not saved yet</Badge> : null}
        <span className="text-xs text-text-muted">{verdict.code}</span>
        <span className="text-xs text-text-faint">{new Date(verdict.at).toLocaleString()}</span>
      </div>
      <p className="text-sm text-text-base">{verdict.summary}</p>
      {verdict.hint ? <p className="text-xs text-text-muted">{verdict.hint}</p> : null}
      {verdict.ok && verdict.tokenScopes ? (
        <p className="text-xs text-text-muted">
          Token scopes: <Mono>{verdict.tokenScopes.join(", ")}</Mono>
          {verdict.tokenExpiresAt ? <> · expires {new Date(verdict.tokenExpiresAt).toLocaleDateString()}</> : " · does not expire"}
        </p>
      ) : null}
      {verdict.tokenCanWrite ? (
        <p className="text-xs text-warn">This token may also change things in GitLab. A token with only read_api is enough and safer.</p>
      ) : null}
      {verdict.unencrypted ? (
        <p className="text-xs text-warn">The address starts with http://, so the token crosses the network readable. Use https:// if GitLab offers it.</p>
      ) : null}
      {verdict.detail ? (
        <p className="whitespace-pre-line break-words text-xs text-text-faint">
          <Mono>{verdict.detail}</Mono>
        </p>
      ) : null}
    </div>
  );
}

// ---- searching ------------------------------------------------------------------------------------

/**
 * Searches one server's repositories by name, 20 at a time, from three characters on. A pasted
 * address or path is looked up directly. Typing waits for a pause before asking.
 */
function SearchPart({ servers }: { servers: RepositoryServer[] }) {
  const [serverId, setServerId] = useState(servers[0]!.id);
  const server = servers.find((s) => s.id === serverId) ?? servers[0]!;
  const [q, setQ] = useState("");
  const term = useDebounced(q, 400);
  const [page, setPage] = useState(1);
  const found = useRepositorySearch(server.id, term, page);
  const short = term.trim().length < REPOSITORY_SEARCH_MIN_CHARS;
  const data = found.data;
  return (
    <Part id="search" order={0} title="Search" subtitle="Finds repositories by name, or by a pasted address." summary="Repositories by name">
      <div className="space-y-3 p-4 pt-0">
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
                    <Th wide>Description</Th>
                    <Th>Default branch</Th>
                    <Th>Last activity</Th>
                    <Th />
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((r) => (
                    <Tr key={r.id}>
                      <Td>
                        <span className="block font-medium text-text-base">{r.name}</span>
                        <span className="block text-[11px] text-text-faint">{r.path}</span>
                      </Td>
                      <Td title={r.description ?? undefined}>{r.description ?? <span className="text-text-faint">-</span>}</Td>
                      <Td>{r.defaultBranch ? <Mono>{r.defaultBranch}</Mono> : <span className="text-text-faint">-</span>}</Td>
                      <Td title={r.lastActivityAt ?? undefined}>{r.lastActivityAt ? formatRelative(r.lastActivityAt) : "-"}</Td>
                      <Td>
                        <a href={r.webUrl} target="_blank" rel="noreferrer" className="text-xs text-accent hover:underline">
                          Open in GitLab ↗
                        </a>
                      </Td>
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
    </Part>
  );
}
