import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { Link } from "react-router";
import type { RepositoryCheckSettings, RepositoryDiagnosis, RepositoryHitWithLinks, RepositoryServer } from "@sbom/shared";
import {
  useAddRepositoryServer,
  useAcceptSuggestion,
  useRepositoryCheck,
  useRunRepositoryCheck,
  useSaveRepositoryCheckSettings,
  useUnlinkRepository,
  useDismissSuggestion,
  useLinkableProjects,
  useLinkRepository,
  useRemoveRepositoryServer,
  useRepositoryServers,
  useRepositorySuggestions,
  useStartSuggestionScan,
  useTwoRepositoryProjects,
  useTestRepositoryServer,
  useUpdateRepositoryServer,
} from "../../lib/repositories.ts";
import { formatRelative } from "../../lib/format.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import {
  Badge,
  Button,
  Checkbox,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Modal,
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
import { RepositoryFinder, RepositoryStateBadge } from "../../components/RepositoryFinder.tsx";
import { SuggestionReasonBadge } from "../../components/ProjectRepositoriesModal.tsx";
import { ScanDate } from "../../components/ScanDate.tsx";
import { RepositoryLookPart } from "./RepositoryLookPart.tsx";
import { SourcePackagesPart } from "./SourcePackagesPart.tsx";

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
  const known = asked === "search" || asked === "suggestions" || asked === "two-repositories" || asked === "check" || asked === "source" || asked === "repositories" || asked === "add" || list.some((s) => `server:${s.id}` === asked);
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
      <PageHeader title="GitLab" subtitle="Connect GitLab with a read-only token to find repositories by name." />
      {servers.isLoading ? (
        <LoadingBlock />
      ) : servers.error ? (
        <ErrorBanner error={servers.error} onRetry={() => void servers.refetch()} />
      ) : (
        <PartsLayout selected={selected} onSelect={select} label="GitLab">
          {list.length > 0 ? (
            <SearchPart servers={list} />
          ) : (
            <Part id="search" order={0} title="Search" subtitle="Find repositories by name." unavailable="Add a GitLab server first" />
          )}
          {list.length > 0 ? (
            <CheckPart />
          ) : (
            <Part id="check" order={2} title="Scheduled Check" subtitle="Checks linked repositories in GitLab." unavailable="Add a GitLab server first" />
          )}
          {list.length > 0 ? (
            <SourcePackagesPart />
          ) : (
            <Part id="source" order={3} title="Source Packages" subtitle="Reads projects' lock files from GitLab." unavailable="Add a GitLab server first" />
          )}
          {list.length > 0 ? (
            <RepositoryLookPart />
          ) : (
            <Part id="repositories" order={4} title="Repositories" subtitle="Shows which repositories nobody checks." unavailable="Add a GitLab server first" />
          )}
          {list.length > 0 ? <TwoRepositoriesPart /> : null}
          {list.length > 0 ? (
            <SuggestionsPart />
          ) : (
            <Part id="suggestions" order={1} title="Suggestions" subtitle="Repositories projects are probably built from." unavailable="Add a GitLab server first" />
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
            : "A group (best), project or personal access token with read_api, plus read_repository for secret scanning, and the Reporter role. Stored encrypted. Pick a long expiry date: searches stop when it expires."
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
      {verdict.ok && verdict.tokenScopes && !verdict.tokenScopes.some((s) => s === "read_repository" || s === "api") ? (
        <p className="text-xs text-text-muted">Secret scanning also needs read_repository, to download repositories. Without it, everything else works.</p>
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
  const [linking, setLinking] = useState<{ hit: RepositoryHitWithLinks; serverId: string } | null>(null);
  return (
    <Part id="search" order={0} title="Search" subtitle="Finds repositories by name, or by a pasted address, and shows which projects use them." summary="Repositories by name">
      <div className="p-4 pt-0">
        <RepositoryFinder
          servers={servers}
          action={(hit, serverId) => (
            <Button size="sm" onClick={() => setLinking({ hit, serverId })}>
              Link…
            </Button>
          )}
        />
      </div>
      {linking ? <LinkToProjectModal hit={linking.hit} serverId={linking.serverId} onClose={() => setLinking(null)} /> : null}
    </Part>
  );
}

/** Choosing the project a repository is linked to: projects by name, platform-wide. */
function LinkToProjectModal({ hit, serverId, onClose }: { hit: RepositoryHitWithLinks; serverId: string; onClose: () => void }) {
  const [q, setQ] = useState(hit.name);
  const term = useDebounced(q, 250);
  const projects = useLinkableProjects(term);
  const link = useLinkRepository();
  const [done, setDone] = useState<string[]>(hit.linkedTo.map((l) => l.projectId));
  return (
    <Modal open onClose={onClose} title={`Link ${hit.path}`} wide footer={<Button onClick={onClose}>Close</Button>}>
      <div className="space-y-3">
        <p className="text-xs text-text-muted">Choose the project built from this repository. The link is the same in every environment.</p>
        <TextInput value={q} onChange={setQ} placeholder="Project name" ariaLabel="Project name" />
        {link.error ? <FormError error={link.error} /> : null}
        {projects.isLoading ? (
          <LoadingBlock />
        ) : (projects.data ?? []).length === 0 ? (
          <p className="text-sm text-text-muted">{term.trim() ? `No project name contains “${term.trim()}”.` : "Type a project name."}</p>
        ) : (
          <ul className="divide-y divide-border-base rounded-md border border-border-base">
            {projects.data!.map((p) => (
              <li key={p.id} className="flex items-center gap-3 px-3 py-2">
                <span className="min-w-0 flex-1 truncate font-medium text-text-base">{p.name}</span>
                {done.includes(p.id) ? (
                  <span className="text-xs text-text-faint">Linked</span>
                ) : (
                  <Button
                    size="sm"
                    disabled={link.isPending}
                    onClick={() => link.mutate({ projectId: p.id, serverId, repoId: hit.id }, { onSuccess: () => setDone((d) => [...d, p.id]) })}
                  >
                    Link
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Modal>
  );
}

/** How often the linked repositories are checked against GitLab, the last check, and the links with a problem. */
const EVERY: Array<{ value: string; label: string }> = [
  { value: "6", label: "Every 6 hours" },
  { value: "12", label: "Every 12 hours" },
  { value: "24", label: "Every night (24 hours)" },
  { value: "48", label: "Every 2 days" },
  { value: "168", label: "Every week" },
];

/** A coming time as Directory shows its next sync: the day and the time. */
function whenNext(iso: string): string {
  return new Date(iso).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" });
}

function CheckPart() {
  const check = useRepositoryCheck();
  const save = useSaveRepositoryCheckSettings();
  const runNow = useRunRepositoryCheck();
  const unlink = useUnlinkRepository();
  const data = check.data;
  const [draft, setDraft] = useState<RepositoryCheckSettings | null>(null);
  const settings = draft ?? data?.settings ?? null;
  const changed = !!draft && !!data && JSON.stringify(draft) !== JSON.stringify(data.settings);
  const run = data?.lastRun ?? null;
  const problems = data?.problems ?? [];
  const error = save.error ?? runNow.error ?? unlink.error;
  return (
    <Part
      id="check"
      order={2}
      title="Scheduled Check"
      subtitle="Asks GitLab about every linked repository: follows moves and renames, and marks archived, deleted and missing ones."
      summary={
        problems.length > 0 ? (
          <Badge tone="warn">
            {problems.length} problem{problems.length === 1 ? "" : "s"}
          </Badge>
        ) : data ? (
          data.settings.enabled ? (EVERY.find((e) => e.value === String(data.settings.everyHours))?.label ?? "On") : "Off"
        ) : null
      }
      actions={
        <Button size="sm" variant="primary" disabled={runNow.isPending || data?.running} onClick={() => runNow.mutate()}>
          {data?.running ? "Checking…" : "Check Now"}
        </Button>
      }
    >
      <div className="space-y-4 p-4 pt-0">
        {check.isLoading || !settings ? (
          <LoadingBlock />
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
              <Checkbox
                checked={settings.enabled}
                onChange={(enabled) => setDraft({ ...settings, enabled })}
                label="Check on a schedule"
              />
              <Select
                ariaLabel="How often"
                value={String(settings.everyHours)}
                onChange={(v) => setDraft({ ...settings, everyHours: Number(v) })}
                options={EVERY}
                disabled={!settings.enabled}
              />
              <Checkbox
                checked={settings.lookForSuggestions}
                onChange={(lookForSuggestions) => setDraft({ ...settings, lookForSuggestions })}
                label="Then look for suggestions"
              />
              <Button size="sm" disabled={!changed || save.isPending} onClick={() => save.mutate(draft!, { onSuccess: () => setDraft(null) })}>
                Save
              </Button>
            </div>
            <p className="text-xs text-text-muted">
              One request per repository, one at a time. If GitLab suddenly no longer finds half or more of a
              server&apos;s repositories, none is marked gone: the token has more likely lost its access, and the
              result says so.
            </p>
            {data?.running ? (
              <p className="text-sm text-text-muted">Checking…</p>
            ) : run ? (
              <p className="nums text-sm text-text-muted">
                Last check {run.finishedAt ? formatRelative(run.finishedAt) : formatRelative(run.startedAt)}
                {run.trigger === "manual" ? " (Check Now)" : ""}: {run.checked} repositor{run.checked === 1 ? "y" : "ies"} checked,{" "}
                {run.moved} moved, {run.changed} changed state
                {run.suggested !== null ? `, ${run.suggested} new suggestion${run.suggested === 1 ? "" : "s"}` : ""}.
                {data?.nextRunAt ? <span className="text-text-faint"> Next: {whenNext(data.nextRunAt)}.</span> : null}
              </p>
            ) : (
              <p className="text-sm text-text-muted">
                Not checked yet.{data?.nextRunAt ? ` First check: ${whenNext(data.nextRunAt)}.` : ""}
              </p>
            )}
            {run && run.errors.length > 0 ? (
              <ul className="space-y-1 rounded-md border border-warn bg-warn-subtle px-3 py-2 text-sm text-warn">
                {run.errors.map((e, i) => (
                  <li key={i}>
                    <strong className="font-semibold">{e.server}:</strong> {e.message}
                  </li>
                ))}
              </ul>
            ) : null}
            {error ? <FormError error={error} /> : null}

            <div>
              <h3 className="mb-2 text-sm font-semibold text-text-base">Repository Problems</h3>
              {problems.length === 0 ? (
                <p className="text-sm text-text-muted">None: every linked repository was found and is in use.</p>
              ) : (
                <TableWrap>
                  <Table rowPopup={false}>
                    <thead>
                      <tr>
                        <Th wide>Project</Th>
                        <Th wide>Repository</Th>
                        <Th>Problem</Th>
                        <Th>Checked</Th>
                        <Th />
                      </tr>
                    </thead>
                    <tbody>
                      {problems.map((p) => (
                        <Tr key={p.id}>
                          <Td>
                            <Link to={`/projects/${p.projectId}`} className="font-medium text-accent hover:underline">
                              {p.projectName}
                            </Link>
                          </Td>
                          <Td>
                            <a href={p.webUrl} target="_blank" rel="noreferrer" className="text-text-base hover:text-accent hover:underline">
                              {p.path} ↗
                            </a>
                          </Td>
                          <Td>
                            <RepositoryStateBadge state={p.state} />
                          </Td>
                          <Td title={p.checkedAt ?? undefined}>{p.checkedAt ? formatRelative(p.checkedAt) : "-"}</Td>
                          <Td>
                            <Button size="sm" variant="ghost" disabled={unlink.isPending} onClick={() => unlink.mutate(p.id)}>
                              Unlink
                            </Button>
                          </Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              )}
            </div>
          </>
        )}
      </div>
    </Part>
  );
}

/** What the platform proposes to link: from what pipelines send, or a same-name repository with the last built commit. */
/**
 * Projects whose builds named more than one repository: usually two pipelines uploading under one
 * name. Shown only when there is one, which needs pipelines that send repository_id or repository_url.
 */
/** What a pipeline sent, as path and server: "https://host/group/name.git" or a bare id. */
function sentPath(sent: string): { path: string; host: string | null } {
  try {
    const u = new URL(sent.replace(/^git@([^:]+):/i, "https://$1/"));
    return { path: u.pathname.replace(/^\/+|\/+$/g, "").replace(/\.git$/i, "") || sent, host: u.host };
  } catch {
    return { path: /^\d+$/.test(sent) ? `Repository id ${sent}` : sent, host: null };
  }
}

function TwoRepositoriesPart() {
  const found = useTwoRepositoryProjects();
  const list = found.data ?? [];
  if (list.length === 0) return null;
  return (
    <Part
      id="two-repositories"
      order={1}
      title="One Project, Two Repositories"
      subtitle="Builds of one project named more than one repository in the last 90 days."
      summary={<Badge tone="warn">{list.length}</Badge>}
    >
      <div className="space-y-3 p-4 pt-0">
        <p className="text-xs text-text-muted">
          Usually two pipelines upload under the same project name, so their packages and findings mix. Rename the
          app_name in one of the pipelines, or link the project to the right repository.
        </p>
        <ul className="space-y-3">
          {list.map((p) => (
            <li key={p.projectId} className="rounded-md border border-border-base">
              <div className="flex flex-wrap items-baseline gap-x-2 border-b border-border-base bg-bg-subtle px-3 py-2">
                <Link to={`/projects/${p.projectId}`} className="font-medium text-accent hover:underline">
                  {p.projectName}
                </Link>
                <span className="text-xs text-text-faint">builds came from {p.repositories.length} repositories</span>
              </div>
              <ul className="divide-y divide-border-base">
                {p.repositories.map((r) => (
                  <li key={r.repository} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2">
                    <div className="min-w-0 flex-1" title={r.repository}>
                      <span className="block break-all text-text-base">{sentPath(r.repository).path}</span>
                      {sentPath(r.repository).host ? (
                        <span className="block text-[11px] text-text-faint">{sentPath(r.repository).host}</span>
                      ) : null}
                    </div>
                    <span className="text-xs text-text-muted">{r.environments.join(", ")}</span>
                    <span className="text-xs text-text-muted">
                      last build <ScanDate iso={r.lastBuildAt} />
                    </span>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      </div>
    </Part>
  );
}

/** Suggestions by project, in the order the server gives (each project's best first). */
function groupByProject<T extends { projectId: string; projectName: string }>(list: readonly T[]) {
  const groups: Array<{ projectId: string; projectName: string; items: T[] }> = [];
  for (const s of list) {
    const last = groups[groups.length - 1];
    if (last && last.projectId === s.projectId) last.items.push(s);
    else groups.push({ projectId: s.projectId, projectName: s.projectName, items: [s] });
  }
  return groups;
}

function SuggestionsPart() {
  const suggestions = useRepositorySuggestions();
  const start = useStartSuggestionScan();
  const accept = useAcceptSuggestion();
  const dismiss = useDismissSuggestion();
  const list = suggestions.data?.suggestions ?? [];
  const scan = suggestions.data?.scan;
  const error = start.error ?? accept.error ?? dismiss.error;
  return (
    <Part
      id="suggestions"
      order={1}
      title="Suggestions"
      subtitle="Projects and the repository they are probably built from. Nothing is linked until you say so."
      summary={list.length > 0 ? <Badge tone="info">{list.length} waiting</Badge> : "None waiting"}
      actions={
        <Button size="sm" variant="primary" disabled={start.isPending || scan?.running} onClick={() => start.mutate()}>
          {scan?.running ? "Looking…" : "Look for Suggestions"}
        </Button>
      }
    >
      <div className="space-y-3 p-4 pt-0">
        <p className="text-xs text-text-muted">
          Looks at every project without a repository. First the repository its pipeline sends (repository_id or
          repository_url). Otherwise the project&apos;s name and aliases are compared with every repository GitLab lists
          (the list is fetched once a day): up to three per project, the same name first, then a name that contains
          the other, then one a letter or two apart. When a build sent a commit, only repositories holding it are
          kept. Linking one removes the project&apos;s other suggestions. Point at a reason to read it in full.
        </p>
        {scan?.running ? (
          <p className="nums text-sm text-text-muted">
            Looking: {scan.done.toLocaleString()} of {scan.total.toLocaleString()} projects, {scan.found} found.
          </p>
        ) : scan?.finishedAt ? (
          <p className="nums text-xs text-text-faint">
            Last look {formatRelative(scan.finishedAt)}: {scan.done.toLocaleString()} of {scan.total.toLocaleString()} projects, {scan.found} new.
          </p>
        ) : null}
        {scan?.error ? <p className="text-sm text-danger">Stopped early: {scan.error}</p> : null}
        {error ? <FormError error={error} /> : null}
        {suggestions.isLoading ? (
          <LoadingBlock />
        ) : list.length === 0 ? (
          <p className="text-sm text-text-muted">Nothing waiting.</p>
        ) : (
          <ul className="space-y-3">
            {groupByProject(list).map(({ projectId, projectName, items }) => (
              <li key={projectId} className="rounded-md border border-border-base">
                <div className="flex flex-wrap items-baseline gap-x-2 border-b border-border-base bg-bg-subtle px-3 py-2">
                  <Link to={`/projects/${projectId}`} className="font-medium text-accent hover:underline">
                    {projectName}
                  </Link>
                  <span className="text-xs text-text-faint">
                    {items.length === 1 ? "1 possible repository" : `${items.length} possible repositories, best first: link the right one`}
                  </span>
                </div>
                <ul className="divide-y divide-border-base">
                  {items.map((s) => (
                    <li key={s.id} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2">
                      <div className="min-w-0 flex-1">
                        <a href={s.webUrl} target="_blank" rel="noreferrer" className="break-all text-text-base hover:text-accent hover:underline">
                          {s.path} ↗
                        </a>
                        {new Set(list.map((x) => x.serverId)).size > 1 ? (
                          <span className="block text-[11px] text-text-faint">{s.serverName}</span>
                        ) : null}
                      </div>
                      <SuggestionReasonBadge s={s} />
                      <span className="flex gap-1.5">
                        <Button size="sm" variant="primary" disabled={accept.isPending} onClick={() => accept.mutate(s.id)}>
                          Link
                        </Button>
                        <Button size="sm" variant="ghost" disabled={dismiss.isPending} onClick={() => dismiss.mutate(s.id)}>
                          Dismiss
                        </Button>
                      </span>
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Part>
  );
}
