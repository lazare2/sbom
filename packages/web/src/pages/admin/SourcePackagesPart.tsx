import { useState } from "react";
import { Link } from "react-router";
import type { SourceMode, SourceNotLinkedRow, SourceOverview, SourceState } from "@sbom/shared";
import { formatNumber } from "../../lib/format.ts";
import { projectPath } from "../../lib/projectPaths.ts";
import { useLinkableProjects } from "../../lib/repositories.ts";
import {
  useAcceptLinks,
  useRetrySource,
  useSaveSourceSettings,
  useSourceAttention,
  useSourceNotLinked,
  useSourceOverview,
  useTestSourceAccess,
} from "../../lib/source.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { BuildPackagesSettings } from "./BuildPackagesSettings.tsx";
import { SourceTextField } from "../../components/SourcePackages.tsx";
import { Part } from "../../components/PartsLayout.tsx";
import { Badge, Button, Checkbox, ErrorBanner, FormError, LoadingBlock, Select, Table, TableWrap, Td, TextInput, Th, Tr } from "../../components/ui.tsx";

const MODES: Array<{ value: SourceMode; label: string }> = [
  { value: "off", label: "Off" },
  { value: "chosen", label: "Chosen projects" },
  { value: "all", label: "All projects" },
];

/** In the order of the lists: what is known, what needs somebody, what is open. */
const STATES: Array<{ state: SourceState; label: string }> = [
  { state: "read", label: "Read" },
  { state: "no_front_end", label: "Nothing to read" },
  { state: "checking", label: "Checking" },
  { state: "choose", label: "Choose a lock file" },
  { state: "different_repository", label: "Different repository" },
  { state: "failed", label: "Could not be read" },
  { state: "no_lock_file", label: "No lock file" },
  { state: "not_checked", label: "Not checked" },
];

const why = (s: NonNullable<SourceNotLinkedRow["suggestion"]>) =>
  s.reason === "ci" ? "Named by its builds" : `${s.sameName ? "Same name" : "Similar name"}${s.reason === "name_and_commit" ? ", holds the commit" : ""}`;

/** Administration > GitLab > Source Packages: the switch, the token's rights, and which builds need somebody. */
export function SourcePackagesPart() {
  const overview = useSourceOverview();
  const attention = useSourceAttention();
  const data = overview.data;
  const waiting = attention.data?.length ?? 0;
  return (
    <Part
      id="source"
      order={3}
      title="Source Packages"
      subtitle="Reads each project's npm, Yarn or pnpm lock file from its linked repository, at the build's commit, and adds those packages to the build. Uploads never wait for it."
      summary={
        waiting > 0 ? (
          <Badge tone="warn">{waiting} to look at</Badge>
        ) : data ? (
          MODES.find((m) => m.value === data.mode)?.label
        ) : null
      }
    >
      <div className="space-y-6 p-4 pt-0">
        {overview.error ? <ErrorBanner error={overview.error} onRetry={() => void overview.refetch()} /> : null}
        {!data ? (
          <LoadingBlock />
        ) : (
          <>
            <Settings overview={data} />
            <TokenTest />
            <States overview={data} />
            <Attention />
            {data.mode === "off" ? null : <NotLinked />}
            <BuildPackagesSettings />
          </>
        )}
      </div>
    </Part>
  );
}

const Heading = ({ children }: { children: React.ReactNode }) => <h3 className="mb-2 text-sm font-semibold text-text-base">{children}</h3>;

function Settings({ overview }: { overview: SourceOverview }) {
  const save = useSaveSourceSettings();
  const [draft, setDraft] = useState<{ mode: SourceMode; projects: SourceOverview["projects"] } | null>(null);
  const { mode, projects } = draft ?? overview;
  const [q, setQ] = useState("");
  const found = useLinkableProjects(useDebounced(q, 250));
  const set = (patch: Partial<{ mode: SourceMode; projects: SourceOverview["projects"] }>) => setDraft({ mode, projects, ...patch });
  const ids = (list: SourceOverview["projects"]) => list.map((p) => p.id).sort().join();
  const changed = mode !== overview.mode || (mode === "chosen" && ids(projects) !== ids(overview.projects));
  const hits = (found.data ?? []).filter((p) => !projects.some((x) => x.id === p.id)).slice(0, 8);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-sm text-text-base">Read source packages</span>
        <div className="w-44">
          <Select ariaLabel="Read source packages" value={mode} onChange={(m) => set({ mode: m })} options={MODES} />
        </div>
        <Button
          size="sm"
          variant="primary"
          disabled={!changed || save.isPending}
          onClick={() => save.mutate({ mode, ...(mode === "chosen" ? { projectIds: projects.map((p) => p.id) } : {}) }, { onSuccess: () => setDraft(null) })}
        >
          {save.isPending ? "Saving…" : "Save"}
        </Button>
      </div>
      {mode === "chosen" ? (
        <div className="space-y-2 rounded-md border border-border-base p-3">
          <div className="flex flex-wrap gap-1.5">
            {projects.length === 0 ? <span className="text-xs text-text-muted">No project chosen yet. Type a name below.</span> : null}
            {projects.map((p) => (
              <span key={p.id} className="inline-flex items-center gap-1 rounded bg-neutral-subtle px-2 py-0.5 text-xs text-text-base">
                {p.name}
                <button
                  type="button"
                  aria-label={`Remove ${p.name}`}
                  className="text-text-faint hover:text-danger"
                  onClick={() => set({ projects: projects.filter((x) => x.id !== p.id) })}
                >
                  ×
                </button>
              </span>
            ))}
          </div>
          <TextInput value={q} onChange={setQ} placeholder="Add a project by name" ariaLabel="Add a project by name" />
          {q.trim() && hits.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {hits.map((p) => (
                <Button key={p.id} size="sm" onClick={() => set({ projects: [...projects, p] })}>
                  + {p.name}
                </Button>
              ))}
            </div>
          ) : q.trim() && found.data ? (
            <p className="text-xs text-text-muted">No other project name contains “{q.trim()}”.</p>
          ) : null}
        </div>
      ) : null}
      <p className="text-xs text-text-muted">
        Only repositories linked to a project are read, only at the exact commit of the build, and only the lock file and its package.json.
        Builds uploaded from now on are read; for an earlier one, use “Check source now” on the project&apos;s page. Switching this off stops
        new reading and keeps what was stored.
      </p>
      <FormError error={save.error} />
    </div>
  );
}

function TokenTest() {
  const test = useTestSourceAccess();
  return (
    <div>
      <div className="flex flex-wrap items-center gap-3">
        <Button size="sm" disabled={test.isPending} onClick={() => test.mutate()}>
          {test.isPending ? "Testing…" : "Test file access"}
        </Button>
        <span className="text-xs text-text-muted">Tries whether each server&apos;s token may list and download files.</span>
      </div>
      <FormError error={test.error} />
      {test.data ? (
        <ul className="mt-2 divide-y divide-border-base rounded-md border border-border-base">
          {test.data.map((t) => (
            <li key={t.serverId} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm">
              <Badge tone={t.canList && t.canDownload !== false ? "ok" : t.canList === null ? "neutral" : "danger"}>
                {t.canList && t.canDownload !== false ? "Can read files" : t.canList === null ? "Not tested" : "Cannot read files"}
              </Badge>
              <span className="font-medium text-text-base">{t.serverName}</span>
              <span className="text-xs text-text-muted">{t.message}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function States({ overview }: { overview: SourceOverview }) {
  return (
    <div>
      <Heading>Current Builds</Heading>
      <TableWrap>
        <Table rowPopup={false}>
          <thead>
            <tr>
              <Th fit>State</Th>
              {overview.environments.map((e) => (
                <Th key={e.id} align="right">
                  {e.name}
                </Th>
              ))}
            </tr>
          </thead>
          <tbody>
            {STATES.map(({ state, label }) => (
              <Tr key={state}>
                <Td>{label}</Td>
                {overview.environments.map((e) => (
                  <Td key={e.id} align="right" className={`nums ${e.states[state] === 0 ? "text-text-faint" : ""}`}>
                    {formatNumber(e.states[state])}
                  </Td>
                ))}
              </Tr>
            ))}
          </tbody>
        </Table>
      </TableWrap>
    </div>
  );
}

/** Current builds in the three states somebody has to act on. */
function Attention() {
  const attention = useSourceAttention();
  const retry = useRetrySource();
  const list = attention.data ?? [];
  const failed = list.filter((r) => r.status.state === "failed").length;
  return (
    <div>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <Heading>To Look At</Heading>
        {failed > 0 ? (
          <Button size="sm" disabled={retry.isPending} onClick={() => retry.mutate()}>
            Try all failed again ({failed})
          </Button>
        ) : null}
      </div>
      <FormError error={retry.error} />
      {attention.isLoading ? (
        <LoadingBlock />
      ) : list.length === 0 ? (
        <p className="text-sm text-text-muted">Nothing: no current build needs a choice, a link or another try.</p>
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th wide>Project</Th>
                <Th>Environment</Th>
                <Th>Build</Th>
                <Th>Source</Th>
                <Th wide>Why</Th>
              </tr>
            </thead>
            <tbody>
              {list.map((r) => (
                <Tr key={r.scanId}>
                  <Td>
                    <Link to={projectPath(r.projectId, r.environmentId)} className="font-medium text-accent hover:underline">
                      {r.projectName}
                    </Link>
                  </Td>
                  <Td>{r.environmentName}</Td>
                  <Td>
                    <Link to={`/scans/${r.scanId}`} className="text-accent hover:underline">
                      {r.buildNumber ?? "Open"}
                    </Link>
                  </Td>
                  <Td>
                    <SourceTextField status={r.status} />
                  </Td>
                  <Td title={r.status.why ?? undefined}>{r.status.why ?? "-"}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
    </div>
  );
}

/** Projects not read because no repository is linked; proposed links are approved many at once. */
function NotLinked() {
  const query = useSourceNotLinked();
  const accept = useAcceptLinks();
  const [picked, setPicked] = useState<string[]>([]);
  const list = query.data ?? [];
  const proposed = list.filter((p): p is SourceNotLinkedRow & { suggestion: NonNullable<SourceNotLinkedRow["suggestion"]> } => p.suggestion !== null);
  const without = list.filter((p) => p.suggestion === null);
  const chosen = proposed.filter((p) => picked.includes(p.suggestion.id)).map((p) => p.suggestion.id);
  const named = proposed.filter((p) => p.suggestion.reason === "ci").map((p) => p.suggestion.id);
  if (query.isLoading) return <LoadingBlock />;
  return (
    <div className="space-y-3">
      <div>
        <Heading>No Repository Linked ({formatNumber(list.length)})</Heading>
        <p className="text-xs text-text-muted">
          {list.length === 0 ? "Every project with a build has a linked repository." : "These projects are not checked. Tick the proposed links that are right and approve them together."}
        </p>
      </div>
      <FormError error={query.error ?? accept.error} />
      {accept.data ? (
        <p className="text-sm text-text-muted">
          {formatNumber(accept.data.linked)} linked.
          {accept.data.failed.length > 0 ? (
            <span className="text-warn">
              {" "}
              {formatNumber(accept.data.failed.length)} not linked: {accept.data.failed.map((f) => `${f.project} (${f.message})`).join("; ")}
            </span>
          ) : null}
        </p>
      ) : null}
      {proposed.length > 0 ? (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="primary" disabled={chosen.length === 0 || accept.isPending} onClick={() => accept.mutate(chosen, { onSuccess: () => setPicked([]) })}>
              {accept.isPending ? "Linking…" : `Link selected (${chosen.length})`}
            </Button>
            {named.length > 0 ? (
              <Button size="sm" onClick={() => setPicked(named)}>
                Select those named by their builds ({named.length})
              </Button>
            ) : null}
            <Button size="sm" variant="ghost" onClick={() => setPicked(chosen.length === proposed.length ? [] : proposed.map((p) => p.suggestion.id))}>
              {chosen.length === proposed.length ? "Clear" : "Select all"}
            </Button>
          </div>
          <ul className="max-h-96 divide-y divide-border-base overflow-y-auto rounded-md border border-border-base">
            {proposed.map(({ projectId, projectName, suggestion }) => (
              <li key={projectId} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2">
                <Checkbox
                  checked={picked.includes(suggestion.id)}
                  onChange={(on) => setPicked((p) => (on ? [...p, suggestion.id] : p.filter((x) => x !== suggestion.id)))}
                  label={projectName}
                />
                <span className="min-w-0 flex-1 text-sm break-all text-text-base">{suggestion.path}</span>
                <span className="text-xs text-text-faint">{why(suggestion)}</span>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {without.length > 0 ? (
        <p className="text-xs text-text-muted">
          Without a proposal ({formatNumber(without.length)}):{" "}
          {without.slice(0, 50).map((p, i) => (
            <span key={p.projectId}>
              {i > 0 ? ", " : ""}
              <Link to={`/projects/${p.projectId}`} className="text-accent hover:underline">
                {p.projectName}
              </Link>
            </span>
          ))}
          {without.length > 50 ? ` and ${formatNumber(without.length - 50)} more` : ""}. Link them on their pages, or with Suggestions.
        </p>
      ) : null}
    </div>
  );
}
