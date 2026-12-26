import { useState } from "react";
import { Link } from "react-router";
import { LOOK_MAX_REQUESTS, PACKAGES_MAX_REQUESTS, REPOSITORY_SEARCH_MIN_CHARS, type RepositoryGroup, type RepositoryLookSettings, type RepositoryLookStatus, type RepositoryPackagesSettings } from "@sbom/shared";
import { Part } from "../../components/PartsLayout.tsx";
import { Badge, Button, Checkbox, ErrorBanner, FormError, LoadingBlock, Select, TextInput } from "../../components/ui.tsx";
import { formatDayMonthYearTime, formatNumber } from "../../lib/format.ts";
import { useRepositoryServers } from "../../lib/repositories.ts";
import { useLookGroups, useLookNow, useLookStatus, useSaveLookSettings } from "../../lib/repository-look.ts";
import { useRepositoryPackagesStatus, useSaveRepositoryPackages } from "../../lib/repository-packages.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { Note } from "./AdminRepositoryListPage.tsx";

const HOURS = Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, "0")}:00` }));
const plural = (n: number, one: string, many: string) => `${formatNumber(n)} ${n === 1 ? one : many}`;

/** Administration > GitLab > Repositories: which repositories are looked at, and when. Off after an upgrade. */
export function RepositoryLookPart() {
  const status = useLookStatus();
  const s = status.data;
  const mode = s?.settings.mode;
  return (
    <Part
      id="repositories"
      order={4}
      title="Repositories"
      subtitle="Shows which repositories nobody checks, and what their Dockerfiles start from."
      summary={!s ? null : mode === "off" ? "Off" : mode === "all" ? "Every repository" : plural(s.settings.groups.length, "group", "groups")}
    >
      <div className="p-4 pt-0">
        {status.error ? <ErrorBanner error={status.error} onRetry={() => void status.refetch()} /> : null}
        {s ? <Settings status={s} /> : status.error ? null : <LoadingBlock />}
      </div>
      {s ? <PackagesSettings lookOn={s.settings.mode !== "off"} /> : null}
    </Part>
  );
}

/** The packages of repositories no project checks: a switch of its own, below. Read in the same round. */
function PackagesSettings({ lookOn }: { lookOn: boolean }) {
  const status = useRepositoryPackagesStatus();
  const save = useSaveRepositoryPackages();
  const [draft, setDraft] = useState<RepositoryPackagesSettings["mode"] | null>(null);
  const s = status.data;
  const mode = draft ?? s?.settings.mode ?? "off";
  const option = (value: RepositoryPackagesSettings["mode"], title: string, help: string) => (
    <label className="flex items-start gap-2">
      <input type="radio" name="repository-packages" disabled={!lookOn} checked={mode === value} onChange={() => setDraft(value)} className="mt-1" />
      <span className={lookOn ? "" : "text-text-muted"}>
        {title}
        <span className="block text-xs text-text-muted">{help}</span>
      </span>
    </label>
  );
  const more = s && s.packagesOfProjects > 0 ? (s.onlyInRepositories / s.packagesOfProjects) * 100 : 0;
  return (
    <section aria-labelledby="repository-packages" className="space-y-4 border-t border-border-base p-4 text-sm">
      <div>
        <h3 id="repository-packages" className="font-semibold text-text-base">
          Packages of Repositories
        </h3>
        <p className="text-xs text-text-muted">Checks the packages of repositories that no project checks, from their lock files. Only administrators see them.</p>
      </div>
      {status.error ? <ErrorBanner error={status.error} onRetry={() => void status.refetch()} /> : !s ? <LoadingBlock /> : (
        <>
          {lookOn ? null : (
            <Note tone="info" title="Switch on Repositories first">
              The packages are read in the same round.
            </Note>
          )}
          <fieldset className="flex flex-col gap-3">
            <legend className="mb-1 text-xs font-medium text-text-muted">Whose packages to read</legend>
            {option("off", "None", "Nothing new is read. What was found before is kept, and still checked.")}
            {option("chosen", "Only the repositories you choose", "Choose them in the list, one or many at a time.")}
            {option("all", "Every repository with no sign of a check", "New ones are added by themselves. “Probably checked” ones are left out until you say the suggestion is wrong.")}
          </fieldset>
          {mode !== "off" ? (
            <p className="text-xs text-text-muted">
              Read: package-lock.json, yarn.lock, pnpm-lock.yaml and composer.lock, on the newest commit of the default branch. Development packages are left out. At most {PACKAGES_MAX_REQUESTS} more requests for one repository.
            </p>
          ) : null}
          {s.repositories > 0 || s.packages > 0 ? (
            <Note tone="info" title={`${plural(s.repositories, "repository", "repositories")}, ${plural(s.packages, "package", "packages")}`}>
              {formatNumber(s.onlyInRepositories)} of them {s.onlyInRepositories === 1 ? "was" : "were"} never in a project&apos;s build. They add {more > 0 && more < 1 ? "less than 1" : `about ${Math.round(more)}`}% to what the scanners check. Packages of builds go first.
            </Note>
          ) : null}
          <FormError error={save.error} />
          <div className="flex flex-wrap items-center gap-3">
            <Button variant="primary" disabled={!lookOn || draft === null || draft === s.settings.mode || save.isPending} onClick={() => save.mutate({ mode }, { onSuccess: () => setDraft(null) })}>
              {save.isPending ? "Saving…" : "Save"}
            </Button>
          </div>
        </>
      )}
    </section>
  );
}

function Settings({ status }: { status: RepositoryLookStatus }) {
  const save = useSaveLookSettings();
  const now = useLookNow();
  const [draft, setDraft] = useState<RepositoryLookSettings | null>(null);
  const v = draft ?? status.settings;
  const set = (patch: Partial<RepositoryLookSettings>) => setDraft({ ...v, ...patch });
  const changed = JSON.stringify(v) !== JSON.stringify(status.settings);
  const on = v.mode !== "off";
  const windowOn = v.windowStartHour !== null;
  const busy = status.rounds.some((r) => r.running || r.waiting);
  const archived = status.rounds.reduce((n, r) => n + (r.archived ?? 0), 0);
  const outside = status.linkedOutside;
  const last = status.rounds.filter((r) => r.finishedAt !== null).sort((a, b) => b.finishedAt!.localeCompare(a.finishedAt!))[0];
  const option = (mode: RepositoryLookSettings["mode"], title: string, help: string) => (
    <label className="flex items-start gap-2">
      <input type="radio" name="repository-look" checked={v.mode === mode} onChange={() => set({ mode })} className="mt-1" />
      <span>
        {title}
        <span className="block text-xs text-text-muted">{help}</span>
      </span>
    </label>
  );
  return (
    <div className="space-y-5 text-sm">
      <fieldset className="flex flex-col gap-3">
        <legend className="mb-1 text-xs font-medium text-text-muted">Which repositories to look at</legend>
        {option("off", "None", "Nothing is read from GitLab. What was found before is kept.")}
        {option("groups", "Linked repositories, and these GitLab groups", "Subgroups are included, and repositories added to a group later.")}
        {v.mode === "groups" ? <Groups groups={v.groups} status={status} onChange={(groups) => set({ groups })} /> : null}
        {option("all", "Every repository the token can read", "On a large server the first round takes hours.")}
      </fieldset>
      {on ? (
        <>
          <Note tone="info" title="Linked repositories are always looked at while this is on">
            {v.mode === "groups" ? "Also when they are outside the chosen groups. " : "Also when they are personal repositories. "}
            {!changed && outside.count > 0
              ? `${plural(outside.count, "is", "are")}: ${outside.paths.join(", ")}${outside.count > outside.paths.length ? " and others" : ""}. `
              : null}
            Their project pages show the Dockerfile.
          </Note>
          {v.mode === "all" ? (
            <div>
              <Checkbox label="Personal repositories too" checked={v.personal} onChange={(personal) => set({ personal })} />
              <p className="ml-5 text-xs text-text-muted">
                {status.personal > 0 ? `${plural(status.personal, "is", "are")} ${v.personal ? "included" : "left out"}. ` : ""}Archived ones are never looked at{archived > 0 ? ` (${formatNumber(archived)})` : ""}.
              </p>
            </div>
          ) : null}
          <fieldset className="flex flex-col gap-3">
            <legend className="mb-1 text-xs font-medium text-text-muted">When</legend>
            <Checkbox
              label="Only in a time window"
              checked={windowOn}
              onChange={(yes) => set(yes ? { windowStartHour: 20, windowEndHour: 6 } : { windowStartHour: null, windowEndHour: null })}
            />
            {windowOn ? (
              <div className="ml-5 flex flex-wrap items-center gap-2">
                <span className="text-text-muted">From</span>
                <Select ariaLabel="Window starts" value={String(v.windowStartHour)} onChange={(h) => set({ windowStartHour: Number(h) })} options={HOURS} />
                <span className="text-text-muted">to</span>
                <Select ariaLabel="Window ends" value={String(v.windowEndHour)} onChange={(h) => set({ windowEndHour: Number(h) })} options={HOURS} />
                <span className="text-xs text-text-muted">server time (UTC)</span>
              </div>
            ) : null}
            <p className="text-xs text-text-muted">Once a day. A repository without a new commit is not read again. “Look now” starts at once.</p>
          </fieldset>
          <p className="text-xs text-text-muted">
            One request at a time, at most {LOOK_MAX_REQUESTS} for one repository. New builds always go first.
            {last ? ` Last round: ${formatDayMonthYearTime(last.finishedAt)}, ${plural(last.looked, "repository", "repositories")}, ${plural(last.requests, "request", "requests")}.` : ""}
          </p>
        </>
      ) : null}
      <FormError error={save.error ?? now.error} />
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" disabled={!changed || save.isPending} onClick={() => save.mutate(v, { onSuccess: () => setDraft(null) })}>
          {save.isPending ? "Saving…" : "Save"}
        </Button>
        {status.settings.mode !== "off" ? (
          <Button disabled={changed || busy || now.isPending} onClick={() => now.mutate()}>
            {busy ? "Looking…" : "Look now"}
          </Button>
        ) : null}
        <Link to="/admin/repository-list" className="text-accent hover:underline">
          Open the list
        </Link>
        {status.rounds.some((r) => r.problem === "token") ? <Badge tone="danger">GitLab refused the token</Badge> : null}
      </div>
    </div>
  );
}

function Groups({ groups, status, onChange }: { groups: RepositoryGroup[]; status: RepositoryLookStatus; onChange: (next: RepositoryGroup[]) => void }) {
  const servers = useRepositoryServers().data ?? [];
  const [chosen, setChosen] = useState("");
  const server = servers.find((s) => s.id === chosen) ?? servers[0];
  const [q, setQ] = useState("");
  const term = useDebounced(q, 400);
  const found = useLookGroups(server?.id ?? null, term);
  const taken = (g: { id: number; path: string }) =>
    groups.some((x) => x.serverId === server?.id && x.id === g.id) ? "chosen" : groups.some((x) => x.serverId === server?.id && g.path.startsWith(`${x.path}/`)) ? "already included" : null;
  const counted = status.rounds.some((r) => r.startedAt !== null);
  return (
    <div className="ml-6 flex flex-col gap-3 rounded-lg border border-border-base p-3">
      {groups.length === 0 ? (
        <p className="text-xs text-text-muted">No group chosen yet: only linked repositories are looked at.</p>
      ) : (
        <ul className="divide-y divide-border-base">
          {groups.map((g) => {
            const n = status.groupCounts.find((c) => c.serverId === g.serverId && c.id === g.id);
            return (
              <li key={`${g.serverId}:${g.id}`} className="flex items-center justify-between gap-3 py-2 first:pt-0">
                <span className="min-w-0">
                  <span className="block break-all font-medium">{g.path}</span>
                  <span className="block text-xs text-text-muted">
                    {servers.length > 1 ? `${servers.find((s) => s.id === g.serverId)?.name ?? "A server no longer connected"} · ` : ""}
                    {n && counted ? plural(n.repositories, "repository", "repositories") : "counted in the next round"}
                  </span>
                </span>
                <Button size="sm" onClick={() => onChange(groups.filter((x) => x !== g))}>
                  Remove
                </Button>
              </li>
            );
          })}
        </ul>
      )}
      {groups.length >= 50 ? (
        <p className="text-xs text-text-muted">50 groups at most. Choose a group higher up instead.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          {servers.length > 1 && server ? <Select ariaLabel="GitLab server" value={server.id} onChange={setChosen} options={servers.map((s) => ({ value: s.id, label: s.name }))} /> : null}
          <div className="min-w-0 flex-1">
            <TextInput value={q} onChange={setQ} placeholder="Add a group: type a part of its name" ariaLabel="Add a GitLab group" />
          </div>
        </div>
      )}
      {term.trim().length < REPOSITORY_SEARCH_MIN_CHARS || groups.length >= 50 ? null : found.isLoading ? (
        <p className="text-xs text-text-muted">Searching…</p>
      ) : found.error ? (
        <FormError error={found.error} />
      ) : (found.data ?? []).length === 0 ? (
        <p className="text-xs text-text-muted">No group name contains “{term.trim()}”, or the token cannot see it.</p>
      ) : (
        <ul className="max-h-56 divide-y divide-border-base overflow-y-auto rounded-md border border-border-base">
          {(found.data ?? []).map((g) => (
            <li key={g.id}>
              <button
                type="button"
                disabled={taken(g) !== null}
                onClick={() => {
                  onChange([...groups, { serverId: server!.id, id: g.id, path: g.path }]);
                  setQ("");
                }}
                className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left hover:bg-bg-subtle disabled:cursor-default disabled:hover:bg-transparent"
              >
                <span className="break-all">{g.path}</span>
                <span className="shrink-0 text-xs text-text-muted">{taken(g) ?? "Add"}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
