import { useState } from "react";
import { Link } from "react-router";
import {
  checkedStateLabel,
  goneHelp,
  goneLabel,
  lookStateLabel,
  repositoryCheckedStates,
  repositoryLanguages,
  repositoryListSorts,
  repositoryPackagesFilters,
  sortDirections,
  type RepositoryCheckedState,
  type RepositoryDetails,
  type RepositoryListRow,
  type RepositoryLookStatus,
  type RepositoryPackagesFilter,
  type RepositoryPackagesStatus,
  type RepositoryRound,
} from "@sbom/shared";
import { ImageName, ImageSupport } from "../../components/BaseImages.tsx";
import { ExportTableButton, exportDate, fetchAllPages } from "../../components/ExportTable.tsx";
import { suggestionReason } from "../../components/ProjectRepositoriesModal.tsx";
import {
  Badge,
  Button,
  Card,
  Checkbox,
  EmptyState,
  ErrorBanner,
  Field,
  FormError,
  LoadingBlock,
  Modal,
  Mono,
  PageHeader,
  Pagination,
  Select,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../../components/ui.tsx";
import { formatDayMonthYear, formatDayMonthYearTime, formatNumber, shortSha } from "../../lib/format.ts";
import { useStartSuggestionScan } from "../../lib/repositories.ts";
import { LOOK, useLinkProbable, useLookNow, useLookStatus, useNotThisProject, useRepositoryDetails, useRepositoryList, useStopLook } from "../../lib/repository-look.ts";
import { useChooseRepositories, useRepositoryPackagesStatus } from "../../lib/repository-packages.ts";
import { PackagesCell, packagesPage, packagesText, packagesWord } from "./RepositoryPackagesCell.tsx";
import { readEnum, readNumber, readString, useUrlState } from "../../lib/useUrlState.ts";

const SHOW = ["", ...repositoryCheckedStates, "waiting", "gone"] as const;
const LANGUAGES = ["", ...repositoryLanguages] as const;
const PACKAGES = ["", ...repositoryPackagesFilters] as const;
const PACKAGES_LABEL: Record<RepositoryPackagesFilter, string> = {
  malicious: "Malicious package",
  vulnerable: "With vulnerabilities",
  no_lock_file: "No lock file",
  not_read: "Could not be read",
  waiting: "Waiting to be read",
  not_chosen: "Not chosen",
};

const spec = {
  defaults: {
    q: "",
    show: "" as (typeof SHOW)[number],
    group: "",
    language: "" as (typeof LANGUAGES)[number],
    ended: "" as "" | "true",
    packages: "" as (typeof PACKAGES)[number],
    sortBy: "path" as (typeof repositoryListSorts)[number],
    sortDir: "asc" as (typeof sortDirections)[number],
    page: 1,
    repo: "",
  },
  parse: (p: URLSearchParams) => ({
    q: readString(p, "q"),
    show: readEnum(p, "show", SHOW, ""),
    group: readString(p, "group"),
    language: readEnum(p, "language", LANGUAGES, ""),
    ended: readEnum(p, "ended", ["", "true"] as const, ""),
    packages: readEnum(p, "packages", PACKAGES, ""),
    sortBy: readEnum(p, "sortBy", repositoryListSorts, "path"),
    sortDir: readEnum(p, "sortDir", sortDirections, "asc"),
    page: readNumber(p, "page", 1),
    repo: readString(p, "repo"),
  }),
};

export const TONE: Record<RepositoryCheckedState, "ok" | "info" | "warn" | "neutral"> = { checked: "ok", linked: "info", probably: "warn", none: "neutral", unknown: "neutral" };
const REASON = { ci: "a build named this repository", name_and_commit: "same name, and it holds the last built commit" } as const;
const reasonOf = (p: RepositoryListRow["probably"][number]) =>
  p.reason === "name" ? ((p.match ?? "exact") === "exact" ? "same name as the project" : "similar name") : REASON[p.reason];
const settingsPage = "/admin/repositories?part=repositories";

/** Administration > Repositories: every repository GitLab lists for the platform, and whether a project checks it. */
export function AdminRepositoryListPage() {
  const status = useLookStatus();
  const packages = useRepositoryPackagesStatus().data;
  const { state, setState } = useUrlState(spec);
  const now = useLookNow();
  const s = status.data;
  const running = s?.rounds.some((r) => r.running) ?? false;
  const last = s?.rounds.map((r) => r.finishedAt).filter((d): d is string => d !== null).sort().at(-1);
  const off = s?.settings.mode === "off";
  return (
    <div className="space-y-4">
      <PageHeader
        title="Repositories"
        subtitle="Every repository the GitLab token can read, and whether a project checks it."
        actions={
          s && !off && s.rounds.length > 0 ? (
            <Button disabled={now.isPending || s.rounds.some((r) => r.running || r.waiting)} onClick={() => now.mutate()}>
              Look now
            </Button>
          ) : null
        }
      />
      <FormError error={now.error} />
      {status.error ? <ErrorBanner error={status.error} onRetry={() => void status.refetch()} /> : null}
      {!s ? (
        status.error ? null : <LoadingBlock />
      ) : (
        <>
          {off && s.tiles.total + s.tiles.gone > 0 ? (
            <Note tone="info" title="Repositories are not looked at any more" action={<ToSettings label="Open the settings" />}>
              It is switched off. What was found before is shown.
            </Note>
          ) : null}
          {s.rounds.map((r) => (
            <RoundNote key={r.serverId} r={r} several={s.rounds.length > 1} />
          ))}
          {s.tiles.total + s.tiles.gone === 0 ? (
            <Nothing status={s} />
          ) : (
            <>
              <LinksNote status={s} />
              <List status={s} packages={packages} running={running} state={state} setState={setState} />
              <p className="text-xs text-text-muted">
                {leftOut(s)}
                {last && !running ? `Last round finished ${formatDayMonthYearTime(last)}.` : null}
                {packages && !packages.on && !off ? (
                  <>
                    {" "}
                    Packages of these repositories are not read. <Link to={settingsPage} className="text-accent hover:underline">Open the settings</Link>
                  </>
                ) : null}
              </p>
            </>
          )}
        </>
      )}
      <Details at={state.repo} onClose={() => setState({ repo: "", page: state.page })} />
    </div>
  );
}

function leftOut(s: RepositoryLookStatus): string {
  const archived = s.rounds.every((r) => r.archived === null) ? null : s.rounds.reduce((n, r) => n + (r.archived ?? 0), 0);
  const parts = [
    ...(s.settings.personal || s.personal === 0 ? [] : [`${formatNumber(s.personal)} personal`]),
    ...(archived ? [`${formatNumber(archived)} archived`] : []),
  ];
  return parts.length > 0 ? `Left out: ${parts.join(" and ")} repositories. ` : "";
}

// ---- notes ------------------------------------------------------------------------------------------

const NOTE = { info: "border-info bg-info-subtle", warn: "border-warn bg-warn-subtle", danger: "border-danger bg-danger-subtle" } as const;

export function Note({ tone, title, children, action }: { tone: keyof typeof NOTE; title: string; children?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div role="status" className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${NOTE[tone]}`}>
      <div className="min-w-0 flex-1 basis-60">
        <p className="font-semibold text-text-base">{title}</p>
        {children ? <div className="text-text-base">{children}</div> : null}
      </div>
      {action}
    </div>
  );
}

const linkButton = "inline-flex items-center rounded-md border border-border-strong bg-bg-raised px-3 py-1.5 text-sm font-medium text-text-base hover:bg-bg-subtle";
const ToSettings = ({ label, to = settingsPage }: { label: string; to?: string }) => (
  <Link to={to} className={linkButton}>
    {label}
  </Link>
);

function RoundNote({ r, several }: { r: RepositoryRound; several: boolean }) {
  const stop = useStopLook();
  const all = r.looked + r.left;
  const at = several ? ` (${r.serverName})` : "";
  const so = `${formatNumber(r.looked)} of ${formatNumber(all)} looked at`;
  if (r.problem === "token") {
    return (
      <Note tone="danger" title={`GitLab refused the token${at}`} action={<ToSettings label="Enter a new token" to={`/admin/repositories?part=server:${r.serverId}`} />}>
        Nothing new is read since {formatDayMonthYearTime(r.problemSince)}. Everything below is from before that.
      </Note>
    );
  }
  if (r.problem === "rate_limited") {
    return (
      <Note tone="warn" title={`GitLab asked for a pause${at}`}>
        Too many requests (429). The round goes on by itself{r.goesOnAt ? ` at ${formatDayMonthYearTime(r.goesOnAt)}` : " shortly"}. {so}; the others show their last result.
      </Note>
    );
  }
  if (r.problem === "unreachable") {
    return (
      <Note tone="warn" title={`GitLab does not answer${at}`}>
        {r.problemText} The round goes on by itself{r.goesOnAt ? ` at ${formatDayMonthYearTime(r.goesOnAt)}` : " shortly"}. {so}; the others show their last result.
      </Note>
    );
  }
  return (
    <>
      {r.problem === "held" ? (
        <Note tone="warn" title={`Many repositories vanished at once${at}`} action={<ToSettings label="Test the connection" to={`/admin/repositories?part=server:${r.serverId}`} />}>
          {r.problemText}
        </Note>
      ) : null}
      {r.running || r.waiting ? (
        <Note
          tone="info"
          title={`${r.first ? "First round" : "A round is running"}${at}: ${formatNumber(r.looked)} of ${formatNumber(all)} looked at`}
          action={
            <Button disabled={stop.isPending} title="What was read stays; the next round reads the rest." onClick={() => stop.mutate()}>
              Stop
            </Button>
          }
        >
          {r.waiting ? "It waits for its time window, then continues by itself. " : "It continues by itself, also after a restart. "}
          {r.first ? "The rest show “Not looked at yet”." : null}
          <span aria-hidden="true" className="mt-2 block h-1.5 max-w-80 overflow-hidden rounded-full bg-neutral-subtle">
            <span className="block h-full rounded-full bg-accent" style={{ width: `${all > 0 ? Math.round((r.looked / all) * 100) : 0}%` }} />
          </span>
          <FormError error={stop.error} />
        </Note>
      ) : null}
    </>
  );
}

/** "No sign of a check" needs a look for missing links first. */
function LinksNote({ status }: { status: RepositoryLookStatus }) {
  const scan = useStartSuggestionScan();
  const { links, tiles } = status;
  if (links.known || tiles.unknown === 0) return null;
  const check = <ToSettings label="Open Scheduled Check" to="/admin/repositories?part=check" />;
  const start = (
    <Button disabled={scan.isPending} onClick={() => scan.mutate()}>
      Look for links now
    </Button>
  );
  const title = "Who checks a repository without a link is not known yet";
  if (links.why === "off") {
    return (
      <Note tone="warn" title={title} action={check}>
        The look for missing links is switched off. Until it runs, a repository without a link may still be checked by a project.
      </Note>
    );
  }
  return (
    <Note tone="warn" title={title} action={start}>
      {links.why === "failed" ? `The last look for missing links failed: ${links.detail}` : `The look for missing links has not run yet.${links.detail ? ` It is planned for ${formatDayMonthYearTime(links.detail)}.` : ""}`}
      <FormError error={scan.error} />
    </Note>
  );
}

function Nothing({ status }: { status: RepositoryLookStatus }) {
  const off = status.settings.mode === "off";
  const waiting = !off && status.rounds.some((r) => r.first);
  const title = off ? "Repositories are not looked at" : waiting ? "Waiting for the first round" : "No repositories to show";
  const text = off
    ? "Switch it on to see which ones nobody checks."
    : waiting
      ? "GitLab's list of repositories was not read yet. It starts by itself in the time window, or with “Look now”."
      : status.settings.mode === "groups"
        ? "The chosen groups have none the token can read, and no repository is linked to a project."
        : "The token can read no repository.";
  return (
    <Card>
      <div className="flex flex-col items-center gap-3 px-4 py-12 text-center">
        <p className="text-sm font-medium text-text-base">{title}</p>
        <p className="max-w-md text-xs text-text-muted">{text}</p>
        <ToSettings label={off || waiting ? "Open the settings" : "Change the groups"} />
      </div>
    </Card>
  );
}

// ---- the list ---------------------------------------------------------------------------------------

function Tile({ label, value, on, onClick }: { label: string; value: number; on: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      className={`rounded-lg border bg-bg-raised px-4 py-3 text-left transition-colors hover:bg-bg-subtle ${on ? "border-accent ring-1 ring-accent" : "border-border-base hover:border-border-strong"}`}
    >
      <span className="block text-xs text-text-muted">{label}</span>
      <span className="nums mt-1 block text-2xl font-semibold text-text-base">{formatNumber(value)}</span>
    </button>
  );
}

type Chosen = ReadonlyMap<string, { serverId: string; repoId: number }>;
const keyOf = (r: { serverId: string; repoId: number }) => `${r.serverId}:${r.repoId}`;
/** Only a repository with no sign of a check, and not read yet. */
const canChoose = (r: RepositoryListRow) => r.checked === "none" && r.gone === null && !r.packages?.reading;
const whyNot = (r: RepositoryListRow) =>
  r.packages?.reading ? "Already chosen" : r.gone ? "No longer looked at" : r.checked === "probably" ? "Probably checked: say first that the suggestion is wrong" : r.checked === "unknown" ? "Who checks it is not known yet" : "A project has it already";

function List({
  status,
  packages,
  running,
  state,
  setState,
}: {
  status: RepositoryLookStatus;
  packages: RepositoryPackagesStatus | undefined;
  running: boolean;
  state: ReturnType<typeof spec.parse>;
  setState: (patch: Partial<ReturnType<typeof spec.parse>>) => void;
}) {
  const [linking, setLinking] = useState(false);
  // Null: not choosing. Kept over pages and filters.
  const [chosen, setChosen] = useState<Chosen | null>(null);
  const choose = useChooseRepositories();
  const read = (items: Array<{ serverId: string; repoId: number }> | "all") => choose.mutate({ action: "read", items }, { onSuccess: () => setChosen(null) });
  const toggle = (r: RepositoryListRow, on: boolean) =>
    setChosen((now) => {
      const next = new Map(now ?? []);
      if (on) next.set(keyOf(r), { serverId: r.serverId, repoId: r.repoId });
      else next.delete(keyOf(r));
      return next;
    });
  // While it was never switched on, the list is as it was without it.
  const withPackages = packages !== undefined && (packages.on || packages.packages > 0 || packages.repositories > 0);
  const t = status.tiles;
  const params = {
    q: state.q || undefined,
    show: state.show || undefined,
    group: state.group || undefined,
    language: state.language || undefined,
    ended: state.ended || undefined,
    packages: state.packages || undefined,
    sortBy: state.sortBy,
    sortDir: state.sortDir,
    page: state.page,
    pageSize: 50,
  };
  const list = useRepositoryList(params, running);
  const tile = (show: (typeof SHOW)[number], label: string, value: number) => (
    <Tile label={label} value={value} on={state.show === show} onClick={() => setState({ show: state.show === show ? "" : show })} />
  );
  const sort = (field: (typeof repositoryListSorts)[number]) => ({
    sorted: state.sortBy === field ? state.sortDir : (false as const),
    onSort: () =>
      setState(state.sortBy === field ? { sortDir: state.sortDir === "asc" ? "desc" : "asc" } : { sortBy: field, sortDir: field === "activity" ? "desc" : "asc" }),
  });
  const rows = list.data?.items ?? [];
  const open = (r: RepositoryListRow) => setState({ repo: `${r.serverId}:${r.repoId}`, page: state.page });
  const pick = (r: RepositoryListRow) => (
    <input
      type="checkbox"
      aria-label={`Choose ${r.path}`}
      checked={chosen?.has(keyOf(r)) ?? false}
      disabled={!canChoose(r)}
      title={canChoose(r) ? undefined : whyNot(r)}
      onChange={(e) => toggle(r, e.target.checked)}
      className="size-4 accent-[var(--color-accent)] disabled:opacity-40"
    />
  );
  return (
    <>
      {packages?.on && chosen ? (
        <Note
          tone="info"
          title="Choose the repositories whose packages to read"
          action={
            packages.canChoose > 0 ? (
              <Button disabled={choose.isPending} onClick={() => read("all")}>
                Read all with no sign of a check ({formatNumber(packages.canChoose)})
              </Button>
            ) : null
          }
        >
          Only those with no sign of a check. The packages of the others come from their project&apos;s builds.
        </Note>
      ) : packages?.on && packages.repositories === 0 && packages.canChoose > 0 ? (
        <Note tone="info" title="No repository is chosen yet, so no packages are read" action={<Button variant="primary" onClick={() => setChosen(new Map())}>Choose repositories</Button>}>
          {formatNumber(packages.canChoose)} {packages.canChoose === 1 ? "repository has" : "repositories have"} no sign of a check. Lock files say which packages they use, and which of them are vulnerable.
        </Note>
      ) : null}
      {choose.error ? <FormError error={choose.error} /> : null}
      {choose.data && choose.data.refused.length > 0 ? (
        <Note tone="warn" title="Some were not taken">
          They have a project, or probably have one: {choose.data.refused.slice(0, 5).join(", ")}
          {choose.data.refused.length > 5 ? ` and ${formatNumber(choose.data.refused.length - 5)} more` : ""}.
        </Note>
      ) : null}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {tile("", "Repositories", t.total)}
        {/* Both only when some repositories are too new for the last look for links. */}
        {t.none > 0 || status.links.known ? tile("none", checkedStateLabel.none, t.none) : tile("unknown", checkedStateLabel.unknown, t.unknown)}
        {tile("probably", checkedStateLabel.probably, t.probably)}
        {tile("linked", checkedStateLabel.linked, t.linked)}
        {tile("checked", checkedStateLabel.checked, t.checked)}
        {t.waiting > 0 ? tile("waiting", "Not looked at yet", t.waiting) : tile("gone", "No longer looked at", t.gone)}
      </div>
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-base p-3">
          <div className="flex w-full min-w-0 flex-wrap items-center gap-2 md:w-auto md:flex-1">
            <div className="w-full sm:w-56">
              <TextInput value={state.q} onChange={(q) => setState({ q })} placeholder="Find a repository…" ariaLabel="Find a repository" />
            </div>
            <div className="w-40">
              <Select ariaLabel="Group" value={state.group} onChange={(group) => setState({ group })} options={[{ value: "", label: "Every group" }, ...status.groups.map((g) => ({ value: g, label: g }))]} />
            </div>
            <div className="w-40">
              <Select ariaLabel="Language" value={state.language} onChange={(language) => setState({ language })} options={LANGUAGES.map((l) => ({ value: l, label: l || "Every language" }))} />
            </div>
            <div className="w-48">
              <Select
                ariaLabel="Who checks it"
                value={state.show}
                onChange={(show) => setState({ show })}
                options={SHOW.map((v) => ({ value: v, label: v === "" ? "Every state" : v === "waiting" ? "Not looked at yet" : v === "gone" ? "No longer looked at" : checkedStateLabel[v] }))}
              />
            </div>
            {withPackages ? (
              <div className="w-44">
                <Select ariaLabel="Packages" value={state.packages} onChange={(v) => setState({ packages: v })} options={PACKAGES.map((v) => ({ value: v, label: v === "" ? "Packages: every state" : PACKAGES_LABEL[v] }))} />
              </div>
            ) : null}
            <span title="A base image whose security support has ended">
              <Checkbox label="End of support" checked={state.ended === "true"} onChange={(on) => setState({ ended: on ? "true" : "" })} />
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {packages?.on && chosen ? (
              <>
                <span className="text-xs text-text-muted">{formatNumber(chosen.size)} chosen</span>
                <Button size="sm" variant="primary" disabled={chosen.size === 0 || choose.isPending} onClick={() => read([...chosen.values()])}>
                  Read their packages
                </Button>
                <Button size="sm" onClick={() => setChosen(null)}>
                  Cancel
                </Button>
              </>
            ) : packages?.on ? (
              <Button size="sm" onClick={() => setChosen(new Map())}>
                Choose repositories
              </Button>
            ) : null}
            {t.probably > 0 ? (
              <Button size="sm" onClick={() => setLinking(true)}>
                Link probable ones ({formatNumber(t.probably)})
              </Button>
            ) : null}
            <ExportTableButton<RepositoryListRow>
              title="Repositories"
              filename="repositories"
              fetchRows={(progress) => fetchAllPages<RepositoryListRow>(`${LOOK}/list`, params, progress)}
              columns={[
                { header: "Repository", value: (r) => r.path, width: 40 },
                { header: "Who checks it", value: (r) => (r.gone ? goneLabel[r.gone] : checkedStateLabel[r.checked]), width: 22 },
                { header: "Projects", value: (r) => (r.projects.length > 0 ? r.projects : r.probably).map((p) => p.name).join(", "), width: 30 },
                { header: "Environments", value: (r) => r.projects.map((p) => `${p.name}: ${p.environments.join(", ") || "no build"}`).join("; "), width: 30 },
                { header: "Last Build", value: (r) => exportDate(r.projects.map((p) => p.lastBuildAt).filter((d): d is string => d !== null).sort().at(-1) ?? null), width: 18 },
                { header: "No Recent Build", value: (r) => (r.noRecentBuild ? "yes" : ""), width: 14 },
                { header: "Result", value: (r) => (r.state === null ? "Not looked at yet" : r.state === "read" ? "Read" : lookStateLabel[r.state]), width: 18 },
                { header: "Languages", value: (r) => r.languages.join(", "), width: 24 },
                { header: "Dockerfiles", value: (r) => (r.state === "read" || r.state === "incomplete" ? r.dockerfiles : ""), width: 12 },
                { header: "Starts From", value: (r) => r.baseImages.map((i) => `${i.path}: ${i.image ?? (i.state === "set_by_build" ? "set by the build" : "could not be read")}`).join("; "), width: 60 },
                { header: "Out of Support", value: (r) => r.baseImages.filter((i) => i.support?.ended).map((i) => `${i.support!.label} (${i.support!.endsOn})`).join(", "), width: 30 },
                { header: "PHP Version", value: (r) => r.php.map(phpText).join(", "), width: 22 },
                { header: "Last Activity", value: (r) => exportDate(r.lastActivityAt), width: 18 },
                { header: "Address", value: (r) => r.webUrl, width: 50 },
                // At the end: scripts read the columns above by position.
                ...(withPackages
                  ? [
                      { header: "Packages Read", value: packagesText, width: 26 },
                      { header: "Packages", value: (r: RepositoryListRow) => (r.packages?.state === "read" || r.packages?.state === "incomplete" ? r.packages.packages : ""), width: 10 },
                      ...(["critical", "high", "malicious", "notChecked"] as const).map((k) => ({
                        header: { critical: "Packages Critical", high: "Packages High", malicious: "Packages Malicious", notChecked: "Packages Not Checked" }[k],
                        value: (r: RepositoryListRow) => (r.packages?.state === "read" || r.packages?.state === "incomplete" ? r.packages[k] : ""),
                        width: 18,
                      })),
                    ]
                  : []),
              ]}
            />
          </div>
        </div>
        {list.error ? (
          <div className="p-4">
            <ErrorBanner error={list.error} onRetry={() => void list.refetch()} />
          </div>
        ) : !list.data ? (
          <LoadingBlock />
        ) : rows.length === 0 ? (
          <div className="pb-8 text-center">
            <EmptyState title="No repository matches" />
            <Button onClick={() => setState({ q: "", show: "", group: "", language: "", ended: "", packages: "" })}>Clear the filters</Button>
          </div>
        ) : (
          <>
            {/* Six columns do not fit a phone: there each repository is a card. */}
            <ul className="divide-y divide-border-base sm:hidden">
              {rows.map((r) => (
                <li key={`${r.serverId}:${r.repoId}`} className="space-y-2 px-4 py-3 text-sm">
                  <span className="flex items-center gap-3">
                    {chosen ? pick(r) : null}
                    <button type="button" onClick={() => open(r)} className="block w-full text-left font-medium break-all text-accent hover:underline">
                      {r.path}
                    </button>
                  </span>
                  <div>
                    <Who r={r} />
                  </div>
                  <dl className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-1">
                    {withPackages ? (
                      <>
                        <dt className="text-xs text-text-muted">Packages</dt>
                        <dd>
                          <PackagesCell r={r} />
                        </dd>
                      </>
                    ) : null}
                    <dt className="text-xs text-text-muted">Starts from</dt>
                    <dd className="break-words">
                      <Images r={r} />
                    </dd>
                    {r.languages.length > 0 ? (
                      <>
                        <dt className="text-xs text-text-muted">Languages</dt>
                        <dd>{r.languages.join(", ")}</dd>
                      </>
                    ) : null}
                    {r.php.length > 0 ? (
                      <>
                        <dt className="text-xs text-text-muted">PHP version</dt>
                        <dd>
                          <Php r={r} />
                        </dd>
                      </>
                    ) : null}
                    <dt className="text-xs text-text-muted">Last activity</dt>
                    <dd className="nums">{formatDayMonthYear(r.lastActivityAt)}</dd>
                  </dl>
                </li>
              ))}
            </ul>
            <div className="hidden sm:block">
            <TableWrap>
              <Table rowPopup={false}>
                <thead>
                  <tr>
                    {chosen ? <Th fit><span className="sr-only">Choose</span></Th> : null}
                    <Th wide {...sort("path")}>
                      Repository
                    </Th>
                    <Th wide>Who checks it</Th>
                    <Th>Languages</Th>
                    {withPackages ? <Th wide>Packages</Th> : null}
                    <Th wide>Starts from</Th>
                    <Th>PHP version</Th>
                    <Th {...sort("activity")}>Last activity</Th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <Tr key={`${r.serverId}:${r.repoId}`} title="Open this repository" onClick={() => (chosen ? (canChoose(r) ? toggle(r, !chosen.has(keyOf(r))) : undefined) : open(r))}>
                      {chosen ? (
                        <Td>
                          <span onClick={own}>{pick(r)}</span>
                        </Td>
                      ) : null}
                      <Td stacked>
                        <span className="block font-medium text-text-base">{r.path}</span>
                        {status.rounds.length > 1 ? <span className="block text-xs text-text-muted">{r.serverName}</span> : null}
                      </Td>
                      <Td stacked>
                        <Who r={r} />
                      </Td>
                      <Td stacked>{r.languages.map((l) => <span key={l} className="block">{l}</span>)}</Td>
                      {withPackages ? (
                        <Td stacked>
                          <PackagesCell r={r} />
                        </Td>
                      ) : null}
                      <Td stacked>
                        <Images r={r} />
                      </Td>
                      <Td stacked>
                        <Php r={r} />
                      </Td>
                      <Td className="nums">{formatDayMonthYear(r.lastActivityAt)}</Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
            </div>
            <Pagination {...list.data} onPageChange={(page) => setState({ page })} isFetching={list.isFetching} />
          </>
        )}
      </Card>
      {linking ? <LinkProbableModal onClose={() => setLinking(false)} /> : null}
    </>
  );
}

/** What composer.json asks for is a wish, not a version: it is never called supported. */
export const phpText = (p: RepositoryListRow["php"][number]) => (p.from === "composer" ? `asks for PHP ${p.text}` : p.text);

function Php({ r }: { r: RepositoryListRow }) {
  return r.php.map((p) => (
    <span key={p.text} className="block">
      {phpText(p)}
      <span className="block text-xs text-text-muted">{p.from === "composer" ? "from composer.json" : "from the Dockerfile"}</span>
    </span>
  ));
}

/** Links and buttons inside a row do not open the row. */
const own = (e: React.MouseEvent | React.KeyboardEvent) => e.stopPropagation();

function Who({ r }: { r: RepositoryListRow }) {
  const link = useLinkProbable();
  if (r.gone) {
    return (
      <>
        <span className="block">
          <Badge title={goneHelp[r.gone]}>{goneLabel[r.gone]}</Badge>
        </span>
        <span className="block text-xs text-text-muted">Last result kept</span>
      </>
    );
  }
  const first = r.probably[0];
  return (
    <>
      <span className="block" data-no-fit="">
        <Badge tone={TONE[r.checked]}>{checkedStateLabel[r.checked]}</Badge>{" "}
        {r.noRecentBuild ? (
          <Badge tone="warn" title="The newest build is older than the limit set for projects without a scan.">
            No recent build
          </Badge>
        ) : null}
      </span>
      {r.projects.map((p) => (
        <span key={p.id} className="block text-xs">
          <Link to={`/projects/${p.id}`} onClick={own} className="text-accent hover:underline">
            {p.name}
          </Link>
          {p.lastBuildAt ? (
            <>
              <span className="text-text-muted"> in {p.environments.join(", ")}</span>
              <span className="block text-text-muted">
                Last build {formatDayMonthYear(p.lastBuildAt)}, {p.withSource ? "image and source" : "image"}
              </span>
            </>
          ) : null}
        </span>
      ))}
      {first ? (
        <>
          <span className="block text-xs text-text-muted">
            {first.name}: {reasonOf(first)}
            {r.probably.length > 1 ? `, and ${r.probably.length - 1} more` : ""}
          </span>
          {link.error ? <span className="block text-xs text-danger">{link.error.message}</span> : null}
          {link.data?.failed[0] ? <span className="block text-xs text-danger">{link.data.failed[0].message}</span> : null}
          <span className="mt-1 block" onClick={own} onKeyDown={own}>
            <Button size="sm" disabled={link.isPending} onClick={() => link.mutate([{ projectId: first.id, serverId: r.serverId, repoId: r.repoId }])}>
              Link to {first.name}
            </Button>
          </span>
        </>
      ) : null}
      {r.notListed ? <span className="block text-xs text-warn">Not in GitLab&apos;s last list</span> : null}
    </>
  );
}

function Images({ r }: { r: RepositoryListRow }) {
  if (r.state === null) return <span className="block text-text-faint">Not looked at yet</span>;
  if (r.state === "no_access" || r.state === "failed") {
    return (
      <span className="block">
        <Badge tone="danger">{lookStateLabel[r.state]}</Badge>
      </span>
    );
  }
  if (r.state !== "read" && r.state !== "incomplete") return <span className="block text-text-muted">{lookStateLabel[r.state]}</span>;
  const files = new Set(r.baseImages.map((i) => i.path)).size;
  const count = Math.max(files, r.dockerfiles);
  const ended = r.baseImages.filter((i) => i.support?.ended).length;
  return (
    <>
      {r.state === "incomplete" ? (
        <span className="block">
          <Badge tone="warn">Incomplete</Badge>
        </span>
      ) : null}
      {files === 0 ? (
        <span className="block text-text-muted">{r.state === "incomplete" ? "None found so far" : "No Dockerfile"}</span>
      ) : count > 1 ? (
        <>
          <span className="block">{count} Dockerfiles</span>
          {ended > 0 ? (
            <span className="block">
              <Badge tone="danger">{ended} out of support</Badge>
            </span>
          ) : null}
        </>
      ) : (
        r.baseImages.map((i, n) => (
          <span key={n} className="block">
            <span className="block">
              <ImageName image={i} />
              {r.baseImages.length > 1 ? <span className="text-xs text-text-faint"> {i.ships ? "last stage" : "build stage"}</span> : null}
            </span>
            <span className="block empty:hidden">
              <ImageSupport image={i} />
            </span>
          </span>
        ))
      )}
    </>
  );
}

// ---- popups -----------------------------------------------------------------------------------------

function Details({ at, onClose }: { at: string; onClose: () => void }) {
  const details = useRepositoryDetails(at);
  const d = details.data;
  return (
    <Modal open={at !== ""} onClose={onClose} title={d?.path ?? "Repository"} wide>
      {details.error ? <ErrorBanner error={details.error} /> : !d ? <LoadingBlock /> : <DetailsBody d={d} />}
    </Modal>
  );
}

function DetailsBody({ d }: { d: RepositoryDetails }) {
  const notThis = useNotThisProject();
  const packages = useRepositoryPackagesStatus().data;
  const choose = useChooseRepositories();
  const known = d.state === "read" || d.state === "incomplete";
  return (
    <div className="space-y-4 text-sm">
      <a href={d.webUrl} target="_blank" rel="noreferrer" className="inline-block text-accent hover:underline">
        Open in GitLab ↗
      </a>
      {d.packages && d.packages.state !== null ? (
        <Link to={packagesPage(d)} className={`${linkButton} ml-4`}>
          Open its {d.packages.packages > 0 ? packagesWord(d.packages.packages) : "packages"}
        </Link>
      ) : packages?.on && canChoose(d) ? (
        <span className="ml-4 inline-block">
          <Button disabled={choose.isPending} onClick={() => choose.mutate({ action: "read", items: [{ serverId: d.serverId, repoId: d.repoId }] })}>
            Read its packages
          </Button>
        </span>
      ) : d.packages?.reading ? (
        <span className="ml-4 text-xs text-text-muted">Its packages are waiting to be read.</span>
      ) : null}
      <FormError error={choose.error} />
      {d.gone ? (
        <Note tone="warn" title={goneLabel[d.gone]}>
          {goneHelp[d.gone]} Not looked at any more; this is the last result.
        </Note>
      ) : null}
      {d.state === null ? (
        <Note tone="info" title="Not looked at yet">
          Its turn comes in the next round.
        </Note>
      ) : d.state !== "read" ? (
        <Note tone={d.state === "incomplete" ? "warn" : d.state === "no_access" || d.state === "failed" ? "danger" : "info"} title={lookStateLabel[d.state]}>
          {d.why.map((w) => (
            <p key={w}>{w}</p>
          ))}
        </Note>
      ) : null}
      {d.lastError ? (
        <Note tone="warn" title="The last try failed">
          {d.lastError} {d.lookedAt ? "The result below is from before." : null}
        </Note>
      ) : null}
      <dl className="grid gap-x-4 gap-y-3 sm:grid-cols-2">
        <div className="sm:col-span-2">
          <Field label="Who checks it" wrap>
            {d.gone && d.projects.length === 0 ? <span className="text-text-muted">No project was linked</span> : <Who r={d.gone ? { ...d, gone: null } : d} />}
          </Field>
        </div>
        {known ? (
          <>
            <Field label="Found in its files" wrap>
              {d.languages.join(", ") || "No known package files"}
            </Field>
            <Field label="GitLab's own languages" wrap>
              {d.gitlabLanguages === null || d.gitlabLanguages.length === 0 ? (
                <span className="text-text-muted">{d.gitlabLanguages === null ? "Not told" : "None"}</span>
              ) : (
                <>
                  {d.gitlabLanguages.slice(0, 5).map((l) => `${l.name} ${Math.round(l.percent)}%`).join(", ")}
                  <span className="block text-xs text-text-muted">of the default branch</span>
                </>
              )}
            </Field>
            {d.php.length > 0 ? (
              <Field label="PHP version" wrap>
                {d.php.map((p) => (
                  <span key={p.text} className="block">
                    {phpText(p)} <span className="text-xs text-text-muted">{p.from === "composer" ? "from composer.json" : "from the Dockerfile"}</span>
                  </span>
                ))}
              </Field>
            ) : null}
          </>
        ) : null}
      </dl>
      {known && d.baseImages.length > 0 ? (
        <ul className="divide-y divide-border-base rounded-md border border-border-base">
          {d.baseImages.map((i, n) => (
            <li key={n} className="grid gap-x-4 gap-y-1 px-3 py-2 sm:grid-cols-2">
              <span className="min-w-0">
                <span className="block break-all">{i.path}</span>
                <span className="block text-xs text-text-muted">{i.ships ? "last stage" : "build stage"}</span>
              </span>
              <span className="min-w-0">
                <span className="block break-all">
                  <ImageName image={i} />
                </span>
                {i.support && !i.support.ended && !i.support.endsSoon ? <span className="block text-xs text-text-muted">{i.product}, support until {i.support.endsOn}</span> : <ImageSupport image={i} />}
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      {d.state === "read" && d.baseImages.length === 0 ? <p>No Dockerfile in this repository.</p> : null}
      {known && d.skippedFolders.length > 0 ? (
        <p className="text-xs text-text-muted">
          Not looked into, because they hold other people&apos;s code:{" "}
          {d.skippedFolders.map((f, i) => (
            <span key={f}>
              {i > 0 ? ", " : ""}
              <Mono>{f}</Mono>
            </span>
          ))}
          .
        </p>
      ) : null}
      {d.commitSha ? (
        <p className="text-xs text-text-muted">
          {d.branch}, commit {shortSha(d.commitSha)}, looked at on {formatDayMonthYear(d.lookedAt)}. Last activity {formatDayMonthYear(d.lastActivityAt)}.
        </p>
      ) : null}
      {d.probably.map((p) => (
        <p key={p.id} className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
          <Button size="sm" disabled={notThis.isPending} onClick={() => notThis.mutate({ projectId: p.id, serverId: d.serverId, repoId: d.repoId })}>
            {d.probably.length > 1 ? `Not ${p.name}` : "Not this project"}
          </Button>
          {suggestionReason({ reason: p.reason, match: p.match, commitSha: null })}
        </p>
      ))}
      <FormError error={notThis.error} />
    </div>
  );
}

/** Every probable link at once, each to be unticked. A repository several projects may use is left to its own popup. */
function LinkProbableModal({ onClose }: { onClose: () => void }) {
  const list = useRepositoryList({ show: "probably", page: 1, pageSize: 200 }, false);
  const link = useLinkProbable();
  const [without, setWithout] = useState<string[]>([]);
  const rows = list.data?.items ?? [];
  const key = (r: RepositoryListRow) => `${r.serverId}:${r.repoId}`;
  const clear = rows.filter((r) => r.probably.length === 1);
  const chosen = clear.filter((r) => !without.includes(key(r)));
  const unclear = rows.length - clear.length;
  const failed = link.data?.failed ?? [];
  return (
    <Modal
      open
      onClose={onClose}
      title="Link Probable Repositories"
      footer={
        <>
          <Button onClick={onClose}>{failed.length > 0 ? "Close" : "Cancel"}</Button>
          <Button
            variant="primary"
            disabled={chosen.length === 0 || link.isPending}
            onClick={() =>
              link.mutate(chosen.map((r) => ({ projectId: r.probably[0]!.id, serverId: r.serverId, repoId: r.repoId })), { onSuccess: (r) => (r.failed.length === 0 ? onClose() : undefined) })
            }
          >
            {link.isPending ? "Linking…" : `Link the chosen ones (${chosen.length})`}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm">
        {list.error ? <ErrorBanner error={list.error} /> : !list.data ? <LoadingBlock /> : null}
        <ul className="max-h-96 space-y-2 overflow-y-auto">
          {clear.map((r) => (
            <li key={key(r)}>
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={!without.includes(key(r))}
                  onChange={(e) => setWithout(e.target.checked ? without.filter((k) => k !== key(r)) : [...without, key(r)])}
                />
                <span className="min-w-0 break-words">
                  {r.path} → <strong>{r.probably[0]!.name}</strong>
                  <span className="block text-xs text-text-muted">{reasonOf(r.probably[0]!)}</span>
                </span>
              </label>
            </li>
          ))}
        </ul>
        {unclear > 0 ? <p className="text-xs text-text-muted">{unclear} more fit several projects. Open each one in the list to choose.</p> : null}
        {(list.data?.total ?? 0) > 200 ? <p className="text-xs text-text-muted">The first 200 are shown. The rest follow once these are linked.</p> : null}
        <FormError error={link.error} />
        {failed.map((f) => (
          <p key={`${f.project}${f.repository}`} className="text-xs text-danger">
            {f.repository}: {f.message}
          </p>
        ))}
      </div>
    </Modal>
  );
}
