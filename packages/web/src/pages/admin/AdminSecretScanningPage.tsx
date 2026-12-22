import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  DEFAULT_SECRET_RULES,
  SECRET_HIDDEN_LABELS,
  SECRET_SCAN_EVERY_HOURS,
  REPOSITORY_SEARCH_MIN_CHARS,
  secretBranchNameSchema,
  type SecretRules,
  type SecretScanGroup,
  type SecretScanningConfig,
  type SecretViewerRole,
} from "@sbom/shared";
import { Badge, Button, Card, CardHeader, Checkbox, ErrorBanner, FormError, FormRow, LoadingBlock, Mono, Select, Textarea, TextInput } from "../../components/ui.tsx";
import { formatDateTime, formatNumber } from "../../lib/format.ts";
import { usePreviewSecretRules, useScanAllSecrets, useSetModuleEnabled, useSetSecretRules, useSetSecretScanningConfig } from "../../lib/mutations.ts";
import { useEnvironments, useRoleLabels, useSecretGroupSearch, useSecretGroupsPreview, useSecretRules, useSecretScanning } from "../../lib/queries.ts";
import { useRepositoryServers } from "../../lib/repositories.ts";
import { useDebounced } from "../../lib/useDebounced.ts";

const ROLE_ORDER: SecretViewerRole[] = ["tribe_manager", "squad_lead", "member"];
const HOURS = Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, "0")}:00` }));

/**
 * Administration -> Security -> Secret Scanning: the switch (the same as Administration ->
 * Modules), who sees findings, which repositories are scanned and when, and the programs.
 */
export function AdminSecretScanningPage() {
  const settings = useSecretScanning();
  const setEnabled = useSetModuleEnabled();
  const save = useSetSecretScanningConfig();
  const scanAll = useScanAllSecrets();
  const roles = useRoleLabels();
  const [draft, setDraft] = useState<SecretScanningConfig | null>(null);
  /** Branch names that are not allowed, per environment: saving waits until they are fixed. */
  const [badBranches, setBadBranches] = useState<Record<string, string[]>>({});
  /** Bumped by Undo, so the branch boxes show the saved lists again. */
  const [undone, setUndone] = useState(0);

  useEffect(() => {
    if (settings.data && !draft) setDraft(settings.data.config);
  }, [settings.data, draft]);

  if (settings.isLoading) return <LoadingBlock />;
  if (settings.error || !settings.data) return <ErrorBanner error={settings.error} onRetry={() => void settings.refetch()} />;

  const { enabled, gitleaks, git, coverage, queue, servers } = settings.data;
  const config = draft ?? settings.data.config;
  const changed = JSON.stringify(config) !== JSON.stringify(settings.data.config);
  const blocked = Object.values(badBranches).some((list) => list.length > 0);
  const otherVersion = gitleaks.version !== null && gitleaks.version !== gitleaks.pinnedVersion;
  const set = (patch: Partial<SecretScanningConfig>) => setDraft({ ...config, ...patch });
  const roleName = (r: SecretViewerRole) => roles.data?.roles.find((l) => l.key === r)?.name ?? r;
  const windowOn = config.windowStartHour !== null && config.windowEndHour !== null;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader
          title="Secret Scanning"
          subtitle="Finds passwords, keys and tokens committed to GitLab repositories, with gitleaks. Adds the Secrets area: SBOM | Secrets at the top."
          actions={
            enabled ? (
              <Button onClick={() => setEnabled.mutate({ id: "secrets", enabled: false })} disabled={setEnabled.isPending}>
                Switch off
              </Button>
            ) : (
              <Button variant="primary" onClick={() => setEnabled.mutate({ id: "secrets", enabled: true })} disabled={setEnabled.isPending}>
                Switch on
              </Button>
            )
          }
        />
        <div className="flex flex-col gap-2 px-4 py-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-text-muted">Secret scanning is</span>
            {enabled ? <Badge tone="ok">On</Badge> : <Badge tone="neutral">Off</Badge>}
            {enabled ? (
              <span className="text-text-muted">
                · {formatNumber(coverage.inScope)} repositories in scope, {formatNumber(coverage.scanned)} scanned
                {coverage.failed > 0 ? `, ${formatNumber(coverage.failed)} failed` : ""}
                {coverage.tooLarge > 0 ? `, ${formatNumber(coverage.tooLarge)} too large` : ""}
                {queue.running + queue.waiting > 0 ? ` · ${formatNumber(queue.running)} scanning, ${formatNumber(queue.waiting)} waiting` : ""}
              </span>
            ) : null}
          </div>
          {servers === 0 ? (
            <p className="text-warn">
              No GitLab server is connected yet. Add one in <Link to="/admin/repositories" className="underline">Integrations › GitLab</Link> and link repositories to projects.
            </p>
          ) : null}
          <p className="text-text-muted">
            Switched off, nothing is scanned and the Secrets area is hidden; findings are kept. Each scan downloads a repository into a
            temporary folder, reads it and deletes it: no copy of any code is kept, and of each secret only a hash and a masked hint.
          </p>
          {enabled ? (
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" onClick={() => scanAll.mutate()} disabled={scanAll.isPending}>
                {scanAll.isPending ? "Starting…" : "Scan all now"}
              </Button>
              {scanAll.data ? <span className="text-xs text-text-muted">{formatNumber(scanAll.data.queued)} repositories in the queue.</span> : null}
              {settings.data.lastScheduledAt ? (
                <span className="text-xs text-text-muted">
                  Last scheduled round {formatDateTime(settings.data.lastScheduledAt)}
                  {settings.data.nextScheduledAt ? `, next ${formatDateTime(settings.data.nextScheduledAt)}` : ""}
                </span>
              ) : null}
            </div>
          ) : null}
          {setEnabled.error ? <FormError error={setEnabled.error} /> : null}
          {scanAll.error ? <FormError error={scanAll.error} /> : null}
        </div>
      </Card>

      <Card>
        <CardHeader
          title="Settings"
          subtitle="Who sees findings, which repositories are scanned, and when."
          actions={
            <>
              {changed ? (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setDraft(settings.data.config);
                    setBadBranches({});
                    setUndone((n) => n + 1);
                  }}
                >
                  Undo
                </Button>
              ) : null}
              <Button size="sm" variant="primary" disabled={!changed || blocked || save.isPending} onClick={() => save.mutate(config, { onSuccess: (d) => setDraft(d.config) })}>
                {save.isPending ? "Saving…" : "Save"}
              </Button>
            </>
          }
        />
        <div className="grid gap-5 px-4 py-4 text-sm md:grid-cols-2">
          <fieldset className="flex flex-col gap-2">
            <legend className="mb-1 text-xs font-medium text-text-muted">Who sees findings</legend>
            <label className="flex items-start gap-2">
              <input type="radio" name="visibility" checked={config.visibility === "admins"} onChange={() => set({ visibility: "admins" })} className="mt-1" />
              <span>
                Administrators only
                <span className="block text-xs text-text-muted">The Secrets area is hidden from everyone else.</span>
              </span>
            </label>
            <label className="flex items-start gap-2">
              <input type="radio" name="visibility" checked={config.visibility === "roles"} onChange={() => set({ visibility: "roles" })} className="mt-1" />
              <span>
                Administrators and these roles, on the projects they can open
                <span className="block text-xs text-text-muted">Findings of a repository linked to no project stay with administrators.</span>
              </span>
            </label>
            <div className="ml-6 flex flex-col gap-1">
              {ROLE_ORDER.map((r) => (
                <Checkbox
                  key={r}
                  label={roleName(r)}
                  checked={config.roles.includes(r)}
                  disabled={config.visibility !== "roles"}
                  onChange={(on) => set({ roles: on ? [...config.roles, r] : config.roles.filter((x) => x !== r) })}
                />
              ))}
            </div>
            <p className="text-xs text-text-muted">Marking a finding Revoked, False positive or Test data: administrators and the leads of its project's squads.</p>
          </fieldset>

          <fieldset className="flex flex-col gap-2">
            <legend className="mb-1 text-xs font-medium text-text-muted">Which repositories</legend>
            <label className="flex items-start gap-2">
              <input type="radio" name="scope" checked={config.scope === "linked"} onChange={() => set({ scope: "linked" })} className="mt-1" />
              <span>
                Repositories linked to a project
                <span className="block text-xs text-text-muted">Linking is done in Integrations › GitLab.</span>
              </span>
            </label>
            <label className="flex items-start gap-2">
              <input type="radio" name="scope" checked={config.scope === "groups"} onChange={() => set({ scope: "groups" })} className="mt-1" />
              <span>
                Linked repositories, and every repository of these GitLab groups
                <span className="block text-xs text-text-muted">Subgroups are included, and repositories added to a group later. Archived ones are left out.</span>
              </span>
            </label>
            {config.scope === "groups" ? <GroupPicker groups={config.groups} onChange={(groups) => set({ groups })} /> : null}
            <label className="flex items-start gap-2">
              <input type="radio" name="scope" checked={config.scope === "all"} onChange={() => set({ scope: "all" })} className="mt-1" />
              <span>
                Every repository the GitLab token can read
                <span className="block text-xs text-text-muted">Archived repositories are left out. On a large server the first round takes long.</span>
              </span>
            </label>
          </fieldset>

          <fieldset className="flex flex-col gap-3">
            <legend className="mb-1 text-xs font-medium text-text-muted">When</legend>
            <Checkbox label="Scan on a schedule" checked={config.scheduled} onChange={(on) => set({ scheduled: on })} />
            <FormRow label="Every">
              <Select
                ariaLabel="How often"
                value={String(config.everyHours)}
                disabled={!config.scheduled}
                onChange={(v) => set({ everyHours: Number(v) as SecretScanningConfig["everyHours"] })}
                options={SECRET_SCAN_EVERY_HOURS.map((h) => ({ value: String(h), label: h === 168 ? "week" : h === 24 ? "day" : h === 48 ? "2 days" : `${h} hours` }))}
              />
            </FormRow>
            <Checkbox
              label="Only start scheduled scans in a time window"
              checked={windowOn}
              disabled={!config.scheduled}
              onChange={(on) => set(on ? { windowStartHour: 20, windowEndHour: 6 } : { windowStartHour: null, windowEndHour: null })}
            />
            {windowOn ? (
              <div className="flex items-center gap-2">
                <span className="text-text-muted">From</span>
                <Select ariaLabel="Window starts" value={String(config.windowStartHour)} onChange={(v) => set({ windowStartHour: Number(v) })} options={HOURS} />
                <span className="text-text-muted">to</span>
                <Select ariaLabel="Window ends" value={String(config.windowEndHour)} onChange={(v) => set({ windowEndHour: Number(v) })} options={HOURS} />
                <span className="text-xs text-text-muted">server time (UTC)</span>
              </div>
            ) : null}
            <p className="text-xs text-text-muted">"Scan now" and "Scan all now" always start at once. A repository with no new commit since its last scan is not downloaded again.</p>
          </fieldset>

          <fieldset className="flex flex-col gap-3">
            <legend className="mb-1 text-xs font-medium text-text-muted">Limits</legend>
            <FormRow label="Repositories scanned at the same time">
              <Select ariaLabel="At the same time" value={String(config.parallel)} onChange={(v) => set({ parallel: Number(v) })} options={["1", "2", "3", "4"].map((n) => ({ value: n, label: n }))} />
            </FormRow>
            <FormRow label="Largest repository (MB)" hint="Larger ones are skipped and listed as too large.">
              <div className="w-40">
              <TextInput type="number" value={String(config.maxRepositoryMb)} onChange={(v) => set({ maxRepositoryMb: Math.max(10, Math.min(50_000, Number(v) || 10)) })} ariaLabel="Largest repository in MB" />
              </div>
            </FormRow>
            <FormRow label="Give up on one repository after (minutes)">
              <div className="w-40">
              <TextInput type="number" value={String(config.timeoutMinutes)} onChange={(v) => set({ timeoutMinutes: Math.max(1, Math.min(240, Number(v) || 1)) })} ariaLabel="Timeout in minutes" />
              </div>
            </FormRow>
          </fieldset>

          <BranchLists
            key={`${undone}:${JSON.stringify(settings.data.config.environmentBranches)}`}
            value={config.environmentBranches}
            onChange={(environmentBranches, bad) => {
              set({ environmentBranches });
              setBadBranches(bad);
            }}
          />
        </div>
        {save.error ? (
          <div className="px-4 pb-3">
            <FormError error={save.error} />
          </div>
        ) : null}
      </Card>

      <DetectionRulesCard />

      <Card>
        <CardHeader title="GitLab Token" subtitle="What the token in Integrations › GitLab needs for secret scanning." />
        <ul className="list-disc space-y-1 px-8 py-3 text-sm">
          <li>
            <Mono>read_api</Mono>: always (finding and checking repositories).
          </li>
          <li>
            <Mono>read_repository</Mono>: to download a repository for scanning. Without it, scans fail with "GitLab refused the download".
          </li>
          <li>The Reporter role (or higher) on the repositories, so GitLab gives their sizes and lets them be downloaded.</li>
          <li>A group access token is best: it reaches every repository of the group and belongs to no person. Never a token with write scopes.</li>
        </ul>
      </Card>

      <Card>
        <CardHeader title="Programs" subtitle="gitleaks looks for secrets; git downloads the repositories for it. Both come with the server." />
        <div className="flex flex-col gap-2 px-4 py-3 text-sm">
          {gitleaks.found && gitleaks.version ? (
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="ok">gitleaks installed</Badge>
              <span>
                Version <Mono>{gitleaks.version}</Mono>
              </span>
              {otherVersion ? <Badge tone="warn">This release was built with {gitleaks.pinnedVersion}</Badge> : null}
              {gitleaks.path ? <span className="text-xs text-text-muted">at <Mono>{gitleaks.path}</Mono></span> : null}
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="danger">gitleaks {gitleaks.found ? "does not run" : "not installed"}</Badge>
              <span className="text-text-muted">{gitleaks.problem}</span>
            </div>
          )}
          {git.found && git.version ? (
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="ok">git installed</Badge>
              <span>
                Version <Mono>{git.version}</Mono>
              </span>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="danger">git {git.found ? "does not run" : "not installed"}</Badge>
              <span className="text-text-muted">{git.problem}</span>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}

/** The chosen GitLab groups: what each holds, adding one by a part of its name, removing. */
function GroupPicker({ groups, onChange }: { groups: SecretScanGroup[]; onChange: (next: SecretScanGroup[]) => void }) {
  const servers = useRepositoryServers();
  const list = servers.data ?? [];
  const [chosenServer, setChosenServer] = useState("");
  const server = list.find((s) => s.id === chosenServer) ?? list[0];
  const [q, setQ] = useState("");
  const term = useDebounced(q, 400);
  const found = useSecretGroupSearch(server?.id ?? null, term);
  const preview = useSecretGroupsPreview(groups, true);
  const serverName = (id: string) => list.find((s) => s.id === id)?.name ?? "A server no longer connected";
  const has = (id: number) => groups.some((g) => g.serverId === server?.id && g.id === id);
  const inside = (path: string) => groups.some((g) => g.serverId === server?.id && path.startsWith(`${g.path}/`));
  const typed = term.trim().length >= REPOSITORY_SEARCH_MIN_CHARS;
  const figures = preview.data;
  return (
    <div className="ml-6 flex flex-col gap-3 rounded-lg border border-border-base p-3">
      {groups.length === 0 ? (
        <p className="text-xs text-text-muted">No group chosen yet: only linked repositories are scanned.</p>
      ) : (
        <ul className="divide-y divide-border-base">
          {groups.map((g) => {
            const f = figures?.groups.find((x) => x.serverId === g.serverId && x.id === g.id);
            return (
              <li key={`${g.serverId}:${g.id}`} className="flex items-center justify-between gap-3 py-2 first:pt-0">
                <span className="min-w-0">
                  <span className="block break-all font-medium">{g.path}</span>
                  <span className={`block text-xs ${f?.problem ? "text-danger" : "text-text-muted"}`}>
                    {serverName(g.serverId)} ·{" "}
                    {f?.problem ?? (f && f.repositories !== null ? `${formatNumber(f.repositories)} repositories, ${formatNumber(f.linked ?? 0)} of them linked to a project` : preview.error ? "GitLab could not be asked" : "counting…")}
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
      <div className="flex flex-wrap items-center gap-2">
        {list.length > 1 && server ? (
          <Select ariaLabel="GitLab server" value={server.id} onChange={setChosenServer} options={list.map((s) => ({ value: s.id, label: s.name }))} />
        ) : null}
        <div className="min-w-0 flex-1">
          <TextInput value={q} onChange={setQ} placeholder="Add a group: type a part of its name" ariaLabel="Add a GitLab group" />
        </div>
      </div>
      {groups.length >= 50 ? (
        <p className="text-xs text-text-muted">50 groups at most. Choose a group higher up instead.</p>
      ) : !typed ? null : found.isLoading ? (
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
                disabled={has(g.id) || inside(g.path)}
                onClick={() => {
                  onChange([...groups, { serverId: server!.id, id: g.id, path: g.path }]);
                  setQ("");
                }}
                className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left hover:bg-bg-subtle disabled:cursor-default disabled:hover:bg-transparent"
              >
                <span className="break-all">{g.path}</span>
                <span className="shrink-0 text-xs text-text-muted">{has(g.id) ? "chosen" : inside(g.path) ? "already included" : "Add"}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {figures && groups.length > 0 ? (
        <p className="text-xs text-text-muted">
          With these groups <span className="font-semibold text-text-base">{formatNumber(figures.linked + figures.more)}</span> repositories are scanned: {formatNumber(figures.linked)} linked{" "}
          {figures.linked === 1 ? "one" : "ones"} and {formatNumber(figures.more)} more.
        </p>
      ) : null}
    </div>
  );
}

/**
 * Branches per environment: exact names, comma-separated. A repository is scanned on its default
 * branch and on each listed branch it has; its findings say which branches, and so which
 * environments, they are on.
 */
function BranchLists({
  value,
  onChange,
}: {
  value: SecretScanningConfig["environmentBranches"];
  onChange: (next: SecretScanningConfig["environmentBranches"], bad: Record<string, string[]>) => void;
}) {
  const environments = useEnvironments();
  const [texts, setTexts] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(value).map(([id, list]) => [id, list.join(", ")])),
  );
  const [bad, setBad] = useState<Record<string, string[]>>({});
  const list = environments.data?.environments ?? [];
  const change = (id: string, text: string) => {
    const names = linesOf(text, true);
    const wrong = names.filter((n) => !secretBranchNameSchema.safeParse(n).success);
    const nextBad = { ...bad, [id]: wrong };
    const next = { ...value };
    const good = [...new Set(names.filter((n) => !wrong.includes(n)))];
    if (good.length > 0) next[id] = good;
    else delete next[id];
    setTexts({ ...texts, [id]: text });
    setBad(nextBad);
    onChange(next, nextBad);
  };
  return (
    <fieldset className="flex flex-col gap-3 md:col-span-2">
      <legend className="mb-1 text-xs font-medium text-text-muted">Branches per environment</legend>
      <p className="text-xs text-text-muted">
        Each repository is scanned on its default branch, and on each branch listed here that it has: its history and its current files.
        Exact names, separated by commas. A finding shows its branches, and so its environments.
      </p>
      {environments.isLoading ? (
        <LoadingBlock />
      ) : list.length === 0 ? (
        <p className="text-xs text-text-faint">No environments yet.</p>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {list.map((env) => (
            <FormRow
              key={env.id}
              label={env.name}
              hint="For example: main, master"
              error={(bad[env.id] ?? []).length > 0 ? `Not a branch name: ${(bad[env.id] ?? []).join(", ")}. Letters, digits and . _ / - only.` : undefined}
            >
              <TextInput
                value={texts[env.id] ?? ""}
                onChange={(v) => change(env.id, v)}
                placeholder="No branch besides the default one"
                ariaLabel={`Branches for ${env.name}`}
              />
            </FormRow>
          ))}
        </div>
      )}
    </fieldset>
  );
}

/** One entry per line (commas too, for words); blanks dropped. */
function linesOf(text: string, commas = false): string[] {
  return text
    .split(commas ? /[\n,]/ : /\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * The platform's detection rules on top of gitleaks' built-in ones. Hiding is reversible: the
 * findings stay, listed under Findings › Hidden by detection rules. A preview counts what a change
 * would hide before it is saved.
 */
function DetectionRulesCard() {
  const state = useSecretRules();
  const save = useSetSecretRules();
  const preview = usePreviewSecretRules();
  const [draft, setDraft] = useState<SecretRules | null>(null);
  const [pathsText, setPathsText] = useState("");
  const [wordsText, setWordsText] = useState("");

  const saved = state.data?.rules;
  useEffect(() => {
    if (saved && !draft) {
      setDraft(saved);
      setPathsText(saved.skipPaths.join("\n"));
      setWordsText(saved.placeholderWords.join("\n"));
    }
  }, [saved, draft]);

  const rules: SecretRules | null = draft
    ? { ...draft, skipPaths: linesOf(pathsText), placeholderWords: linesOf(wordsText, true).map((w) => w.toLowerCase()) }
    : null;
  const key = JSON.stringify(rules);
  const changed = !!saved && !!rules && JSON.stringify(saved) !== key;

  // Count what the rules on screen would hide, a moment after the last change.
  const { mutate: runPreview } = preview;
  useEffect(() => {
    if (!rules) return;
    const t = setTimeout(() => runPreview(rules), 400);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, runPreview]);

  if (state.isLoading || !rules || !draft) return <Card><LoadingBlock /></Card>;
  if (state.error || !state.data) return <ErrorBanner error={state.error} onRetry={() => void state.refetch()} />;

  const seen = state.data.rulesSeen;
  const offNotSeen = draft.disabledRules.filter((r) => !seen.some((s) => s.ruleId === r));
  const toggleRule = (ruleId: string, off: boolean) =>
    setDraft({ ...draft, disabledRules: off ? [...draft.disabledRules, ruleId] : draft.disabledRules.filter((r) => r !== ruleId) });
  const p = preview.data;
  const restore = () => {
    setDraft(DEFAULT_SECRET_RULES);
    setPathsText(DEFAULT_SECRET_RULES.skipPaths.join("\n"));
    setWordsText(DEFAULT_SECRET_RULES.placeholderWords.join("\n"));
  };

  return (
    <Card>
      <CardHeader
        title="Detection Rules"
        subtitle="gitleaks' built-in rules (about 220), plus these. A repository's own .gitleaks.toml and .gitleaksignore are never used."
        actions={
          <div className="flex gap-2">
            <Button onClick={restore}>Starter set</Button>
            <Button variant="primary" disabled={!changed || save.isPending || preview.isError} onClick={() => save.mutate(rules)}>
              Save
            </Button>
          </div>
        }
      />
      <div className="grid gap-6 p-4 md:grid-cols-2">
        <div className="flex flex-col gap-4">
          <div>
            <p className="mb-1 text-xs font-medium text-text-muted">Rules turned off</p>
            {seen.length === 0 && offNotSeen.length === 0 ? (
              <p className="text-xs text-text-faint">No findings yet: the rules found appear here to choose from.</p>
            ) : (
              <div className="flex max-h-56 flex-col gap-1 overflow-y-auto rounded-md border border-border-base p-2">
                {[...seen.map((s) => ({ id: s.ruleId, open: s.open })), ...offNotSeen.map((id) => ({ id, open: 0 }))].map((r) => (
                  <Checkbox
                    key={r.id}
                    checked={draft.disabledRules.includes(r.id)}
                    onChange={(off) => toggleRule(r.id, off)}
                    label={`${r.id}${r.open > 0 ? ` (${formatNumber(r.open)} open)` : ""}`}
                  />
                ))}
              </div>
            )}
            <p className="mt-1 text-xs text-text-muted">
              Ticked: its findings are hidden, not deleted. <span className="font-mono">generic-api-key</span> is where most false positives come from.
            </p>
          </div>
          <div>
            <Checkbox
              checked={draft.skipTestFolders}
              onChange={(v) => setDraft({ ...draft, skipTestFolders: v })}
              label="Skip test folders and test files"
            />
            <p className="mt-1 text-xs text-text-muted">
              Folders named test, tests, __tests__, spec, fixtures, testdata, mocks; files like x.test.js, x.spec.ts, x_test.go, test_x.py.
            </p>
            {draft.skipTestFolders ? (
              <p className="mt-1 text-xs text-warn">Real keys often end up in tests too. Marking them Test data, with a reason, is the safer way.</p>
            ) : null}
          </div>
        </div>
        <div className="flex flex-col gap-4">
          <FormRow
            label="Skipped paths"
            hint={
              <>
                One pattern per line, matched against the path in the repository (a regular expression, upper and lower case alike), e.g.{" "}
                <span className="font-mono">(^|/)node_modules/</span>.
              </>
            }
          >
            <div className="[&_textarea]:font-mono [&_textarea]:text-xs">
              <Textarea value={pathsText} onChange={setPathsText} rows={7} />
            </div>
          </FormRow>
          <FormRow
            label="Placeholder words"
            hint="One per line. A secret containing one is not reported by the next scans; secrets already found stay until marked."
          >
            <div className="[&_textarea]:font-mono [&_textarea]:text-xs">
              <Textarea value={wordsText} onChange={setWordsText} rows={5} />
            </div>
          </FormRow>
        </div>
      </div>
      <div className="border-t border-border-base px-4 py-3 text-sm">
        {preview.isError ? (
          <ErrorBanner error={preview.error} />
        ) : p ? (
          <>
            <p>
              {changed ? "With these rules: " : "These rules hide "}
              <strong>{formatNumber(p.open.total)}</strong> open {p.open.total === 1 ? "finding" : "findings"}
              {p.open.total > 0
                ? ` (${[
                    p.open.rule ? `${formatNumber(p.open.rule)} rule turned off` : null,
                    p.open.path ? `${formatNumber(p.open.path)} skipped path` : null,
                    p.open.testFolder ? `${formatNumber(p.open.testFolder)} test folder` : null,
                  ]
                    .filter(Boolean)
                    .join(", ")})`
                : ""}
              {changed ? `. Hidden now: ${formatNumber(p.hiddenNow)}.` : "."} Hidden findings stay listed under Findings › Hidden by detection rules.
            </p>
            {p.examples.length > 0 ? (
              <ul className="mt-1 text-xs text-text-muted">
                {p.examples.map((e) => (
                  <li key={`${e.repositoryPath}/${e.file}/${e.ruleId}`}>
                    <span className="font-mono">
                      {e.repositoryPath}/{e.file}
                    </span>{" "}
                    · {e.ruleId} · {SECRET_HIDDEN_LABELS[e.hiddenBy]}
                  </li>
                ))}
              </ul>
            ) : null}
          </>
        ) : (
          <p className="text-text-muted">Counting…</p>
        )}
        {save.error ? <FormError error={save.error} /> : null}
        {save.isSuccess && !changed ? <p className="mt-1 text-xs text-ok">Saved. Recorded in the audit log.</p> : null}
      </div>
    </Card>
  );
}
