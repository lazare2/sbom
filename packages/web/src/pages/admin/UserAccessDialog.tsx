import { useMemo, useState } from "react";
import type { UserSummary } from "@sbom/shared";
import { Badge, Button, Checkbox, ErrorBanner, LoadingBlock, Select, TextInput } from "../../components/ui.tsx";
import { formatNumber } from "../../lib/format.ts";
import {
  useSetSquadLead,
  useSetUserApplicationAccess,
  useSetUserEnvironments,
  useSetUserSquads,
} from "../../lib/mutations.ts";
import {
  useApplicationAccessPreview,
  useEnvironments,
  useGrantableScope,
  useSquads,
  useUserApplicationAccess,
  useUserEnvironments,
  useUserSquads,
  useRoleName,
} from "../../lib/queries.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { ManageDialog, TwoPane, TypeTag, changeWords } from "../../components/ManageDialog.tsx";

type Tab = "squads" | "projects" | "groups" | "reach";

const sameSet = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x) => b.includes(x));
const changes = (a: readonly string[], b: readonly string[]) =>
  a.filter((x) => !b.includes(x)).length + b.filter((x) => !a.includes(x)).length;

/**
 * Giving one person access, in tabs.
 *
 * What decides the meaning of everything else - the environments, and "all projects" versus
 * "only what I grant" - stays at the top, always in view. Below, one tab per way of granting
 * (squads, projects, groups), each with its own search and a count in its name, and a last tab
 * with the full list of what the person will reach, scored live from the boxes as they stand
 * and searchable, with how each project is reached and what saving would take away.
 *
 * Same rules and the same saves as before: environments first, then the grants, then squads,
 * then any team-lead changes - every one of them audited by the server as it was.
 */
export function UserAccessDialog({ target, onClose }: { target: UserSummary | null; onClose: () => void }) {
  const environments = useEnvironments();
  const grantedEnvironments = useUserEnvironments(target?.id ?? null);
  const access = useUserApplicationAccess(target?.id ?? null);
  const squads = useSquads();
  const userSquads = useUserSquads(target?.id ?? null);
  const saveEnvironments = useSetUserEnvironments();
  const saveAccess = useSetUserApplicationAccess();
  const saveSquads = useSetUserSquads();
  const saveLead = useSetSquadLead();
  const roleName = useRoleName();

  const [tab, setTab] = useState<Tab>("squads");
  const [envIds, setEnvIds] = useState<string[] | null>(null);
  const [restricted, setRestricted] = useState<boolean | null>(null);
  const [groupIds, setGroupIds] = useState<string[] | null>(null);
  const [appIds, setAppIds] = useState<string[] | null>(null);
  const [squadIds, setSquadIds] = useState<string[] | null>(null);
  const [leadIds, setLeadIds] = useState<string[] | null>(null);
  const [appSearch, setAppSearch] = useState("");
  const [groupSearch, setGroupSearch] = useState("");
  const debouncedAppSearch = useDebounced(appSearch, 250);

  // Saved state, and the boxes as they stand (saved state until something is touched).
  const savedEnvs = grantedEnvironments.data?.environmentIds ?? [];
  const savedRestricted = access.data?.restricted ?? false;
  const savedGroups = access.data?.groupIds ?? [];
  const savedApps = access.data?.applicationIds ?? [];
  const savedSquads = userSquads.data?.squads.map((s) => s.id) ?? [];
  const savedLeads = userSquads.data?.squads.filter((s) => s.isLead).map((s) => s.id) ?? [];
  const currentEnvs = envIds ?? savedEnvs;
  const currentRestricted = restricted ?? savedRestricted;
  const currentGroups = groupIds ?? savedGroups;
  const currentApps = appIds ?? savedApps;
  const currentSquads = squadIds ?? savedSquads;
  // A lead mark only means something on a squad the person is on.
  const currentLeads = (leadIds ?? savedLeads).filter((id) => currentSquads.includes(id));

  const grantable = useGrantableScope(currentEnvs, debouncedAppSearch);
  const allEnvironments = environments.data?.environments ?? [];
  const isAdmin = target?.role === "admin";
  const loading = grantedEnvironments.isLoading || access.isLoading || userSquads.isLoading;
  const saving = saveEnvironments.isPending || saveAccess.isPending || saveSquads.isPending || saveLead.isPending;

  const unsaved =
    changes(currentEnvs, savedEnvs) +
    (currentRestricted !== savedRestricted ? 1 : 0) +
    changes(currentGroups, savedGroups) +
    changes(currentApps, savedApps) +
    changes(currentSquads, savedSquads) +
    changes(currentLeads, savedLeads.filter((id) => currentSquads.includes(id)));

  // What the boxes reach now, and what the saved grants reach: the difference is what saving takes away.
  const preview = useApplicationAccessPreview(
    target?.id ?? null,
    {
      restricted: currentRestricted,
      groupIds: currentGroups,
      applicationIds: currentApps,
      environmentIds: currentEnvs,
      squadIds: currentSquads,
    },
    !loading,
  );
  const savedPreview = useApplicationAccessPreview(
    target?.id ?? null,
    {
      restricted: savedRestricted,
      groupIds: savedGroups,
      applicationIds: savedApps,
      environmentIds: savedEnvs,
      squadIds: savedSquads,
    },
    !loading && unsaved > 0,
  );
  const reachNow = preview.data?.reachableApplicationCount ?? 0;
  const lost = useMemo(() => {
    if (unsaved === 0 || !preview.data || !savedPreview.data) return [];
    const now = new Set(preview.data.reachable.map((r) => r.id));
    return savedPreview.data.reachable.filter((r) => !now.has(r.id)).map((r) => r.name);
  }, [unsaved, preview.data, savedPreview.data]);

  const blocked = preview.data?.blockedByEnvironment ?? [];
  const blockedTotal = blocked.reduce((sum, gap) => sum + gap.applicationCount, 0);

  const toggle = (list: string[], id: string, on: boolean) => (on ? [...list, id] : list.filter((x) => x !== id));

  function reset() {
    setEnvIds(null);
    setRestricted(null);
    setGroupIds(null);
    setAppIds(null);
    setSquadIds(null);
    setLeadIds(null);
    setAppSearch("");
    setGroupSearch("");
    setTab("squads");
    saveEnvironments.reset();
    saveAccess.reset();
    saveSquads.reset();
    saveLead.reset();
  }

  /*
    Saved in this order, as before: environments first, so a group grant landing next is checked
    against the estates the account will have; then the grants; then squads; then lead marks,
    which need the memberships to exist.
  */
  async function save() {
    if (!target) return;
    if (!sameSet(currentEnvs, savedEnvs)) await saveEnvironments.mutateAsync({ id: target.id, environmentIds: currentEnvs });
    if (currentRestricted !== savedRestricted || !sameSet(currentGroups, savedGroups) || !sameSet(currentApps, savedApps)) {
      await saveAccess.mutateAsync({
        id: target.id,
        body: { restricted: currentRestricted, groupIds: currentGroups, applicationIds: currentApps },
      });
    }
    if (!sameSet(currentSquads, savedSquads)) await saveSquads.mutateAsync({ id: target.id, squadIds: currentSquads });
    for (const squadId of currentSquads) {
      const was = savedLeads.includes(squadId);
      const is = currentLeads.includes(squadId);
      if (was !== is) await saveLead.mutateAsync({ id: squadId, userId: target.id, isLead: is });
    }
    reset();
    onClose();
  }

  const tabs = [
    { id: "squads", label: `Squads (${currentSquads.length})` },
    { id: "projects", label: `Projects (${currentApps.length})` },
    { id: "groups", label: `Groups (${currentGroups.length})` },
    { id: "reach", label: isAdmin ? "Has access to (everything)" : `Has access to (${preview.data ? formatNumber(reachNow) : "…"})` },
  ];

  // Names for what is granted: the grantable lists, else the live preview (an application
  // beyond the first page of the grantable list is still named).
  const appName = (id: string) =>
    grantable.applications.find((a) => a.id === id)?.name ?? preview.data?.reachable.find((r) => r.id === id)?.name ?? "…";
  const appEnv = (id: string) => {
    const envId = grantable.applications.find((a) => a.id === id)?.environmentId;
    return (envId && allEnvironments.find((e) => e.id === envId)?.name) || preview.data?.reachable.find((r) => r.id === id)?.environmentName || "";
  };
  const lower = (tab === "groups" ? groupSearch : "").trim().toLowerCase();
  const squadList = squads.data?.squads ?? [];
  const [squadSearch, setSquadSearch] = useState("");
  const squadLower = squadSearch.trim().toLowerCase();
  const word = (a: readonly string[], b: readonly string[]) => a.filter((x) => !b.includes(x)).length;
  const changeList = [
    ...(changes(currentEnvs, savedEnvs) ? [`${changes(currentEnvs, savedEnvs)} environment ${changes(currentEnvs, savedEnvs) === 1 ? "change" : "changes"}`] : []),
    ...(currentRestricted !== savedRestricted ? ["scope changed"] : []),
    ...changeWords(
      word(currentSquads, savedSquads) + word(currentApps, savedApps) + word(currentGroups, savedGroups),
      word(savedSquads, currentSquads) + word(savedApps, currentApps) + word(savedGroups, currentGroups),
      changes(currentLeads, savedLeads.filter((id) => currentSquads.includes(id))),
    ),
  ];

  const allProjectsNote = (
    <div className="m-5 rounded-md border border-dashed border-border-base bg-bg-subtle p-4 text-sm text-text-muted">
      This person sees <strong className="text-text-base">all projects</strong> in the ticked environments, so there is nothing
      to pick here. Choose "Only the projects and groups I grant" above to give access project by project.
    </div>
  );

  return (
    <ManageDialog
      open={target !== null}
      onClose={() => {
        reset();
        onClose();
      }}
      kind="User"
      title={target?.email ?? ""}
      subtitle={isAdmin ? "An administrator: reaches everything. What is set here applies only if the account becomes a read-only user." : undefined}
      tabs={tabs}
      tab={tab}
      onTab={(t) => setTab(t as Tab)}
      changes={unsaved > 0 ? changeList : []}
      saving={saving}
      error={saveEnvironments.error ?? saveAccess.error ?? saveSquads.error ?? saveLead.error}
      onSave={() => void save()}
      saveLabel="Save access"
      loading={loading}
      top={
        loading ? null : (
          <div className="mb-2 space-y-1.5">
            {/* Always in view: these decide what every tab means. */}
            <section className="flex flex-wrap items-center gap-x-6 gap-y-1.5 rounded-md border border-border-base bg-bg-subtle px-3 py-2">
              <span className="text-xs font-medium text-text-muted">Environments</span>
              {allEnvironments.map((environment) => (
                <Checkbox
                  key={environment.id}
                  checked={currentEnvs.includes(environment.id)}
                  onChange={(on) => setEnvIds(toggle(currentEnvs, environment.id, on))}
                  label={environment.name}
                />
              ))}
              <span className="text-border-strong" aria-hidden="true">
                |
              </span>
              <Checkbox checked={!currentRestricted} onChange={() => setRestricted(false)} label="All projects there" />
              <Checkbox checked={currentRestricted} onChange={() => setRestricted(true)} label="Only what I grant" />
            </section>
            {currentEnvs.length === 0 ? <p className="text-[11px] text-warn">With no environments this person sees only what their squads grant.</p> : null}
            {currentRestricted && currentGroups.length === 0 && currentApps.length === 0 && currentSquads.length === 0 ? (
              <p className="text-[11px] text-warn">Nothing is granted, so this person will see no projects at all.</p>
            ) : null}
            {preview.data && preview.data.emptyGroups.length > 0 ? (
              <p className="text-[11px] text-danger">
                {preview.data.emptyGroups.map((g) => g.name).join(", ")} {preview.data.emptyGroups.length === 1 ? "contains" : "contain"} no
                projects, so granting {preview.data.emptyGroups.length === 1 ? "it" : "them"} reaches nothing.
              </p>
            ) : null}
            {blocked.length > 0 ? (
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-danger">
                <span>
                  {blockedTotal} granted {blockedTotal === 1 ? "project sits" : "projects sit"} in {blocked.map((gap) => gap.environmentName).join(", ")}, which
                  this person cannot reach.
                </span>
                <Button size="sm" onClick={() => setEnvIds([...new Set([...currentEnvs, ...blocked.map((gap) => gap.environmentId)])])}>
                  {blocked.length === 1 ? "Also grant that environment" : "Also grant those environments"}
                </Button>
              </div>
            ) : null}
          </div>
        )
      }
    >
      {tab === "squads" ? (
        <TwoPane
          leftTitle="Squads"
          headers={["Squad", "Role", "Tribe"]}
          leftPlaceholder="Search this person's squads…"
          emptyLeft="On no squad yet."
          rows={currentSquads.map((id) => {
            const q = squadList.find((x) => x.id === id);
            return {
              id,
              name: q?.name ?? "…",
              third: q?.tribes.map((t) => t.name).join(", ") ?? "",
              isNew: !savedSquads.includes(id),
              middle: (
                <Select
                  ariaLabel={`Role in ${q?.name ?? "squad"}`}
                  value={currentLeads.includes(id) ? "lead" : "member"}
                  onChange={(v) => setLeadIds(toggle(currentLeads, id, v === "lead"))}
                  options={[
                    { value: "member", label: roleName("member") },
                    { value: "lead", label: roleName("squad_lead") },
                  ]}
                />
              ),
              onRemove: () => setSquadIds(currentSquads.filter((x) => x !== id)),
            };
          })}
          rightTitle="Add to a squad"
          search={squadSearch}
          onSearch={setSquadSearch}
          rightPlaceholder="Search squads or tribes…"
          addLoading={squads.isLoading}
          addRows={squadList
            .filter(
              (q) =>
                !currentSquads.includes(q.id) &&
                (!squadLower || `${q.name} ${q.tribes.map((t) => t.name).join(" ")}`.toLowerCase().includes(squadLower)),
            )
            .sort((a, b) => a.name.localeCompare(b.name))
            .map((q) => ({
              id: q.id,
              name: q.name,
              sub: [q.tribes.map((t) => t.name).join(", "), `${q.memberCount} members`].filter(Boolean).join(" · "),
              onAdd: () => setSquadIds([...currentSquads, q.id]),
            }))}
          rightHint={`The usual way to give access: a squad brings its projects. A ${roleName("squad_lead").toLowerCase()} may also accept a risk on them.`}
        />
      ) : tab === "projects" || tab === "groups" ? (
        !currentRestricted ? (
          allProjectsNote
        ) : grantable.error ? (
          <div className="p-5">
            <ErrorBanner error={grantable.error} />
          </div>
        ) : tab === "projects" ? (
          <TwoPane
            leftTitle="Projects granted"
            headers={["Project", "Type", "Environment"]}
            leftPlaceholder="Search granted projects…"
            emptyLeft="No projects granted one by one."
            rows={currentApps.map((id) => ({
              id,
              name: appName(id),
              middle: <TypeTag kind="application" />,
              third: appEnv(id),
              isNew: !savedApps.includes(id),
              onRemove: () => setAppIds(currentApps.filter((x) => x !== id)),
            }))}
            rightTitle="Grant a project"
            search={appSearch}
            onSearch={setAppSearch}
            rightPlaceholder="Search applications…"
            addLoading={grantable.isLoading}
            rightNote={grantable.truncated ? <p className="text-[11px] text-warn">More applications exist than are listed: search by name.</p> : null}
            addRows={grantable.applications
              .filter((a) => !currentApps.includes(a.id))
              .sort((a, b) => a.name.localeCompare(b.name))
              .map((a) => ({
                id: a.id,
                name: a.name,
                sub: allEnvironments.find((e) => e.id === a.environmentId)?.name,
                onAdd: () => setAppIds([...currentApps, a.id]),
              }))}
            rightHint="For a service that is in no group yet."
          />
        ) : (
          <TwoPane
            leftTitle="Groups granted"
            headers={["Group", "Type", "Covers"]}
            leftPlaceholder="Search granted groups…"
            emptyLeft="No groups granted."
            rows={currentGroups.map((id) => {
              const g = grantable.groups.find((x) => x.id === id);
              return {
                id,
                name: g?.name ?? "…",
                middle: <TypeTag kind="group" />,
                third: g ? `${g.applicationCount} application${g.applicationCount === 1 ? "" : "s"}` : "",
                isNew: !savedGroups.includes(id),
                onRemove: () => setGroupIds(currentGroups.filter((x) => x !== id)),
              };
            })}
            rightTitle="Grant a group"
            search={groupSearch}
            onSearch={setGroupSearch}
            rightPlaceholder="Search groups…"
            addLoading={grantable.isLoading}
            addRows={grantable.groups
              .filter((g) => !currentGroups.includes(g.id) && (!lower || g.name.toLowerCase().includes(lower)))
              .sort((a, b) => a.name.localeCompare(b.name))
              .map((g) => ({
                id: g.id,
                name: g.name,
                sub: `${g.applicationCount} application${g.applicationCount === 1 ? "" : "s"}`,
                onAdd: () => setGroupIds([...currentGroups, g.id]),
              }))}
            rightHint="A group grant follows the group: applications added to it later are included."
          />
        )
      ) : (
        <div className="h-full overflow-y-auto px-5 py-4">
          <ReachTab preview={preview.data ?? null} loading={preview.isLoading} error={preview.error} isAdmin={isAdmin} lost={lost} />
        </div>
      )}
    </ManageDialog>
  );
}

/**
 * The full list of projects the person will reach with the boxes as they stand, searchable,
 * each with how it is reached - and, before saving, what the change takes away.
 */
function ReachTab({
  preview,
  loading,
  error,
  isAdmin,
  lost,
}: {
  preview: import("@sbom/shared").ApplicationAccessPreview | null;
  loading: boolean;
  error: unknown;
  isAdmin: boolean;
  lost: string[];
}) {
  const [search, setSearch] = useState("");
  if (isAdmin) {
    return (
      <div className="rounded-md border border-dashed border-border-base bg-bg-subtle p-4 text-sm">
        <p className="font-medium text-text-base">Everything, by role.</p>
        <p className="mt-1 text-[11px] text-text-muted">Administrators reach every project in every environment, including ones created later.</p>
      </div>
    );
  }
  if (error) return <ErrorBanner error={error} />;
  if (loading && !preview) return <LoadingBlock label="Working out what this person will see" />;

  const rows = preview?.reachable ?? [];
  const total = preview?.reachableApplicationCount ?? 0;
  const needle = search.trim().toLowerCase();
  const visible = needle === "" ? rows : rows.filter((r) => r.name.toLowerCase().includes(needle));

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-[220px] flex-1">
          <TextInput value={search} onChange={setSearch} placeholder="Is a project in? Type its name…" ariaLabel="Search the projects this person will see" />
        </div>
        <span className="nums text-xs text-text-muted">
          {needle ? `${visible.length} of ` : ""}
          {formatNumber(total)} {total === 1 ? "project" : "projects"}
        </span>
      </div>
      {lost.length > 0 ? (
        <div className="rounded-md border border-warn/40 bg-warn-subtle p-2.5 text-[11px] text-warn">
          Saving takes away {lost.length} {lost.length === 1 ? "project" : "projects"}: {lost.slice(0, 8).join(", ")}
          {lost.length > 8 ? ` and ${lost.length - 8} more` : ""}.
        </div>
      ) : null}
      <div className="max-h-[46vh] overflow-y-auto rounded-md border border-border-base">
        {rows.length === 0 ? (
          <p className="p-3 text-[11px] text-text-faint">Nothing yet. Tick a squad, a project or a group and this fills in.</p>
        ) : visible.length === 0 ? (
          <p className="p-3 text-[11px] text-text-muted">
            <strong>{search}</strong> is not among the projects this person will see.
          </p>
        ) : (
          <ul className="divide-y divide-border-base">
            {visible.map((row) => (
              <li key={row.id} className="flex items-start justify-between gap-2 px-2.5 py-1.5">
                <span className="text-xs text-text-base">{row.name}</span>
                <span className="flex shrink-0 flex-wrap justify-end gap-1">
                  {row.direct ? <Badge tone="accent">granted directly</Badge> : null}
                  {row.viaGroups.map((group) => (
                    <Badge key={group} tone="neutral" title={`Reached through the group ${group}`}>
                      group: {group}
                    </Badge>
                  ))}
                  {row.viaSquads.map((squad) => (
                    <Badge key={`squad-${squad}`} tone="info" title={`Reached through the squad ${squad}`}>
                      squad: {squad}
                    </Badge>
                  ))}
                  {row.viaTribes.map((tribe) => (
                    <Badge key={`tribe-${tribe}`} tone="info" title={`Assigned to the tribe ${tribe}, which one of this person's squads is under`}>
                      tribe: {tribe}
                    </Badge>
                  ))}
                  {!row.direct && row.viaGroups.length === 0 && row.viaSquads.length === 0 && row.viaTribes.length === 0 ? (
                    <Badge tone="neutral" title="All projects in the ticked environments">
                      environment
                    </Badge>
                  ) : null}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
      {rows.length > 0 && total > rows.length ? (
        <p className="text-[11px] text-text-faint">
          Showing the first {formatNumber(rows.length)} of {formatNumber(total)} by name. Narrow the grant to see the rest.
        </p>
      ) : null}
    </div>
  );
}
