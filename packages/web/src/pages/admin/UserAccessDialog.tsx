import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { UserSummary } from "@sbom/shared";
import { Button, ErrorBanner, FormError, LoadingBlock, Select, TextInput } from "../../components/ui.tsx";
import { formatNumber } from "../../lib/format.ts";
import {
  useSetSquadLead,
  useSetUserProjectAccess,
  useSetUserSquads,
  useUpdateUser,
} from "../../lib/mutations.ts";
import {
  useProjectAccessPreview,
  useGrantableScope,
  useSquads,
  useUserProjectAccess,
  useUserSquads,
  useRoleName,
} from "../../lib/queries.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { AccessFrame, InnerTabs, ManageDialog, TwoPane, TypeTag, changeWords } from "../../components/ManageDialog.tsx";
import { UserRolesTab, type TabState } from "./UserRolesPanel.tsx";

type Tab = "squads" | "projects" | "groups" | "reach";
type Section = "access" | "role" | "details";

/** What the window can ask the page to do: these have their own small windows there. */
export interface UserActions {
  onDelete: (user: UserSummary) => void;
  onResetPassword: (user: UserSummary) => void;
  onChangeSignIn: (user: UserSummary) => void;
  onToggleActive: (user: UserSummary) => void;
  toggling: boolean;
}

const sameSet = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x) => b.includes(x));
const changes = (a: readonly string[], b: readonly string[]) =>
  a.filter((x) => !b.includes(x)).length + b.filter((x) => !a.includes(x)).length;

/**
 * Giving one person access, in tabs.
 *
 * What decides the meaning of everything else - "all projects" versus "only what I grant" -
 * stays at the top, always in view. Access is per project and covers every environment the
 * project is deployed to, so there is no environment to pick. Below, one tab per way of granting
 * (squads, projects, groups), each with its own search and a count in its name, and a last tab
 * with the full list of what the person will reach, scored live from the boxes as they stand
 * and searchable, with how each project is reached and what saving would take away.
 *
 * Saved in order: the grants, then squads, then any team-lead changes - each audited by the
 * server.
 */
export function UserAccessDialog({
  target,
  isSelf,
  actions,
  onClose,
}: {
  target: UserSummary | null;
  isSelf: boolean;
  actions: UserActions;
  onClose: () => void;
}) {
  const [section, setSection] = useState<Section>("access");
  const [roleState, setRoleState] = useState<TabState | null>(null);
  const [detailsState, setDetailsState] = useState<TabState | null>(null);
  const access = useUserProjectAccess(target?.id ?? null);
  const squads = useSquads();
  const userSquads = useUserSquads(target?.id ?? null);
  const saveAccess = useSetUserProjectAccess();
  const saveSquads = useSetUserSquads();
  const saveLead = useSetSquadLead();
  const roleName = useRoleName();

  const [tab, setTab] = useState<Tab>("squads");
  const [restricted, setRestricted] = useState<boolean | null>(null);
  const [groupIds, setGroupIds] = useState<string[] | null>(null);
  const [appIds, setAppIds] = useState<string[] | null>(null);
  const [squadIds, setSquadIds] = useState<string[] | null>(null);
  const [leadIds, setLeadIds] = useState<string[] | null>(null);
  const [appSearch, setAppSearch] = useState("");
  const [groupSearch, setGroupSearch] = useState("");
  const debouncedAppSearch = useDebounced(appSearch, 250);

  // Saved state, and the boxes as they stand (saved state until something is touched).
  const savedRestricted = access.data?.restricted ?? false;
  const savedGroups = access.data?.groupIds ?? [];
  const savedApps = access.data?.projectIds ?? [];
  const savedSquads = userSquads.data?.squads.map((s) => s.id) ?? [];
  const savedLeads = userSquads.data?.squads.filter((s) => s.isLead).map((s) => s.id) ?? [];
  const currentRestricted = restricted ?? savedRestricted;
  const currentGroups = groupIds ?? savedGroups;
  const currentApps = appIds ?? savedApps;
  const currentSquads = squadIds ?? savedSquads;
  // A lead mark only means something on a squad the person is on.
  const currentLeads = (leadIds ?? savedLeads).filter((id) => currentSquads.includes(id));

  const grantable = useGrantableScope(debouncedAppSearch);
  const isAdmin = target?.role === "admin";
  const loading = access.isLoading || userSquads.isLoading;
  const saving = saveAccess.isPending || saveSquads.isPending || saveLead.isPending;

  const unsaved =
    (currentRestricted !== savedRestricted ? 1 : 0) +
    changes(currentGroups, savedGroups) +
    changes(currentApps, savedApps) +
    changes(currentSquads, savedSquads) +
    changes(currentLeads, savedLeads.filter((id) => currentSquads.includes(id)));

  // What the boxes reach now, and what the saved grants reach: the difference is what saving takes away.
  const preview = useProjectAccessPreview(
    target?.id ?? null,
    {
      restricted: currentRestricted,
      groupIds: currentGroups,
      projectIds: currentApps,
      squadIds: currentSquads,
    },
    !loading,
  );
  const savedPreview = useProjectAccessPreview(
    target?.id ?? null,
    {
      restricted: savedRestricted,
      groupIds: savedGroups,
      projectIds: savedApps,
      squadIds: savedSquads,
    },
    !loading && unsaved > 0,
  );
  const reachNow = preview.data?.reachableProjectCount ?? 0;
  const lost = useMemo(() => {
    if (unsaved === 0 || !preview.data || !savedPreview.data) return [];
    const now = new Set(preview.data.reachable.map((r) => r.id));
    return savedPreview.data.reachable.filter((r) => !now.has(r.id)).map((r) => r.name);
  }, [unsaved, preview.data, savedPreview.data]);

  const toggle = (list: string[], id: string, on: boolean) => (on ? [...list, id] : list.filter((x) => x !== id));

  function reset() {
    setRestricted(null);
    setGroupIds(null);
    setAppIds(null);
    setSquadIds(null);
    setLeadIds(null);
    setAppSearch("");
    setGroupSearch("");
    setTab("squads");
    setSection("access");
    setRoleState(null);
    setDetailsState(null);
    saveAccess.reset();
    saveSquads.reset();
    saveLead.reset();
  }

  // The grants, then squads, then lead marks, which need the memberships to exist.
  async function save() {
    if (!target) return;
    if (currentRestricted !== savedRestricted || !sameSet(currentGroups, savedGroups) || !sameSet(currentApps, savedApps)) {
      await saveAccess.mutateAsync({
        id: target.id,
        body: { restricted: currentRestricted, groupIds: currentGroups, projectIds: currentApps },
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
    { id: "reach", label: isAdmin ? "Has Access To (everything)" : `Has Access To (${preview.data ? formatNumber(reachNow) : "…"})` },
  ];

  // Names for what is granted: the grantable list, else the live preview (a project beyond
  // the first page of the grantable list is still named).
  const projectOf = (id: string) =>
    grantable.projects.find((p) => p.id === id) ?? preview.data?.reachable.find((r) => r.id === id);
  const appName = (id: string) => projectOf(id)?.name ?? "…";
  const appEnv = (id: string) => projectOf(id)?.environmentNames.join(", ") ?? "";
  const lower = (tab === "groups" ? groupSearch : "").trim().toLowerCase();
  const squadList = squads.data?.squads ?? [];
  const [squadSearch, setSquadSearch] = useState("");
  const squadLower = squadSearch.trim().toLowerCase();
  const word = (a: readonly string[], b: readonly string[]) => a.filter((x) => !b.includes(x)).length;
  const changeList = [
    ...(currentRestricted !== savedRestricted ? ["scope changed"] : []),
    ...changeWords(
      word(currentSquads, savedSquads) + word(currentApps, savedApps) + word(currentGroups, savedGroups),
      word(savedSquads, currentSquads) + word(savedApps, currentApps) + word(savedGroups, currentGroups),
      changes(currentLeads, savedLeads.filter((id) => currentSquads.includes(id))),
    ),
  ];

  const allProjectsNote = (
    <div className="m-5 rounded-md border border-dashed border-border-base bg-bg-subtle p-4 text-sm text-text-muted">
      This person sees <strong className="text-text-base">all projects</strong> in every environment, so there is nothing
      to pick here. Choose "Only the projects and groups I grant" above to give access project by project.
    </div>
  );

  // The footer saves the tab in view; leaving a tab with unsaved changes asks first.
  const accessChanges = unsaved > 0 ? changeList : [];
  const footer =
    section === "access"
      ? { changes: accessChanges, saving, error: saveAccess.error ?? saveSquads.error ?? saveLead.error, onSave: () => void save(), label: "Save access" }
      : section === "role"
        ? { changes: roleState?.changes ?? [], saving: roleState?.saving ?? false, error: roleState?.error, onSave: () => void roleState?.submit(), label: "Save role" }
        : { changes: detailsState?.changes ?? [], saving: detailsState?.saving ?? false, error: detailsState?.error, onSave: () => void detailsState?.submit(), label: "Save details" };
  function switchSection(next: Section) {
    if (next === section) return;
    if (footer.changes.length > 0 && !window.confirm("Leave this tab without saving its changes?")) return;
    if (section === "access") {
      setRestricted(null);
      setGroupIds(null);
      setAppIds(null);
      setSquadIds(null);
      setLeadIds(null);
    }
    if (section === "role") setRoleState(null);
    if (section === "details") setDetailsState(null);
    setSection(next);
  }

  const sees = (
    <div className="flex flex-wrap items-center gap-3">
      <span className="text-xs font-semibold text-text-muted">Sees</span>
      <InnerTabs
        label="What this person sees"
        tabs={[
          { id: "granted", label: "Only what is granted" },
          { id: "all", label: "All projects" },
        ]}
        tab={currentRestricted ? "granted" : "all"}
        onTab={(v) => setRestricted(v === "granted")}
      />
      <span className="text-[11px] text-text-faint">
        {currentRestricted
          ? "Sees the projects of the squads, projects and groups below. A project covers every environment it is in."
          : "Sees every project. Squads still decide My Teams; project and group grants are not needed."}
      </span>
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
      subtitle={isAdmin ? "An administrator reaches everything. What is set under Access applies only if the account becomes a member." : undefined}
      tabs={[
        { id: "access", label: "Access" },
        { id: "role", label: "Role" },
        { id: "details", label: "Details" },
      ]}
      tab={section}
      onTab={(t) => switchSection(t as Section)}
      changes={footer.changes}
      saving={footer.saving}
      error={footer.error}
      onSave={footer.onSave}
      saveLabel={footer.label}
      loading={loading}
      onDelete={isSelf || !target ? undefined : () => actions.onDelete(target)}
    >
      {!target ? null : section === "role" ? (
        <UserRolesTab user={target} isSelf={isSelf} onState={setRoleState} />
      ) : section === "details" ? (
        <UserDetailsTab key={target.id} user={target} isSelf={isSelf} actions={actions} onState={setDetailsState} />
      ) : (
      <AccessFrame
        head={
          <>
            {sees}
            {currentRestricted && currentGroups.length === 0 && currentApps.length === 0 && currentSquads.length === 0 ? (
              <p className="text-[11px] text-warn">Nothing is granted, so this person will see no projects at all.</p>
            ) : null}
            {preview.data && preview.data.emptyGroups.length > 0 ? (
              <p className="text-[11px] text-danger">
                {preview.data.emptyGroups.map((g) => g.name).join(", ")} {preview.data.emptyGroups.length === 1 ? "contains" : "contain"} no
                projects, so granting {preview.data.emptyGroups.length === 1 ? "it" : "them"} reaches nothing.
              </p>
            ) : null}
            <InnerTabs label="Access" tabs={tabs} tab={tab} onTab={(t) => setTab(t as Tab)} />
          </>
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
            headers={["Project", "Type", "Environments"]}
            leftPlaceholder="Search granted projects…"
            emptyLeft="No projects granted one by one."
            rows={currentApps.map((id) => ({
              id,
              name: appName(id),
              middle: <TypeTag kind="project" />,
              third: appEnv(id),
              isNew: !savedApps.includes(id),
              onRemove: () => setAppIds(currentApps.filter((x) => x !== id)),
            }))}
            rightTitle="Grant a project"
            search={appSearch}
            onSearch={setAppSearch}
            rightPlaceholder="Search projects…"
            addLoading={grantable.isLoading}
            rightNote={grantable.truncated ? <p className="text-[11px] text-warn">More projects exist than are listed: search by name.</p> : null}
            addRows={grantable.projects
              .filter((a) => !currentApps.includes(a.id))
              .map((a) => ({
                id: a.id,
                name: a.name,
                sub: a.environmentNames.join(" · ") || "no builds yet",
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
                third: g ? `${g.projectCount} project${g.projectCount === 1 ? "" : "s"}` : "",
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
                sub: `${g.projectCount} project${g.projectCount === 1 ? "" : "s"}`,
                onAdd: () => setGroupIds([...currentGroups, g.id]),
              }))}
            rightHint="A group grant follows the group: projects added to it later are included."
          />
        )
      ) : (
        <div className="h-full overflow-y-auto px-5 py-4">
          <ReachTab preview={preview.data ?? null} loading={preview.isLoading} error={preview.error} isAdmin={isAdmin} lost={lost} />
        </div>
      )}
      </AccessFrame>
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
  preview: import("@sbom/shared").ProjectAccessPreview | null;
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
  const total = preview?.reachableProjectCount ?? 0;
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
              <li key={row.id} className="px-2.5 py-1.5 text-xs text-text-base">
                {row.name}
                {row.environmentNames.length > 0 ? (
                  <span className="ml-1.5 text-[10px] text-text-faint">{row.environmentNames.join(" · ")}</span>
                ) : null}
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

/**
 * The Details tab: the account's name (saved from the window's footer), how it signs in, and
 * whether it may. Changing the sign-in method and resetting a password open their own small
 * windows, because both can hand out a new password that must be shown once.
 */
function UserDetailsTab({
  user,
  isSelf,
  actions,
  onState,
}: {
  user: UserSummary;
  isSelf: boolean;
  actions: UserActions;
  onState: (s: TabState) => void;
}) {
  const update = useUpdateUser();
  const [firstName, setFirstName] = useState(user.firstName ?? "");
  const [lastName, setLastName] = useState(user.lastName ?? "");
  const [notify, setNotify] = useState(user.notificationEmail ?? "");
  const nameDirty = firstName.trim() !== (user.firstName ?? "") || lastName.trim() !== (user.lastName ?? "");
  const notifyDirty = notify.trim() !== (user.notificationEmail ?? "");
  const dirty = nameDirty || notifyDirty;

  const stateKey = `${dirty}|${update.isPending}|${String(update.error)}|${firstName}|${lastName}|${notify}`;
  useEffectOnce(stateKey, () =>
    onState({
      changes: [...(nameDirty ? ["name changed"] : []), ...(notifyDirty ? ["notification email changed"] : [])],
      saving: update.isPending,
      error: update.error,
      submit: async () => {
        await update.mutateAsync({
          id: user.id,
          body: {
            ...(nameDirty ? { firstName: firstName.trim() || null, lastName: lastName.trim() || null } : {}),
            ...(notifyDirty ? { notificationEmail: notify.trim() || null } : {}),
          },
        });
        return true;
      },
    }),
  );

  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto px-5 py-4">
      <Section title="Name" hint="A directory account's name arrives at its first sign-in; what is typed here wins from then on.">
        <div className="grid max-w-lg grid-cols-2 gap-2">
          <TextInput value={firstName} onChange={setFirstName} placeholder="First name" ariaLabel="First name" />
          <TextInput value={lastName} onChange={setLastName} placeholder="Last name" ariaLabel="Last name" />
        </div>
      </Section>
      <Section
        title="Notification email"
        hint={`Where automatic emails go. ${user.email} is only a login name and never receives mail.`}
      >
        <div className="max-w-lg">
          <TextInput value={notify} onChange={setNotify} placeholder="person@example.com" ariaLabel="Notification email" />
          {user.notificationEmailSource === "directory" && !notifyDirty ? (
            <p className="mt-1 text-[11px] text-text-faint">From the directory. An address typed here wins from then on.</p>
          ) : null}
        </div>
      </Section>
      <Section title="Sign-in method">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm">
            {user.authProvider === "local" ? "A password issued here" : "The organization's sign-in (single sign-on or AD)"}
          </span>
          <Button size="sm" onClick={() => actions.onChangeSignIn(user)}>
            Change
          </Button>
          {user.authProvider === "local" ? (
            <Button size="sm" onClick={() => actions.onResetPassword(user)}>
              Reset password
            </Button>
          ) : null}
        </div>
      </Section>
      <Section title="Status">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm">{user.isActive ? "Active" : "Deactivated"}</span>
          {isSelf ? (
            <span className="text-[11px] text-text-faint">Your own account cannot be deactivated here.</span>
          ) : (
            <>
              <Button size="sm" disabled={actions.toggling} onClick={() => actions.onToggleActive(user)}>
                {user.isActive ? "Deactivate" : "Reactivate"}
              </Button>
              <span className="text-[11px] text-text-faint">A deactivated account cannot sign in; everything it did is kept.</span>
            </>
          )}
        </div>
      </Section>
      <FormError error={update.error} />
    </div>
  );
}

function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <section className="rounded-lg border border-border-base bg-bg-subtle/60 p-4">
      <h3 className="text-[11px] font-semibold tracking-wide text-text-muted uppercase">{title}</h3>
      {hint ? <p className="mt-0.5 mb-3 text-xs text-text-muted">{hint}</p> : <div className="mb-3" />}
      {children}
    </section>
  );
}

/** Runs `effect` whenever `key` changes (the tab's state as one string). */
function useEffectOnce(key: string, effect: () => void) {
  useEffect(effect, [key]); // eslint-disable-line react-hooks/exhaustive-deps
}
