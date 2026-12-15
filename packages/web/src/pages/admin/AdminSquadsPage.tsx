import { ExportTableButton, exportDate, exportList } from "../../components/ExportTable.tsx";
import { SquadDirectoryTab } from "../../components/SquadDirectoryTab.tsx";
import { useDirectorySettings } from "../../lib/directory.ts";
import { useMemo, useState } from "react";
import type { SquadDetail, SquadSummary, UserSummary } from "@sbom/shared";
import { displayName, formatNumber } from "../../lib/format.ts";
import {
  useDeleteSquad,
  useSetSquadAccess,
  useSetSquadMembers,
  useSetSquadLead,
  useUpdateSquad,
  useUpdateSquadSettings,
} from "../../lib/mutations.ts";
import {
  useGrantableScope,
  useSquad,
  useSquadSettings,
  useSquads,
  useTribes,
  useUsers,
  useRoleName,
} from "../../lib/queries.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { SquadFormModal } from "../../components/TeamForms.tsx";
import { AccessFrame, InnerTabs, ManageDialog, TwoPane, TypeTag, changeWords, diffCount } from "../../components/ManageDialog.tsx";
import { sameDetails, TeamDetailsTab, TribeChoice, type TeamDetails } from "../../components/TeamManage.tsx";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  ConfirmDeleteModal,
  EmptyState,
  ErrorBanner,
  FormError,
  LoadingBlock,
  Modal,
  Select,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../../components/ui.tsx";

/**
 * Squads: teams of people, granted projects together.
 *
 * The screen for the way access is meant to be given. Rather than ticking the same twelve
 * services on each new colleague's account, the team is granted them once here, and a person
 * reaches them by being on the team. Taking somebody off the squad takes the access away with
 * nothing else to revisit.
 *
 * A member reaches the squad's projects *in addition to* whatever their own account grants,
 * and the estates those projects live in come with them, so a squad owning a production
 * service is enough on its own. It never opens the rest of that estate.
 */
export function AdminSquadsPage() {
  const squads = useSquads();
  const [editing, setEditing] = useState<SquadSummary | "new" | null>(null);
  const [managing, setManaging] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SquadSummary | null>(null);
  const remove = useDeleteSquad();
  const [search, setSearch] = useState("");

  const all = squads.data?.squads ?? [];
  const needle = search.trim().toLowerCase();
  const list = needle === "" ? all : all.filter((s) => s.name.toLowerCase().includes(needle));

  return (
    <>
      <Card>
        <CardHeader
          title="Squads"
          subtitle="Teams of people granted projects together. Adding someone to a squad gives them everything the squad is granted; removing them takes it away."
          actions={
            <>
              <Button variant="primary" size="sm" onClick={() => setEditing("new")}>
                New squad
              </Button>
              <ExportTableButton
                title="Squads"
                filename="squads"
                rows={list}
                columns={[
                  { header: "Squad", value: (s) => s.name, width: 24 },
                  { header: "Description", value: (s) => s.description, width: 36 },
                  { header: "Tribes", value: (s) => exportList(s.tribes.map((t) => t.name)), width: 24 },
                  { header: "Email", value: (s) => s.email, width: 28 },
                  { header: "Members", value: (s) => s.memberCount, width: 10 },
                  { header: "Groups", value: (s) => s.groupCount, width: 8 },
                  { header: "Projects", value: (s) => s.projectCount, width: 12 },
                  { header: "Reaches", value: (s) => s.reachableProjectCount, width: 10 },
                  { header: "Created", value: (s) => exportDate(s.createdAt), width: 18 },
                ]}
              />
            </>
          }
        />

        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-base px-4 py-3">
          <div className="w-full max-w-xs">
            <TextInput value={search} onChange={setSearch} placeholder="Search squads by name…" ariaLabel="Search squads" />
          </div>
          <RequireTribeSwitch />
        </div>

        {squads.isLoading ? (
          <LoadingBlock label="Loading squads" />
        ) : squads.error ? (
          <div className="p-4">
            <ErrorBanner error={squads.error} onRetry={() => void squads.refetch()} />
          </div>
        ) : all.length === 0 ? (
          <EmptyState
            title="No squads yet"
            hint="Create one per team, grant it the groups and projects the team owns, and add its people. New colleagues then need only to be put on their squad."
          />
        ) : list.length === 0 ? (
          <EmptyState title="No squad matches that search" hint={`Nothing is named like "${search.trim()}".`} />
        ) : (
          <TableWrap>
            {/* Not clickable: everything about a squad is behind Manage. */}
            <Table rowPopup={false}>
              <thead>
                <tr>
                  <Th>Squad</Th>
                  <Th>Tribe</Th>
                  <Th>Email</Th>
                  <Th align="right">Members</Th>
                  <Th align="right">Groups</Th>
                  <Th align="right">Projects</Th>
                  {/* The figure that matters; the two counts beside it overlap. */}
                  <Th align="right">Reaches</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {list.map((squad) => (
                  <Tr key={squad.id}>
                    <Td>
                      <span className="font-medium text-text-base">{squad.name}</span>
                      {squad.directoryLink && squad.directoryLink.groupName !== squad.name ? (
                        <span className="ml-2 text-xs text-text-faint">AD: {squad.directoryLink.groupName}</span>
                      ) : null}
                      {squad.description ? (
                        <span className="ml-2 text-xs text-text-muted">{squad.description}</span>
                      ) : null}
                    </Td>
                    <Td>
                      {squad.tribes.length === 0 ? (
                        <span className="text-text-faint">-</span>
                      ) : (
                        <span className="flex flex-wrap gap-1">
                          {squad.tribes.map((t) => (
                            <Badge key={t.id} tone="info">
                              {t.name}
                            </Badge>
                          ))}
                        </span>
                      )}
                    </Td>
                    <Td>
                      {squad.email ?? <span className="text-text-faint">-</span>}
                    </Td>
                    <Td align="right" className="nums">
                      {squad.directoryLink ? (
                        <Badge
                          tone={squad.directoryLink.status === "ok" ? "info" : "warn"}
                          title={
                            squad.directoryLink.status === "gone"
                              ? `The AD group "${squad.directoryLink.groupName}" no longer exists; the squad is left as it is`
                              : squad.directoryLink.status === "unmatched"
                                ? `The AD group "${squad.directoryLink.groupName}" no longer matches the squad-group rule; the squad is left as it is`
                                : `Members come from the AD group "${squad.directoryLink.groupName}"`
                          }
                        >
                          AD
                        </Badge>
                      ) : null}{" "}
                      {formatNumber(squad.memberCount)}
                    </Td>
                    <Td align="right" className="nums">
                      {formatNumber(squad.groupCount)}
                    </Td>
                    <Td align="right" className="nums">
                      {formatNumber(squad.projectCount)}
                    </Td>
                    <Td align="right" className="nums">
                      {squad.reachableProjectCount === 0 ? (
                        <Badge tone="warn" title="Granted nothing yet, so its members gain nothing from it.">
                          0
                        </Badge>
                      ) : (
                        formatNumber(squad.reachableProjectCount)
                      )}
                    </Td>
                    <Td align="right">
                      <Button size="sm" variant="primary" onClick={() => setManaging(squad.id)}>
                        Manage
                      </Button>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <SquadFormModal
        key={editing === "new" ? "new" : (editing?.id ?? "none")}
        target={editing}
        onClose={() => setEditing(null)}
        // Straight on to members and access: a new squad with neither does nothing.
        onSaved={(squad, created) => {
          if (created) setManaging(squad.id);
        }}
      />

      {managing ? (
        <ManageSquadModal
          squadId={managing}
          onClose={() => setManaging(null)}
          onDelete={() => {
            const target = all.find((x) => x.id === managing);
            if (!target) return;
            remove.reset();
            setDeleteTarget(target);
          }}
        />
      ) : null}

      <ConfirmDeleteModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        confirmWord={deleteTarget?.name ?? ""}
        title="Delete squad"
        busy={remove.isPending}
        onConfirm={() => {
          if (!deleteTarget) return;
          remove.mutate(deleteTarget.id, {
            onSuccess: () => {
              setDeleteTarget(null);
              setManaging(null);
            },
          });
        }}
      >
        <FormError error={remove.error} />
        <p>
          Deletes <strong className="text-text-base">{deleteTarget?.name}</strong>. Its{" "}
          {deleteTarget?.memberCount ?? 0} members keep their accounts and their own grants, but
          lose what this squad gave them immediately.
        </p>
      </ConfirmDeleteModal>
    </>
  );
}

// ---------------------------------------------------------------------------

/**
 * Whether every squad must sit under a tribe. Off by default, so squads can be set up before the
 * tribes are; turning it on applies to new squads and to any squad whose tribes are next edited.
 */
function RequireTribeSwitch() {
  const settings = useSquadSettings();
  const save = useUpdateSquadSettings();
  const on = settings.data?.settings.requireTribe === true;
  return (
    <div className="flex items-center gap-2">
      <Checkbox
        label="Every squad must belong to a tribe"
        checked={on}
        disabled={settings.isLoading || save.isPending}
        onChange={(next) => save.mutate({ requireTribe: next })}
      />
      {save.error ? <span className="text-xs text-danger">Could not save</span> : null}
    </div>
  );
}

// ---------------------------------------------------------------------------

/**
 * Who is on the squad, and what it is granted, in the shared People & access frame: members
 * and access are two tabs of one fixed-size dialog, and one Save applies every change.
 * Saved in order: members first (a lead mark needs the membership), then lead marks, then
 * access - each its own audited call, so a failure part-way names the step that failed.
 */
function ManageSquadModal({ squadId, onClose, onDelete }: { squadId: string; onClose: () => void; onDelete: () => void }) {
  const squad = useSquad(squadId);
  const detail = squad.data?.squad ?? null;
  if (!detail) {
    return (
      <ManageDialog kind="Squad" title="…" tabs={[]} tab="" onTab={() => {}} changes={[]} saving={false} onClose={onClose} loading={!squad.error} error={squad.error}>
        {null}
      </ManageDialog>
    );
  }
  return <SquadEditor key={detail.updatedAt} squad={detail} onClose={onClose} onDelete={onDelete} />;
}

interface Person {
  id: string;
  email: string;
  name: string;
  lead: boolean;
  admin: boolean;
  /** On the squad through its AD group: removed only in AD. */
  fromDirectory: boolean;
  /** Has an account but has never signed in to it. */
  neverSignedIn: boolean;
}

function SquadEditor({ squad, onClose, onDelete }: { squad: SquadDetail; onClose: () => void; onDelete: () => void }) {
  const saveMembers = useSetSquadMembers();
  const saveLead = useSetSquadLead();
  const saveAccess = useSetSquadAccess();
  const update = useUpdateSquad();
  const roleName = useRoleName();
  const tribes = useTribes();
  const squadSettings = useSquadSettings();
  const [section, setSection] = useState<"access" | "details">("access");
  const [tab, setTab] = useState<"members" | "access" | "tribe" | "directory">("members");
  const savedDetails: TeamDetails = { name: squad.name, email: squad.email ?? "", description: squad.description ?? "" };
  const [details, setDetails] = useState<TeamDetails>(savedDetails);
  const [tribe, setTribe] = useState<string | null | "keep">("keep");
  // The AD Group tab, once a directory is set up (or the squad is still linked to one).
  const directory = useDirectorySettings();
  const showDirectory = !!directory.data?.connection || !!squad.directoryLink;
  const [seg, setSeg] = useState<"groups" | "projects">("groups");
  const [search, setSearch] = useState("");
  const debounced = useDebounced(search, 250);

  const savedPeople: Person[] = squad.members.map((m) => ({
    id: m.id,
    email: m.email,
    name: displayName(m) || m.email,
    lead: m.isLead,
    admin: m.role === "admin",
    fromDirectory: m.source === "directory",
    neverSignedIn: m.lastLoginAt === null,
  }));
  const [people, setPeople] = useState<Person[]>(savedPeople);
  const [groups, setGroups] = useState(squad.groups);
  const [apps, setApps] = useState(squad.projects);

  const users = useUsers({ search: tab === "members" ? debounced || undefined : undefined, pageSize: 50, sortBy: "lastName", sortDir: "asc" });
  const grantable = useGrantableScope(tab === "access" && seg === "projects" ? debounced : "");
  const link = squad.directoryLink;

  const savedIds = savedPeople.map((p) => p.id);
  const memberDiff = diffCount(savedIds, people.map((p) => p.id));
  const roleChanges = people.filter((p) => savedPeople.some((x) => x.id === p.id && x.lead !== p.lead)).length +
    people.filter((p) => !savedIds.includes(p.id) && p.lead).length;
  const groupDiff = diffCount(squad.groups.map((g) => g.id), groups.map((g) => g.id));
  const appDiff = diffCount(squad.projects.map((a) => a.id), apps.map((a) => a.id));
  const savedTribe = squad.tribes.length === 1 ? squad.tribes[0]!.id : squad.tribes.length === 0 ? null : "keep";
  const tribeChanged = tribe !== "keep" && tribe !== savedTribe;
  const detailsChanged = !sameDetails(details, savedDetails);
  const changes = [
    ...changeWords(
      memberDiff.added + groupDiff.added + appDiff.added,
      memberDiff.removed + groupDiff.removed + appDiff.removed,
      roleChanges,
    ),
    ...(tribeChanged ? ["tribe changed"] : []),
    ...(detailsChanged ? ["details changed"] : []),
  ];
  const saving = saveMembers.isPending || saveLead.isPending || saveAccess.isPending || update.isPending;

  async function save() {
    if (memberDiff.added + memberDiff.removed > 0) await saveMembers.mutateAsync({ id: squad.id, userIds: people.map((p) => p.id) });
    for (const p of people) {
      const was = savedPeople.find((x) => x.id === p.id)?.lead ?? false;
      if (was !== p.lead) await saveLead.mutateAsync({ id: squad.id, userId: p.id, isLead: p.lead });
    }
    if (groupDiff.added + groupDiff.removed + appDiff.added + appDiff.removed > 0) {
      await saveAccess.mutateAsync({ id: squad.id, body: { groupIds: groups.map((g) => g.id), projectIds: apps.map((a) => a.id) } });
    }
    if (tribeChanged || detailsChanged) {
      await update.mutateAsync({
        id: squad.id,
        body: {
          ...(detailsChanged ? { name: details.name.trim(), email: details.email.trim(), description: details.description.trim() } : {}),
          ...(tribeChanged ? { tribeIds: tribe ? [tribe as string] : [] } : {}),
        },
      });
    }
    onClose();
  }

  const reach = groups.reduce((n, g) => n + (grantable.groups.find((x) => x.id === g.id)?.projectCount ?? 0), 0) + apps.length;
  const lower = debounced.trim().toLowerCase();

  return (
    <ManageDialog
      kind="Squad"
      title={squad.name}
      subtitle={[
        squad.tribes.length ? `Tribe: ${squad.tribes.map((t) => t.name).join(", ")}` : "In no tribe",
        link ? `Members from AD group ${link.groupName}` : null,
      ]
        .filter(Boolean)
        .join(" · ")}
      tabs={[
        { id: "access", label: "Access" },
        { id: "details", label: "Details" },
      ]}
      tab={section}
      onTab={(t) => setSection(t as typeof section)}
      changes={changes}
      saving={saving}
      error={saveMembers.error ?? saveLead.error ?? saveAccess.error ?? update.error}
      onSave={() => void save()}
      onClose={onClose}
      onDelete={onDelete}
    >
      {section === "details" ? (
        <TeamDetailsTab
          kind="squad"
          value={details}
          onChange={setDetails}
          nameHint="Commas are not allowed: a project's squad attribute lists squads separated by commas."
        />
      ) : (
      <AccessFrame
        head={
          <InnerTabs
            label="Access"
            tabs={[
              { id: "members", label: `Members (${people.length})` },
              { id: "access", label: `Projects (${groups.length + apps.length})` },
              { id: "tribe", label: "Tribe" },
              ...(showDirectory ? [{ id: "directory", label: "AD Group" }] : []),
            ]}
            tab={tab}
            onTab={(t) => {
              setTab(t as typeof tab);
              setSearch("");
            }}
          />
        }
      >
      {tab === "tribe" ? (
        <TribeChoice
          tribes={(tribes.data?.tribes ?? []).map((t) => ({ id: t.id, name: t.name })).sort((a, b) => a.name.localeCompare(b.name))}
          current={squad.tribes}
          value={tribe}
          onChange={setTribe}
          required={squadSettings.data?.settings.requireTribe === true}
        />
      ) : tab === "directory" ? (
        <SquadDirectoryTab squad={squad} enabled={directory.data?.enabled ?? false} />
      ) : tab === "members" ? (
        <TwoPane
          leftTitle="Members"
          headers={["Person", "Role", ""]}
          leftPlaceholder="Search members…"
          emptyLeft="Nobody is on this squad yet."
          leftCount={
            squad.directoryOnly.length
              ? `${people.length} on the squad · ${squad.directoryOnly.length} more in AD`
              : undefined
          }
          rows={[
            ...people.map((p) => ({
            id: p.id,
            name: p.name,
            sub: p.email,
            isNew: !savedIds.includes(p.id),
            third:
              [
                link ? (p.fromDirectory ? "from AD" : "added by hand") : null,
                p.neverSignedIn && savedIds.includes(p.id) ? "never signed in" : null,
                p.admin ? "admin" : null,
              ]
                .filter(Boolean)
                .join(" · ") || undefined,
            middle: (
              <Select
                ariaLabel={`Role of ${p.name}`}
                value={p.lead ? "lead" : "member"}
                onChange={(v) => setPeople((l) => l.map((x) => (x.id === p.id ? { ...x, lead: v === "lead" } : x)))}
                options={[
                  { value: "member", label: roleName("member") },
                  { value: "lead", label: roleName("squad_lead") },
                ]}
              />
            ),
            // Somebody the AD group brought can only leave through AD; the next sync would add them back.
            onRemove: link && p.fromDirectory ? undefined : () => setPeople((l) => l.filter((x) => x.id !== p.id)),
            })),
            // In the AD group, not on the squad: they join when they first sign in (or at the next sync).
            ...squad.directoryOnly.map((d) => ({
              id: `ad:${d.directoryId}`,
              name: d.name ?? d.email ?? d.login ?? d.directoryId,
              sub: [d.email ?? "no email in AD", d.login].filter(Boolean).join(" · "),
              middle: <span className="text-xs text-text-faint">In AD only</span>,
              third:
                d.reason === "no_account"
                  ? "never signed in"
                  : d.reason === "pending"
                    ? "joins at next sync"
                    : "email taken",
            })),
          ]}
          rightTitle="Add people"
          search={search}
          onSearch={setSearch}
          rightPlaceholder="Search by name or email…"
          addLoading={users.isLoading}
          addRows={(users.data?.items ?? [])
            .filter((u) => !people.some((p) => p.id === u.id))
            .map((u: UserSummary) => ({
              id: u.id,
              name: displayName(u) || u.email,
              sub: u.email,
              onAdd: () =>
                setPeople((l) => [
                  ...l,
                  {
                    id: u.id,
                    email: u.email,
                    name: displayName(u) || u.email,
                    lead: false,
                    admin: u.role === "admin",
                    fromDirectory: false,
                    neverSignedIn: false,
                  },
                ]),
            }))}
          rightHint={
            link
              ? `Members come from the AD group ${link.groupName}; remove those in AD. People you add here stay until you remove them, whatever the group says. People in the group who are not on the squad are listed at the end: most join when they first sign in. "Email taken" means an account here has their email but belongs to another AD person; see the sync plan.`
              : `Added people get this squad's access when you save. A ${roleName("squad_lead").toLowerCase()} may also accept a risk on its projects.`
          }
        />
      ) : (
        <TwoPane
          leftTitle="Has access to"
          leftCount={`${formatNumber(reach)} projects reachable, in every environment`}
          headers={["Name", "Type", "Covers"]}
          leftPlaceholder="Search granted groups and projects…"
          emptyLeft="This squad is granted nothing yet, so its members gain nothing from it."
          rows={[
            ...groups.map((g) => ({
              id: "g" + g.id,
              name: g.name,
              middle: <TypeTag kind="group" />,
              third: (() => {
                const n = grantable.groups.find((x) => x.id === g.id)?.projectCount;
                return n === undefined ? "" : `${n} project${n === 1 ? "" : "s"}`;
              })(),
              isNew: !squad.groups.some((x) => x.id === g.id),
              onRemove: () => setGroups((l) => l.filter((x) => x.id !== g.id)),
            })),
            ...apps.map((a) => ({
              id: "a" + a.id,
              name: a.name,
              sub: a.environmentNames.join(" · "),
              middle: <TypeTag kind="project" />,
              third: "1 project",
              isNew: !squad.projects.some((x) => x.id === a.id),
              onRemove: () => setApps((l) => l.filter((x) => x.id !== a.id)),
            })),
          ]}
          rightTitle="Grant access"
          segments={[
            { id: "groups", label: "Groups" },
            { id: "projects", label: "Projects" },
          ]}
          segment={seg}
          onSegment={(v) => {
            setSeg(v as typeof seg);
            setSearch("");
          }}
          search={search}
          onSearch={setSearch}
          rightPlaceholder={seg === "groups" ? "Search groups…" : "Search projects…"}
          addLoading={grantable.isLoading}
          rightNote={
            seg === "projects" && grantable.truncated ? (
              <p className="text-[11px] text-warn">More projects exist than are listed: search by name.</p>
            ) : null
          }
          addRows={
            seg === "groups"
              ? grantable.groups
                  .filter((g) => !groups.some((x) => x.id === g.id) && (!lower || g.name.toLowerCase().includes(lower)))
                  .sort((a, b) => a.name.localeCompare(b.name))
                  .map((g) => ({
                    id: g.id,
                    name: g.name,
                    sub: `${g.projectCount} project${g.projectCount === 1 ? "" : "s"}`,
                    onAdd: () => setGroups((l) => [...l, { id: g.id, name: g.name }]),
                  }))
              : grantable.projects
                  .filter((a) => !apps.some((x) => x.id === a.id))
                  .map((a) => ({
                    id: a.id,
                    name: a.name,
                    sub: a.environmentNames.join(" · ") || "no builds yet",
                    onAdd: () => setApps((l) => [...l, a]),
                  }))
          }
          rightHint={
            seg === "groups"
              ? "A group grants every project in it, including ones added to the group later."
              : "A project grant covers every environment the project is deployed to."
          }
        />
      )}
      </AccessFrame>
      )}
    </ManageDialog>
  );
}
