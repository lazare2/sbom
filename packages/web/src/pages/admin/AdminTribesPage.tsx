import { ExportTableButton, exportDate } from "../../components/ExportTable.tsx";
import { useState } from "react";
import type { TribeDetail, TribeSummary } from "@sbom/shared";
import { formatNumber } from "../../lib/format.ts";
import { useDeleteTribe, useSetTribeProjects, useSetTribeManagers, useSetTribeSquads, useUpdateTribe } from "../../lib/mutations.ts";
import { useGrantableScope, useRoleName, useSquads, useTribe, useTribes, useUsers } from "../../lib/queries.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { TribeFormModal } from "../../components/TeamForms.tsx";
import { AccessFrame, InnerTabs, ManageDialog, TwoPane, TypeTag, changeWords, diffCount } from "../../components/ManageDialog.tsx";
import { sameDetails, TeamDetailsTab, type TeamDetails } from "../../components/TeamManage.tsx";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ConfirmDeleteModal,
  EmptyState,
  ErrorBanner,
  FormError,
  LoadingBlock,
  Modal,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../../components/ui.tsx";

/**
 * Tribes: the level above squads. Tribe -> squad -> user.
 *
 * A tribe has no members of its own. Its people are the members of its squads, and a squad belongs
 * to one tribe (some keep several from before, until an admin picks one). Projects assigned to a tribe directly are visible to every member of
 * every squad under it, on top of what their squads reach, and show the tribe in their "Tribe"
 * attribute.
 */
export function AdminTribesPage() {
  const tribes = useTribes();
  const [editing, setEditing] = useState<TribeSummary | "new" | null>(null);
  const [managing, setManaging] = useState<{ id: string; tab: TribeTab } | null>(null);
  const roleName = useRoleName();
  const [deleteTarget, setDeleteTarget] = useState<TribeSummary | null>(null);
  const remove = useDeleteTribe();
  const [search, setSearch] = useState("");

  const all = tribes.data?.tribes ?? [];
  const needle = search.trim().toLowerCase();
  const list = needle === "" ? all : all.filter((t) => t.name.toLowerCase().includes(needle));

  return (
    <>
      <Card>
        <CardHeader
          title="Tribes"
          subtitle="Groups of squads. Projects assigned to a tribe are visible to everyone in its squads, and show the tribe in their Tribe attribute."
          actions={
            <>
              <Button variant="primary" size="sm" onClick={() => setEditing("new")}>
                New tribe
              </Button>
              <ExportTableButton
                title="Tribes"
                filename="tribes"
                rows={list}
                columns={[
                  { header: "Tribe", value: (t) => t.name, width: 24 },
                  { header: "Description", value: (t) => t.description, width: 36 },
                  { header: "Email", value: (t) => t.email, width: 28 },
                  { header: "Squads", value: (t) => t.squadCount, width: 8 },
                  { header: "Projects", value: (t) => t.projectCount, width: 10 },
                  { header: "Members", value: (t) => t.memberCount, width: 10 },
                  { header: "Created", value: (t) => exportDate(t.createdAt), width: 18 },
                ]}
              />
            </>
          }
        />

        <div className="border-b border-border-base px-4 py-3">
          <div className="w-full max-w-xs">
            <TextInput value={search} onChange={setSearch} placeholder="Search tribes by name…" ariaLabel="Search tribes" />
          </div>
        </div>

        {tribes.isLoading ? (
          <LoadingBlock label="Loading tribes" />
        ) : tribes.error ? (
          <div className="p-4">
            <ErrorBanner error={tribes.error} onRetry={() => void tribes.refetch()} />
          </div>
        ) : all.length === 0 ? (
          <EmptyState
            title="No tribes yet"
            hint="Create one per tribe in the organization, put its squads under it, and assign the projects that belong to the tribe as a whole."
          />
        ) : list.length === 0 ? (
          <EmptyState title="No tribe matches that search" hint={`Nothing is named like "${search.trim()}".`} />
        ) : (
          <TableWrap>
            {/* Not clickable: everything about a tribe is behind Manage. */}
            <Table rowPopup={false}>
              <thead>
                <tr>
                  <Th>Tribe</Th>
                  <Th>{roleName("tribe_manager")}s</Th>
                  <Th>Email</Th>
                  <Th align="right">Squads</Th>
                  <Th align="right">People</Th>
                  <Th align="right">Projects</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {list.map((tribe) => (
                  <Tr key={tribe.id}>
                    <Td>
                      <span className="font-medium text-text-base">{tribe.name}</span>
                      {tribe.description ? (
                        <div className="text-xs text-text-muted">{tribe.description}</div>
                      ) : null}
                    </Td>
                    <Td>
                      {tribe.managers.length > 0 ? (
                        <span className="flex flex-wrap gap-1">
                          {tribe.managers.map((m) => (
                            <Badge key={m.id} tone="info">
                              {m.name ?? m.email}
                            </Badge>
                          ))}
                        </span>
                      ) : (
                        <span className="text-text-faint">-</span>
                      )}
                    </Td>
                    <Td>{tribe.email ?? <span className="text-text-faint">-</span>}</Td>
                    <Td align="right" className="nums">
                      {tribe.squadCount === 0 ? (
                        <Badge tone="warn" title="No squads, so nobody sees this tribe's projects yet.">
                          0
                        </Badge>
                      ) : (
                        formatNumber(tribe.squadCount)
                      )}
                    </Td>
                    <Td align="right" className="nums">
                      {formatNumber(tribe.memberCount)}
                    </Td>
                    <Td align="right" className="nums">
                      {formatNumber(tribe.projectCount)}
                    </Td>
                    <Td align="right">
                      <Button size="sm" variant="primary" onClick={() => setManaging({ id: tribe.id, tab: "squads" })}>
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

      <TribeFormModal
        key={editing === "new" ? "new" : (editing?.id ?? "none")}
        target={editing}
        onClose={() => setEditing(null)}
        onSaved={(tribe, created) => {
          if (created) setManaging({ id: tribe.id, tab: "squads" });
        }}
      />

      {managing ? (
        <ManageTribeModal
          tribeId={managing.id}
          initialTab={managing.tab}
          onClose={() => setManaging(null)}
          onDelete={() => {
            const target = (tribes.data?.tribes ?? []).find((x) => x.id === managing.id);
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
        title="Delete tribe"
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
          {deleteTarget?.squadCount ?? 0} squads stay as they are. Their members lose only the{" "}
          {deleteTarget?.projectCount ?? 0} projects assigned to this tribe, and those projects
          lose it from their Tribe attribute.
        </p>
      </ConfirmDeleteModal>
    </>
  );
}

// ---------------------------------------------------------------------------

/** The tribe's squads, and the projects assigned to it. Two tabs, saved separately. */
type TribeTab = "squads" | "projects" | "managers";

function ManageTribeModal({ tribeId, initialTab, onClose, onDelete }: { tribeId: string; initialTab: TribeTab; onClose: () => void; onDelete: () => void }) {
  const tribe = useTribe(tribeId);
  const detail = tribe.data?.tribe ?? null;
  if (!detail) {
    return (
      <ManageDialog kind="Tribe" title="…" tabs={[]} tab="" onTab={() => {}} changes={[]} saving={false} onClose={onClose} loading={!tribe.error} error={tribe.error}>
        {null}
      </ManageDialog>
    );
  }
  return <TribeEditor key={detail.updatedAt} tribe={detail} initialTab={initialTab} onClose={onClose} onDelete={onDelete} />;
}

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

/**
 * The tribe in the shared People & access frame: its squads, the projects assigned to it, and
 * its managers, as three tabs of one fixed-size dialog saved with one button.
 */
function TribeEditor({ tribe, initialTab, onClose, onDelete }: { tribe: TribeDetail; initialTab: TribeTab; onClose: () => void; onDelete: () => void }) {
  const update = useUpdateTribe();
  const [section, setSection] = useState<"access" | "details">("access");
  const savedDetails: TeamDetails = { name: tribe.name, email: tribe.email ?? "", description: tribe.description ?? "" };
  const [details, setDetails] = useState<TeamDetails>(savedDetails);
  const detailsChanged = !sameDetails(details, savedDetails);
  const saveSquads = useSetTribeSquads();
  const saveApps = useSetTribeProjects();
  const saveManagers = useSetTribeManagers();
  const roleName = useRoleName();
  const allSquads = useSquads();
  const [tab, setTab] = useState<TribeTab>(initialTab);
  const [search, setSearch] = useState("");
  const debounced = useDebounced(search, 250);
  const lower = debounced.trim().toLowerCase();

  const [squads, setSquads] = useState(tribe.squads);
  const [apps, setApps] = useState(tribe.projects);
  const [managers, setManagers] = useState(tribe.managers);
  const users = useUsers({ search: tab === "managers" ? debounced || undefined : undefined, pageSize: 50, isActive: "true" });
  const grantable = useGrantableScope(tab === "projects" ? debounced : "");

  const d1 = diffCount(tribe.squads.map((x) => x.id), squads.map((x) => x.id));
  const d2 = diffCount(tribe.projects.map((x) => x.id), apps.map((x) => x.id));
  const d3 = diffCount(tribe.managers.map((x) => x.id), managers.map((x) => x.id));
  const changes = [...changeWords(d1.added + d2.added + d3.added, d1.removed + d2.removed + d3.removed), ...(detailsChanged ? ["details changed"] : [])];
  const saving = saveSquads.isPending || saveApps.isPending || saveManagers.isPending || update.isPending;

  async function save() {
    if (!sameSet(tribe.squads.map((x) => x.id), squads.map((x) => x.id))) await saveSquads.mutateAsync({ id: tribe.id, squadIds: squads.map((x) => x.id) });
    if (!sameSet(tribe.projects.map((x) => x.id), apps.map((x) => x.id))) await saveApps.mutateAsync({ id: tribe.id, projectIds: apps.map((x) => x.id) });
    if (!sameSet(tribe.managers.map((x) => x.id), managers.map((x) => x.id))) await saveManagers.mutateAsync({ id: tribe.id, userIds: managers.map((x) => x.id) });
    if (detailsChanged) {
      await update.mutateAsync({ id: tribe.id, body: { name: details.name.trim(), email: details.email.trim(), description: details.description.trim() } });
    }
    onClose();
  }

  const managerLabel = roleName("tribe_manager");
  return (
    <ManageDialog
      kind="Tribe"
      title={tribe.name}
      subtitle="Everyone on a squad in this tribe sees the projects assigned to the tribe."
      tabs={[
        { id: "access", label: "Access" },
        { id: "details", label: "Details" },
      ]}
      tab={section}
      onTab={(t) => setSection(t as typeof section)}
      changes={changes}
      saving={saving}
      error={saveSquads.error ?? saveApps.error ?? saveManagers.error ?? update.error}
      onSave={() => void save()}
      onClose={onClose}
      onDelete={onDelete}
    >
      {section === "details" ? (
        <TeamDetailsTab kind="tribe" value={details} onChange={setDetails} />
      ) : (
      <AccessFrame
        head={
          <InnerTabs
            label="Access"
            tabs={[
              { id: "squads", label: `Squads (${squads.length})` },
              { id: "projects", label: `Projects (${apps.length})` },
              { id: "managers", label: `${managerLabel}s (${managers.length})` },
            ]}
            tab={tab}
            onTab={(t) => {
              setTab(t as TribeTab);
              setSearch("");
            }}
          />
        }
      >
      {tab === "squads" ? (
        <TwoPane
          leftTitle="Squads in this tribe"
          headers={["Squad", "Type", "Size"]}
          leftPlaceholder="Search squads…"
          emptyLeft="No squads in this tribe yet."
          rows={squads.map((q) => ({
            id: q.id,
            name: q.name,
            middle: <TypeTag kind="squad" />,
            third: `${q.memberCount} member${q.memberCount === 1 ? "" : "s"}`,
            isNew: !tribe.squads.some((x) => x.id === q.id),
            onRemove: () => setSquads((l) => l.filter((x) => x.id !== q.id)),
          }))}
          rightTitle="Add squads"
          search={search}
          onSearch={setSearch}
          rightPlaceholder="Search squads…"
          addLoading={allSquads.isLoading}
          addRows={(allSquads.data?.squads ?? [])
            .filter((q) => !squads.some((x) => x.id === q.id) && (!lower || q.name.toLowerCase().includes(lower)))
            .sort((a, b) => a.name.localeCompare(b.name))
            .map((q) => ({
              id: q.id,
              name: q.name,
              sub: q.tribes.length ? `Now in ${q.tribes.map((t) => t.name).join(", ")}` : "In no tribe",
              onAdd: () => setSquads((l) => [...l, { id: q.id, name: q.name, memberCount: q.memberCount }]),
            }))}
          rightHint="A squad belongs to one tribe: adding one here moves it from the tribe it is in."
        />
      ) : tab === "projects" ? (
        <TwoPane
          leftTitle="Projects assigned to this tribe"
          headers={["Project", "Type", "Environments"]}
          leftPlaceholder="Search projects…"
          emptyLeft="No projects assigned to this tribe directly."
          rows={apps.map((a) => ({
            id: a.id,
            name: a.name,
            middle: <TypeTag kind="project" />,
            third: a.environmentNames.join(" · "),
            isNew: !tribe.projects.some((x) => x.id === a.id),
            onRemove: () => setApps((l) => l.filter((x) => x.id !== a.id)),
          }))}
          rightTitle="Add projects"
          search={search}
          onSearch={setSearch}
          rightPlaceholder="Search projects…"
          addLoading={grantable.isLoading}
          rightNote={grantable.truncated ? <p className="text-[11px] text-warn">More projects exist than are listed: search by name.</p> : null}
          addRows={grantable.projects
            .filter((a) => !apps.some((x) => x.id === a.id))
            .map((a) => ({
              id: a.id,
              name: a.name,
              sub: a.environmentNames.join(" · ") || "no builds yet",
              onAdd: () => setApps((l) => [...l, a]),
            }))}
          rightHint="Covers the project in every environment. Its Tribe attribute shows this tribe."
        />
      ) : (
        <TwoPane
          leftTitle={`${managerLabel}s`}
          headers={["Person", "Role", ""]}
          leftPlaceholder="Search…"
          emptyLeft="Nobody yet."
          rows={managers.map((m) => ({
            id: m.id,
            name: m.name ?? m.email,
            sub: m.email,
            middle: <span className="text-xs text-text-muted">{managerLabel}</span>,
            isNew: !tribe.managers.some((x) => x.id === m.id),
            onRemove: () => setManagers((l) => l.filter((x) => x.id !== m.id)),
          }))}
          rightTitle="Add people"
          search={search}
          onSearch={setSearch}
          rightPlaceholder="Search by name or email…"
          addLoading={users.isLoading}
          addRows={(users.data?.items ?? [])
            .filter((u) => !managers.some((m) => m.id === u.id))
            .map((u) => {
              const name = [u.firstName, u.lastName].filter(Boolean).join(" ");
              return { id: u.id, name: name || u.email, sub: u.email, onAdd: () => setManagers((l) => [...l, { id: u.id, email: u.email, name: name || null }]) };
            })}
          rightHint={`A ${managerLabel.toLowerCase()} counts as ${roleName("squad_lead").toLowerCase()} of every squad in ${tribe.name}.`}
        />
      )}
      </AccessFrame>
      )}
    </ManageDialog>
  );
}
