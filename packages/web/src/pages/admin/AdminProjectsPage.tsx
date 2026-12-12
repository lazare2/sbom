import { environmentApi, projectPath } from "../../lib/projectPaths.ts";
import { useState } from "react";
import { Link } from "react-router";
import type { ProjectInEnvironment } from "@sbom/shared";
import { projectSort, sortDirections } from "@sbom/shared";
import { useServerSort } from "../../lib/useSort.ts";
import { formatDayMonthYear, formatNumber, formatRelative, humanizeKey } from "../../lib/format.ts";
import { useDeleteProject } from "../../lib/mutations.ts";
import { useProjects, useAttributeDefinitions } from "../../lib/queries.ts";
import { readEnum, readNumber, readString, useUrlState } from "../../lib/useUrlState.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { attributeText, ExportTableButton, exportDate, exportList, fetchAllPages } from "../../components/ExportTable.tsx";
import {
  Button,
  Card,
  CardHeader,
  ConfirmDeleteModal,
  EmptyState,
  ErrorBanner,
  FormError,
  LoadingBlock,
  Pagination,
  Select,
  StatusBadge,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
  NAME_COLUMN_MIN_WIDTH,
} from "../../components/ui.tsx";
import { ProjectFormModal } from "./ProjectFormModal.tsx";

const STATUSES = ["", "active", "inactive", "pending_confirmation"] as const;

const spec = {
  defaults: {
    search: "",
    status: "" as (typeof STATUSES)[number],
    sortBy: projectSort.defaultField,
    sortDir: projectSort.defaultDirection,
    sortAttribute: "",
    page: 1,
  },
  parse: (p: URLSearchParams) => ({
    search: readString(p, "search"),
    status: readEnum(p, "status", STATUSES, ""),
    sortBy: readEnum(p, "sortBy", projectSort.fields, projectSort.defaultField),
    sortDir: readEnum(p, "sortDir", sortDirections, projectSort.defaultDirection),
    sortAttribute: readString(p, "sortAttribute"),
    page: readNumber(p, "page", 1),
  }),
};

export function AdminProjectsPage() {
  const { state, setState } = useUrlState(spec);
  const debouncedSearch = useDebounced(state.search, 250);
  const definitions = useAttributeDefinitions();

  const [editing, setEditing] = useState<ProjectInEnvironment | null>(null);
  const [creating, setCreating] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<ProjectInEnvironment | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const deleteApp = useDeleteProject();

  const params = {
    search: debouncedSearch || undefined,
    // Unlike the read-only list, the admin view defaults to every status: this
    // is where inactive records are managed, so hiding them by default would
    // make them unreachable from the one screen meant to manage them.
    status: state.status ? [state.status] : ["active", "inactive", "pending_confirmation"],
    page: state.page,
    pageSize: 25,
    sortBy: state.sortBy,
    sortDir: state.sortDir,
    sortAttribute: state.sortAttribute || undefined,
  };
  const projects = useProjects(params);
  const sort = useServerSort(projectSort, state, setState);

  /* Attribute columns share one sort field - see the projects list for why. */
  function sortByAttribute(key: string) {
    const active = state.sortBy === "attribute" && state.sortAttribute === key;
    if (active) setState({ sortDir: state.sortDir === "asc" ? "desc" : "asc" });
    else setState({ sortBy: "attribute", sortAttribute: key, sortDir: "asc" });
  }
  const attributeSortState = (key: string) =>
    state.sortBy === "attribute" && state.sortAttribute === key ? state.sortDir : false;

  const attributeColumns = (definitions.data ?? []).filter((d) => d.isActive).slice(0, 2);

  return (
    <>
      <Card>
        <CardHeader
          title="Projects"
          subtitle="Register a project before its first scan to have CI land on a confirmed record with its attributes already set."
          actions={
            <>
              <Button variant="primary" size="sm" onClick={() => setCreating(true)}>
                Register project
              </Button>
              <ExportTableButton<ProjectInEnvironment>
                title="Projects"
                filename="admin-projects"
                fetchRows={(progress) => fetchAllPages<ProjectInEnvironment>(environmentApi("/projects"), params, progress)}
                columns={[
                  { header: "Project", value: (a) => a.name, width: 36 },
                  {
                    header: "Status",
                    value: (a) =>
                      a.status === "pending_confirmation" ? "Unconfirmed" : a.status === "active" ? "Active" : "Inactive",
                    width: 12,
                  },
                  { header: "Groups", value: (a) => exportList(a.groups.map((g) => g.name)), width: 24 },
                  // Every active attribute, not only the two the table has room for.
                  ...(definitions.data ?? [])
                    .filter((d) => d.isActive)
                    .map((d) => ({ header: d.label, value: (a: ProjectInEnvironment) => attributeText(a.attributes[d.key]), width: 18 })),
                  { header: "Scans", value: (a) => a.scanCount, width: 8 },
                  { header: "Last Scan", value: (a) => exportDate(a.lastScanAt), width: 18 },
                  { header: "Created", value: (a) => exportDate(a.createdAt), width: 18 },
                  { header: "Created By", value: (a) => a.createdBy ?? "", width: 28 },
                ]}
              />
            </>
          }
        />

        <div className="flex flex-wrap items-center gap-2 border-b border-border-base px-4 py-2.5">
          <div className="w-64">
            <TextInput
              value={state.search}
              onChange={(v) => setState({ search: v })}
              placeholder="Search by name…"
              ariaLabel="Search projects"
            />
          </div>
          <Select
            value={state.status}
            ariaLabel="Filter by status"
            onChange={(v) => setState({ status: v })}
            options={[
              { value: "", label: "All statuses" },
              { value: "active", label: "Active" },
              { value: "inactive", label: "Inactive" },
              { value: "pending_confirmation", label: "Unconfirmed" },
            ]}
          />
        </div>

        {actionError ? (
          <div className="px-4 pt-3">
            <FormError error={actionError} />
          </div>
        ) : null}

        {projects.isLoading ? (
          <LoadingBlock label="Loading projects" />
        ) : projects.error ? (
          <div className="p-4">
            <ErrorBanner error={projects.error} onRetry={() => void projects.refetch()} />
          </div>
        ) : !projects.data || projects.data.items.length === 0 ? (
          <EmptyState
            title="No projects match"
            hint="Register one, or wait for a CI pipeline to post its first SBOM."
          />
        ) : (
          <>
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th minWidth={NAME_COLUMN_MIN_WIDTH} onSort={() => sort.toggle("name")} sorted={sort.stateOf("name")}>
                      Name
                    </Th>
                    <Th onSort={() => sort.toggle("status")} sorted={sort.stateOf("status")}>
                      Status
                    </Th>
                    {attributeColumns.map((d) => (
                      <Th
                        key={d.key}
                        onSort={() => sortByAttribute(d.key)}
                        sorted={attributeSortState(d.key)}
                      >
                        {d.label || humanizeKey(d.key)}
                      </Th>
                    ))}
                    <Th onSort={() => sort.toggle("scanCount")} sorted={sort.stateOf("scanCount")} align="right">
                      Scans
                    </Th>
                    <Th onSort={() => sort.toggle("lastScanAt")} sorted={sort.stateOf("lastScanAt")}>
                      Last Scan
                    </Th>
                    <Th onSort={() => sort.toggle("createdAt")} sorted={sort.stateOf("createdAt")}>
                      Created
                    </Th>
                    <Th />
                  </tr>
                </thead>
                <tbody>
                  {projects.data.items.map((app) => (
                    <Tr key={app.id}>
                      <Td>
                        <Link
                          to={projectPath(app.id, app.environment.id)}
                          className="font-medium text-accent hover:underline"
                        >
                          {app.name}
                        </Link>
                      </Td>
                      <Td>
                        <StatusBadge status={app.status} />
                      </Td>
                      {attributeColumns.map((d) => (
                        <Td key={d.key} className="text-text-muted">
                          {app.attributes[d.key] === undefined || app.attributes[d.key] === null
                            ? " - "
                            : String(app.attributes[d.key])}
                        </Td>
                      ))}
                      <Td align="right" className="nums">
                        {formatNumber(app.scanCount)}
                      </Td>
                      <Td title={app.lastScanAt ?? ""}>{formatRelative(app.lastScanAt)}</Td>
                      <Td className="nums" title={app.createdBy ? `Created by ${app.createdBy}` : undefined}>
                        {formatDayMonthYear(app.createdAt)}
                      </Td>
                      <Td align="right">
                        <div className="flex justify-end gap-1.5">
                          {app.status === "pending_confirmation" ? (
                            <Link
                              to="/admin/pending"
                              className="inline-flex items-center rounded-md border border-border-strong bg-bg-raised px-2 py-1 text-xs font-medium text-text-base hover:bg-bg-subtle"
                            >
                              Resolve
                            </Link>
                          ) : (
                            <Button size="sm" onClick={() => setEditing(app)}>
                              Edit
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setActionError(null);
                              setDeleteTarget(app);
                            }}
                          >
                            Delete
                          </Button>
                        </div>
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>

            <Pagination
              page={projects.data.page}
              pageSize={projects.data.pageSize}
              total={projects.data.total}
              totalPages={projects.data.totalPages}
              onPageChange={(p) => setState({ page: p })}
              isFetching={projects.isFetching}
            />
          </>
        )}
      </Card>

      <ProjectFormModal open={creating} onClose={() => setCreating(false)} />
      <ProjectFormModal
        open={editing !== null}
        existing={editing}
        onClose={() => setEditing(null)}
      />

      <ConfirmDeleteModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        confirmWord={deleteTarget?.name ?? ""}
        title={`Delete from ${deleteTarget?.environment.name ?? ""}`}
        busy={deleteApp.isPending}
        onConfirm={() => {
          if (!deleteTarget) return;
          setActionError(null);
          deleteApp.mutate(deleteTarget.id, {
            onSuccess: () => setDeleteTarget(null),
            onError: (err) => setActionError(err),
          });
        }}
      >
        <FormError error={actionError} />
        <p>
          This permanently deletes{" "}
          <strong className="text-text-base">{deleteTarget?.name}</strong> from{" "}
          <strong className="text-text-base">{deleteTarget?.environment.name}</strong>, with all{" "}
          <strong className="text-text-base">{formatNumber(deleteTarget?.scanCount ?? 0)}</strong> of its
          scans there. Other environments keep theirs. There is no undo, and the history cannot be reconstructed.
        </p>
        <p>
          If the project is simply no longer built, mark it{" "}
          <strong className="text-text-base">inactive</strong> instead - it disappears from the default
          list while keeping the history that answers "did we ever ship this package".
        </p>
      </ConfirmDeleteModal>
    </>
  );
}
