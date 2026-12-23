import { ExportTableButton, exportDate, fetchAllPages } from "../../components/ExportTable.tsx";
import { Link } from "react-router";
import type { AuditLogEntry } from "@sbom/shared";
import { auditSort, sortDirections } from "@sbom/shared";
import { useServerSort } from "../../lib/useSort.ts";
import { formatDateTime, formatRelative } from "../../lib/format.ts";
import { useAuditLog } from "../../lib/queries.ts";
import { readEnum, readNumber, readString, useUrlState } from "../../lib/useUrlState.ts";
import {
  Badge,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Pagination,
  Select,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../../components/ui.tsx";

const TARGET_TYPES = ["", "project_instance", "user", "attribute_definition", "ingest_token"] as const;

/** Human wording for each recorded action, and how alarming it should look. */
const ACTIONS: Record<string, { label: string; tone: "neutral" | "ok" | "warn" | "danger" | "info" }> = {
  "project_instance.create": { label: "Registered project", tone: "ok" },
  "project_instance.update": { label: "Edited project", tone: "neutral" },
  "project.update": { label: "Edited project in every environment", tone: "neutral" },
  "project_instance.delete": { label: "Deleted project", tone: "danger" },
  "project_instance.confirm": { label: "Confirmed project", tone: "ok" },
  "project_instance.merge_once": { label: "Merged (once)", tone: "warn" },
  "project_instance.merge_always": { label: "Merged (permanent alias)", tone: "warn" },
  "project_instance.alias_add": { label: "Added alias", tone: "neutral" },
  "project_instance.alias_remove": { label: "Removed alias", tone: "warn" },
  // Since 0.9.0 projects are platform-wide, and these are recorded against the project.
  "project.delete": { label: "Deleted project", tone: "danger" },
  "project.merge_once": { label: "Merged (once)", tone: "warn" },
  "project.merge_always": { label: "Merged (permanent alias)", tone: "warn" },
  "project.alias_add": { label: "Added alias", tone: "neutral" },
  "project.alias_remove": { label: "Removed alias", tone: "warn" },
  "project.unify": { label: "Made platform-wide", tone: "info" },
  "user.create": { label: "Created account", tone: "ok" },
  "user.update": { label: "Changed account", tone: "neutral" },
  "user.reset_password": { label: "Reset password", tone: "warn" },
  "user.delete": { label: "Deleted account", tone: "danger" },
  "automatic_email.create": { label: "Created automatic email", tone: "ok" },
  "automatic_email.update": { label: "Edited automatic email", tone: "neutral" },
  "automatic_email.enable": { label: "Switched on automatic email", tone: "ok" },
  "automatic_email.disable": { label: "Switched off automatic email", tone: "warn" },
  "automatic_email.delete": { label: "Deleted automatic email", tone: "danger" },
  "automatic_email.retry": { label: "Sent a failed email again", tone: "neutral" },
  "email_template.create": { label: "Copied email template", tone: "ok" },
  "email_template.update": { label: "Edited email template", tone: "neutral" },
  "email_template.restore": { label: "Restored default email template", tone: "warn" },
  "email_template.delete": { label: "Deleted email template", tone: "danger" },
  "email_template.test": { label: "Sent a test email", tone: "neutral" },
  "attribute_definition.create": { label: "Created attribute", tone: "ok" },
  "attribute_definition.update": { label: "Edited attribute", tone: "neutral" },
  "attribute_definition.delete": { label: "Deleted attribute", tone: "danger" },
  "ingest_token.create": { label: "Created CI token", tone: "ok" },
  "ingest_token.revoke": { label: "Revoked CI token", tone: "warn" },
  "ingest_token.delete": { label: "Deleted CI token", tone: "danger" },
  "ingest_token.environment": { label: "Changed CI token environment", tone: "warn" },
  "ingest_token.description": { label: "Changed CI token description", tone: "neutral" },
};

const spec = {
  defaults: {
    targetType: "" as (typeof TARGET_TYPES)[number],
    action: "",
    sortBy: auditSort.defaultField,
    sortDir: auditSort.defaultDirection,
    page: 1,
  },
  parse: (p: URLSearchParams) => ({
    targetType: readEnum(p, "targetType", TARGET_TYPES, ""),
    action: readString(p, "action"),
    sortBy: readEnum(p, "sortBy", auditSort.fields, auditSort.defaultField),
    sortDir: readEnum(p, "sortDir", sortDirections, auditSort.defaultDirection),
    page: readNumber(p, "page", 1),
  }),
};

/**
 * Append-only record of every admin write.
 *
 * The motivating case is a merge: it moves scan history between projects
 * and then deletes the source record, so without this "why does payments-api
 * suddenly have forty more scans, and where did payments_api go" is
 * unanswerable six months later.
 */
export function AdminAuditPage() {
  const { state, setState } = useUrlState(spec);

  const params = {
    targetType: state.targetType || undefined,
    action: state.action || undefined,
    sortBy: state.sortBy,
    sortDir: state.sortDir,
    page: state.page,
    pageSize: 50,
  };
  const entries = useAuditLog(params);
  const sort = useServerSort(auditSort, state, setState);

  return (
    <Card>
      <CardHeader
        title="Audit Log"
        subtitle="Every administrative change, oldest entries retained indefinitely. Ingest activity is not recorded here - scans are their own history."
        actions={
          <ExportTableButton
            title="Audit log"
            filename="audit-log"
            fetchRows={(progress) => fetchAllPages<AuditLogEntry>("/admin/audit-log", params, progress)}
            columns={[
              { header: "When", value: (e) => exportDate(e.createdAt), width: 18 },
              { header: "Who", value: (e) => e.actorEmail, width: 28 },
              { header: "Action", value: (e) => e.action, width: 24 },
              { header: "Object Type", value: (e) => e.targetType, width: 16 },
              { header: "Object Id", value: (e) => e.targetId, width: 38 },
              { header: "Detail", value: (e) => JSON.stringify(e.metadata), width: 80 },
            ]}
          />
        }
      />

      <div className="flex flex-wrap items-center gap-2 border-b border-border-base px-4 py-2.5">
        <Select
          value={state.targetType}
          ariaLabel="Filter by object type"
          onChange={(v) => setState({ targetType: v })}
          options={[
            { value: "", label: "All objects" },
            { value: "project_instance", label: "Projects" },
            { value: "user", label: "Accounts" },
            { value: "attribute_definition", label: "Attributes" },
            { value: "ingest_token", label: "Pipeline tokens" },
          ]}
        />
        <div className="w-56">
          <TextInput
            value={state.action}
            onChange={(v) => setState({ action: v })}
            placeholder="Exact action, e.g. user.delete"
            ariaLabel="Filter by action"
          />
        </div>
      </div>

      {entries.isLoading ? (
        <LoadingBlock label="Loading audit log" />
      ) : entries.error ? (
        <div className="p-4">
          <ErrorBanner error={entries.error} onRetry={() => void entries.refetch()} />
        </div>
      ) : !entries.data || entries.data.items.length === 0 ? (
        <EmptyState
          title="No entries"
          hint="Administrative changes are recorded here as they happen."
        />
      ) : (
        <>
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th onSort={() => sort.toggle("createdAt")} sorted={sort.stateOf("createdAt")}>
                    When
                  </Th>
                  <Th onSort={() => sort.toggle("actorEmail")} sorted={sort.stateOf("actorEmail")}>
                    Who
                  </Th>
                  <Th onSort={() => sort.toggle("action")} sorted={sort.stateOf("action")}>
                    Action
                  </Th>
                  <Th onSort={() => sort.toggle("targetType")} sorted={sort.stateOf("targetType")}>
                    Target
                  </Th>
                  {/* Per-action jsonb. No ordering of it would mean anything across actions. */}
                  <Th>Detail</Th>
                </tr>
              </thead>
              <tbody>
                {entries.data.items.map((entry) => {
                  const meta = ACTIONS[entry.action];
                  return (
                    <Tr key={entry.id}>
                      <Td title={formatDateTime(entry.createdAt)} className="whitespace-nowrap">
                        {formatRelative(entry.createdAt)}
                      </Td>
                      <Td className="text-text-muted">
                        {/* Denormalised at write time, so it survives the actor's
                            account being deleted. */}
                        {entry.actorEmail ?? <span className="text-text-faint">system</span>}
                      </Td>
                      <Td>
                        <Badge tone={meta?.tone ?? "neutral"}>{meta?.label ?? entry.action}</Badge>
                      </Td>
                      <Td>
                        <AuditTarget entry={entry} />
                      </Td>
                      <Td className="text-text-muted">
                        <AuditDetail entry={entry} />
                      </Td>
                    </Tr>
                  );
                })}
              </tbody>
            </Table>
          </TableWrap>

          <Pagination
            page={entries.data.page}
            pageSize={entries.data.pageSize}
            total={entries.data.total}
            totalPages={entries.data.totalPages}
            onPageChange={(p) => setState({ page: p })}
            isFetching={entries.isFetching}
          />
        </>
      )}
    </Card>
  );
}

function str(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function AuditTarget({ entry }: { entry: AuditLogEntry }) {
  const name =
    str(entry.metadata.name) ?? str(entry.metadata.targetName) ?? str(entry.metadata.email) ?? str(entry.metadata.key);

  // Deleted projects keep their id in the row but have no page to link to;
  // rendering a dead link would be worse than plain text.
  if (entry.targetType === "project_instance" && entry.targetId && entry.action !== "project_instance.delete") {
    return (
      <Link to={`/project-instances/${entry.targetId}`} className="text-accent hover:underline">
        {name ?? entry.targetId.slice(0, 8)}
      </Link>
    );
  }

  if (entry.targetType === "project" && entry.targetId && entry.action !== "project.delete") {
    return (
      <Link to={`/projects/${entry.targetId}`} className="text-accent hover:underline">
        {name ?? entry.targetId.slice(0, 8)}
      </Link>
    );
  }

  return <span className="text-text-base">{name ?? entry.targetId?.slice(0, 8) ?? " - "}</span>;
}

/** One line of the most useful field for each action type. */
function AuditDetail({ entry }: { entry: AuditLogEntry }) {
  const m = entry.metadata;

  if (entry.action.startsWith("project_instance.merge") || entry.action.startsWith("project.merge")) {
    const alias = str(m.aliasCreated);
    return (
      <>
        <code className="font-mono text-xs">{str(m.sourceName) ?? "?"}</code> →{" "}
        <code className="font-mono text-xs">{str(m.targetName) ?? "?"}</code>, {String(m.scansMoved ?? 0)}{" "}
        scans moved
        {alias ? <>, alias created</> : null}
      </>
    );
  }

  if (entry.action === "user.update" && m.before && m.after) {
    const before = m.before as { role?: string; isActive?: boolean };
    const after = m.after as { role?: string; isActive?: boolean };
    const parts: string[] = [];
    if (before.role !== after.role) parts.push(`role ${before.role} → ${after.role}`);
    if (before.isActive !== after.isActive) parts.push(after.isActive ? "reactivated" : "deactivated");
    return <>{parts.join(", ") || "no visible change"}</>;
  }

  if (entry.action === "user.create") {
    return <>role {str(m.role) ?? "user"}</>;
  }

  if (entry.action === "user.reset_password") {
    return <>{String(m.sessionsRevoked ?? 0)} session(s) signed out</>;
  }

  if (entry.action === "project_instance.delete") {
    return <>{String(m.scanCount ?? 0)} scans destroyed</>;
  }

  if ((entry.action === "project_instance.update" || entry.action === "project.update") && m.renamed === true) {
    const before = m.before as { name?: string } | undefined;
    return (
      <>
        renamed from <code className="font-mono text-xs">{before?.name ?? "?"}</code>
      </>
    );
  }

  if (entry.action === "attribute_definition.delete") {
    return <>{String(m.valuesPurged ?? 0)} value(s) purged</>;
  }

  if (entry.action.startsWith("project_instance.alias")) {
    return <code className="font-mono text-xs">{str(m.aliasName) ?? " - "}</code>;
  }

  return <span className="text-text-faint">-</span>;
}
