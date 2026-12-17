import { ExportTableButton, exportDate } from "../../components/ExportTable.tsx";
import { useState } from "react";
import type { IngestTokenSummary } from "@sbom/shared";
import { useClientSort } from "../../lib/useSort.ts";
import { formatDate, formatRelative } from "../../lib/format.ts";
import {
  useCreateIngestToken,
  useDeleteIngestToken,
  useRevokeIngestToken,
  useUpdateIngestToken,
} from "../../lib/mutations.ts";
import { useIngestTokens } from "../../lib/queries.ts";
import { useEnvironment } from "../../environments/EnvironmentProvider.tsx";

const ANY_ENVIRONMENT = "__any__";

/** Where a token's uploads go, as the table and the export say it. */
function tokenEnvironment(t: IngestTokenSummary): { label: string; hint: string; unbound: boolean } {
  if (t.environmentName) {
    return { label: t.environmentName, hint: `Every upload with this token goes to ${t.environmentName}.`, unbound: false };
  }
  if (t.source === "env") {
    return {
      label: "Any environment",
      hint: "Set in INGEST_TOKENS, so it cannot be tied to one here. Every upload must name its environment with an `environment` field.",
      unbound: true,
    };
  }
  return { label: "Any environment", hint: "Every upload must name its environment with an `environment` field.", unbound: true };
}
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Modal,
  SecretReveal,
  Select,
  Textarea,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../../components/ui.tsx";

/**
 * CI credentials for the ingest endpoint.
 *
 * These attest "a trusted CI system is calling", not which project is being
 * reported - the project comes entirely from the `app_name` form field.
 * Separate named tokens exist so Jenkins and GitLab can be rotated and revoked
 * independently rather than sharing one secret nobody dares change.
 */
/**
 * Sortable columns of the token table.
 *
 * Client-side: the endpoint returns every token in one response - there are a handful, one
 * per pipeline - so there is no page for a server sort to reorder.
 */
const TOKEN_COLUMNS = {
  name: "text",
  description: "text",
  source: "text",
  status: "text",
  lastUsedAt: "date",
  createdAt: "date",
} as const;

/**
 * Pipeline tokens: the credentials CI uploads builds with. A section of the API Tokens page
 * (shown to administrators), beside the personal tokens, so both kinds of token are in one place.
 */
export function PipelineTokens({ baseUrl }: { baseUrl: string }) {
  const tokens = useIngestTokens();
  const revoke = useRevokeIngestToken();
  const remove = useDeleteIngestToken();
  const [createOpen, setCreateOpen] = useState(false);
  /** The token awaiting confirmation of deletion, held whole so the dialog can name it. */
  const [deleteTarget, setDeleteTarget] = useState<IngestTokenSummary | null>(null);
  /** The token whose description or environment is being changed. */
  const [editTarget, setEditTarget] = useState<IngestTokenSummary | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const sort = useClientSort(
    tokens.data,
    TOKEN_COLUMNS,
    { sortBy: "name" },
    (token, field) => {
      switch (field) {
        case "description":
          return token.description;
        case "source":
          return token.source;
        // Sorts on the word the cell shows, so the order matches what is on screen rather
        // than the boolean behind it.
        case "status":
          return token.isActive ? "active" : "revoked";
        case "lastUsedAt":
          return token.lastUsedAt;
        case "createdAt":
          return token.createdAt;
        case "name":
        default:
          return token.name;
      }
    },
    // Names are not unique across sources, so the suffix is what makes this total.
    (token) => `${token.name}:${token.tokenSuffix}`,
  );

  async function handleRevoke(token: IngestTokenSummary) {
    if (!token.id) return;
    setActionError(null);
    try {
      await revoke.mutateAsync(token.id);
    } catch (err) {
      setActionError(err);
    }
  }

  return (
    <>
      <Card>
        <CardHeader
          title="Pipeline Tokens"
          subtitle="Store one in the Jenkins credentials store or a GitLab group-level CI/CD variable. Tokens set in the server's INGEST_TOKENS setting are listed too."
          actions={
            <>
              <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                New token
              </Button>
              <ExportTableButton
                title="Pipeline tokens"
                filename="pipeline-tokens"
                rows={sort.rows}
                columns={[
                  { header: "Name", value: (t) => t.name, width: 28 },
                  { header: "Description", value: (t) => t.description ?? "", width: 48 },
                  { header: "Ends In", value: (t) => t.tokenSuffix, width: 10 },
                  { header: "Environment", value: (t) => tokenEnvironment(t).label, width: 20 },
                  { header: "Defined In", value: (t) => (t.source === "env" ? "Environment" : "Database"), width: 12 },
                  { header: "Status", value: (t) => (t.isActive ? "active" : "revoked"), width: 10 },
                  { header: "Created", value: (t) => exportDate(t.createdAt), width: 18 },
                  { header: "Last Used", value: (t) => exportDate(t.lastUsedAt), width: 18 },
                  { header: "Revoked", value: (t) => exportDate(t.revokedAt), width: 18 },
                ]}
              />
            </>
          }
        />

        <div className="space-y-2 px-4 pt-3">
          <p className="text-sm text-text-base">
            <strong>Use this when</strong> a CI pipeline uploads a build's SBOM. It can only upload: it
            reads nothing and belongs to no person, so it keeps working when people leave.
          </p>
          <pre className="overflow-x-auto rounded-md border border-border-base bg-bg-subtle p-3 text-[11px] leading-relaxed text-text-base">
{`curl -s -H "Authorization: Bearer $SBOM_INGEST_TOKEN" \\
  -F sbom=@sbom.cdx.json -F app_name=payments-api -F environment=production \\
  "${baseUrl}/scans"`}
          </pre>
        </div>

        {actionError ? (
          <div className="px-4 pt-3">
            <FormError error={actionError} />
          </div>
        ) : null}

        {tokens.isLoading ? (
          <LoadingBlock label="Loading tokens" />
        ) : tokens.error ? (
          <div className="p-4">
            <ErrorBanner error={tokens.error} onRetry={() => void tokens.refetch()} />
          </div>
        ) : !tokens.data || tokens.data.length === 0 ? (
          <EmptyState
            title="No pipeline tokens"
            hint="Without one, no pipeline can submit an SBOM. Create a token, or set INGEST_TOKENS in the environment."
          />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th onSort={() => sort.toggle("name")} sorted={sort.stateOf("name")}>
                    Name
                  </Th>
                  <Th wide onSort={() => sort.toggle("description")} sorted={sort.stateOf("description")}>
                    Description
                  </Th>
                  {/* The visible suffix is four characters of random hex; ordering it is noise. */}
                  <Th>Token</Th>
                  <Th>Environment</Th>
                  <Th onSort={() => sort.toggle("source")} sorted={sort.stateOf("source")}>
                    Source
                  </Th>
                  <Th onSort={() => sort.toggle("status")} sorted={sort.stateOf("status")}>
                    Status
                  </Th>
                  <Th onSort={() => sort.toggle("lastUsedAt")} sorted={sort.stateOf("lastUsedAt")}>
                    Last Used
                  </Th>
                  <Th onSort={() => sort.toggle("createdAt")} sorted={sort.stateOf("createdAt")}>
                    Created
                  </Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {sort.rows.map((token) => (
                  <Tr key={token.id ?? `env-${token.name}`}>
                    <Td className="font-medium text-text-base">{token.name}</Td>
                    <Td title={token.description ?? undefined}>
                      {token.description ? (
                        <span className="text-text-muted">{token.description}</span>
                      ) : (
                        <span className="text-text-faint">–</span>
                      )}
                    </Td>
                    <Td>
                      <code className="font-mono text-xs text-text-muted">…{token.tokenSuffix}</code>
                    </Td>
                    <Td title={tokenEnvironment(token).hint}>
                      {tokenEnvironment(token).unbound ? (
                        <Badge tone="warn">{tokenEnvironment(token).label}</Badge>
                      ) : token.environmentName ? (
                        <Badge tone="info">{tokenEnvironment(token).label}</Badge>
                      ) : (
                        <span className="text-xs text-text-muted">{tokenEnvironment(token).label}</span>
                      )}
                    </Td>
                    <Td>
                      {token.source === "env" ? (
                        <Badge
                          tone="info"
                          title="Configured through the INGEST_TOKENS environment variable. Change it where the deployment is configured, not here."
                        >
                          environment
                        </Badge>
                      ) : (
                        <Badge tone="neutral">database</Badge>
                      )}
                    </Td>
                    <Td>
                      {token.isActive ? <Badge tone="ok">Active</Badge> : <Badge tone="danger">Revoked</Badge>}
                    </Td>
                    <Td title={token.lastUsedAt ?? ""}>
                      {token.source === "env" ? (
                        <span className="text-text-faint" title="Usage is only tracked for database tokens">
                          not tracked
                        </span>
                      ) : (
                        formatRelative(token.lastUsedAt)
                      )}
                    </Td>
                    <Td>{token.createdAt ? formatDate(token.createdAt) : " - "}</Td>
                    <Td align="right">
                      <div className="flex min-h-[25px] items-center justify-end gap-1.5">
                        {token.source === "db" ? (
                          <Button
                            size="sm"
                            onClick={() => {
                              setActionError(null);
                              setEditTarget(token);
                            }}
                          >
                            Edit
                          </Button>
                        ) : null}
                        {token.source === "db" && token.isActive ? (
                          <Button size="sm" variant="ghost" onClick={() => void handleRevoke(token)} disabled={revoke.isPending}>
                            Revoke
                          </Button>
                        ) : null}
                        {/*
                          Offered on every database token, revoked or not. Revoking keeps the
                          row and its name; deleting is how a name such as "jenkins" is freed
                          to be used again for the replacement.
                        */}
                        {token.source === "db" ? (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              remove.reset();
                              setDeleteTarget(token);
                            }}
                          >
                            Delete
                          </Button>
                        ) : null}
                      </div>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <CreateTokenModal open={createOpen} onClose={() => setCreateOpen(false)} />
      <TokenEditModal token={editTarget} onClose={() => setEditTarget(null)} />

      <Modal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        title="Delete pipeline token"
        footer={
          <>
            <Button onClick={() => setDeleteTarget(null)} disabled={remove.isPending}>
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={remove.isPending}
              onClick={() => {
                if (!deleteTarget?.id) return;
                remove.mutate(deleteTarget.id, { onSuccess: () => setDeleteTarget(null) });
              }}
            >
              {remove.isPending ? "Deleting…" : "Delete token"}
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-sm text-text-muted">
          <FormError error={remove.error} />
          <p>
            Deletes <strong className="text-text-base">{deleteTarget?.name}</strong> permanently, so
            the name can be used for a new token.
          </p>
          {deleteTarget?.isActive ? (
            <p className="text-warn">
              This token is still active. Any pipeline using it will be refused from its next
              upload.
            </p>
          ) : null}
          <p>
            Builds it already submitted keep showing its name. The deletion is recorded in the audit
            log.
          </p>
        </div>
      </Modal>
    </>
  );
}

/**
 * Renames a token, or changes its description or which environment it uploads to. The secret
 * stays the same, so CI needs no change unless the new environment refuses what the pipeline
 * sends - which the window says before saving.
 */
function TokenEditModal({ token, onClose }: { token: IngestTokenSummary | null; onClose: () => void }) {
  const save = useUpdateIngestToken();
  const { environments } = useEnvironment();
  const [choice, setChoice] = useState<string | null>(null);
  const [descriptionEdit, setDescriptionEdit] = useState<string | null>(null);
  const [nameEdit, setNameEdit] = useState<string | null>(null);
  const name = nameEdit ?? token?.name ?? "";
  const nameChanged = name.trim() !== "" && name.trim() !== (token?.name ?? "");
  const current = token?.environmentId ?? ANY_ENVIRONMENT;
  const value = choice ?? current;
  const target = environments.find((e) => e.id === value);
  const was = token?.environmentName ?? "any environment";
  const description = descriptionEdit ?? token?.description ?? "";
  const descriptionChanged = description.trim() !== (token?.description ?? "");
  const environmentChanged = value !== current;

  function close() {
    setChoice(null);
    setDescriptionEdit(null);
    setNameEdit(null);
    save.reset();
    onClose();
  }

  return (
    <Modal
      open={token !== null}
      onClose={close}
      title={`Edit Token ${token?.name ?? ""}`}
      footer={
        <>
          <Button onClick={close} disabled={save.isPending}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={(!environmentChanged && !descriptionChanged && !nameChanged) || save.isPending}
            onClick={() => {
              if (!token?.id) return;
              save.mutate(
                {
                  id: token.id,
                  ...(nameChanged ? { name: name.trim() } : {}),
                  ...(environmentChanged ? { environmentId: value === ANY_ENVIRONMENT ? null : value } : {}),
                  ...(descriptionChanged ? { description: description.trim() || null } : {}),
                },
                { onSuccess: close },
              );
            }}
          >
            {save.isPending ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <FormError error={save.error} />
        <FormRow
          label="Name"
          htmlFor="token-edit-name"
          hint="Letters, digits, dot, dash and underscore. Builds already uploaded keep the name they came with."
        >
          <TextInput id="token-edit-name" value={name} onChange={setNameEdit} ariaLabel="Name" />
        </FormRow>
        <FormRow label="Description" htmlFor="token-edit-description" hint="What the token is for, such as which pipeline or team uses it.">
          <Textarea id="token-edit-description" value={description} onChange={setDescriptionEdit} rows={2} />
        </FormRow>
        <p className="text-sm text-text-muted">
          <strong className="text-text-base">{token?.name}</strong> uploads to{" "}
          <strong className="text-text-base">{was}</strong> now. The token itself stays the same, so nothing in CI
          needs to be replaced. The change applies from its next upload.
        </p>
        <FormRow label="Environment">
          <Select
            ariaLabel="Environment"
            value={value}
            onChange={setChoice}
            options={[
              ...environments.map((e) => ({ value: e.id, label: e.name })),
              { value: ANY_ENVIRONMENT, label: "Any environment (upload names it)" },
            ]}
          />
        </FormRow>
        {environmentChanged ? (
          <div className="rounded-md border border-warn bg-warn-subtle px-3 py-2 text-xs text-warn">
            {value === ANY_ENVIRONMENT ? (
              <>
                Uploads with this token that do not send <code className="font-mono">environment=</code> will be
                refused (400) until the pipeline names one. A leaked token could then write to every environment.
              </>
            ) : (
              <>
                Uploads that send no environment will go to <strong>{target?.name}</strong>. Uploads that name a
                different environment will be refused (403).
              </>
            )}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

function CreateTokenModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const createToken = useCreateIngestToken();
  const { environments, current } = useEnvironment();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [envChoice, setEnvChoice] = useState<string | null>(null);
  const environmentId = envChoice ?? current.id;
  const [issuedAny, setIssuedAny] = useState(false);
  const [issued, setIssued] = useState<{ name: string; token: string } | null>(null);

  function close() {
    setName("");
    setDescription("");
    setEnvChoice(null);
    setIssued(null);
    createToken.reset();
    onClose();
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try {
      const result = await createToken.mutateAsync({
        name,
        environmentId: environmentId === ANY_ENVIRONMENT ? null : environmentId,
        description: description.trim() || null,
      });
      setIssuedAny(environmentId === ANY_ENVIRONMENT);
      setIssued({ name: result.token.name, token: result.plaintext });
    } catch {
      // Rendered from the mutation error state.
    }
  }

  return (
    <Modal
      open={open}
      onClose={close}
      title={issued ? "Token created" : "New pipeline token"}
      footer={
        issued ? (
          <Button variant="primary" onClick={close}>
            Done
          </Button>
        ) : (
          <>
            <Button onClick={close} disabled={createToken.isPending}>
              Cancel
            </Button>
            <Button
              variant="primary"
              type="submit"
              form="token-form"
              disabled={!name.trim() || createToken.isPending}
            >
              {createToken.isPending ? "Creating…" : "Create token"}
            </Button>
          </>
        )
      }
    >
      {issued ? (
        <div className="space-y-3">
          <SecretReveal
            label={`Token for ${issued.name}`}
            value={issued.token}
            note="Shown once - only its hash is stored. Copy it into your CI credential store now."
          />
          <div>
            <p className="mb-1 text-xs font-medium text-text-muted">Example pipeline step</p>
            <pre className="overflow-x-auto rounded-md border border-border-base bg-bg-subtle p-3 font-mono text-[11px] leading-relaxed text-text-muted">
{`syft "$IMAGE" -o cyclonedx-json > sbom.json

curl -f -X POST "$SBOM_URL/api/v1/scans" \\
  -H "Authorization: Bearer $SBOM_TOKEN" \\
  -F "sbom=@sbom.json" \\
  -F "app_name=$CI_PROJECT_NAME" \\
  -F "commit_sha=$CI_COMMIT_SHA" \\
  -F "build_number=$CI_PIPELINE_IID" \\
  -F "branch=$CI_COMMIT_REF_NAME" \\
  -F "image_ref=$IMAGE"${issuedAny ? ` \\
  -F "environment=<test|preprod|prod>"` : ""}`}
            </pre>
            <p className="mt-1 text-xs text-text-faint">
              <code className="font-mono">curl -f</code> makes the step fail on any non-2xx, which is the
              behaviour the API's status codes are designed around.
            </p>
          </div>
        </div>
      ) : (
        <form id="token-form" onSubmit={submit} className="space-y-3" noValidate>
          <FormError error={createToken.error} />
          <FormRow
            label="Name"
            htmlFor="token-name"
            hint="Identifies the CI system. Recorded on every scan it submits, so keep it recognisable - e.g. jenkins-prod."
          >
            <TextInput id="token-name" value={name} onChange={setName} placeholder="jenkins" autoFocus required />
          </FormRow>
          <FormRow
            label="Description (optional)"
            htmlFor="token-description"
            hint="What the token is for, such as which pipeline or team uses it."
          >
            <Textarea id="token-description" value={description} onChange={setDescription} rows={2} />
          </FormRow>
          <FormRow
            label="Environment"
            hint={
              environmentId === ANY_ENVIRONMENT
                ? "Uploads must each name their environment with an environment field, or they are refused. A leaked token can write to every environment."
                : "Every upload with this token goes here. The pipeline does not need to name an environment."
            }
          >
            <Select
              ariaLabel="Environment"
              value={environmentId}
              onChange={setEnvChoice}
              options={[
                ...environments.map((e) => ({ value: e.id, label: e.name })),
                { value: ANY_ENVIRONMENT, label: "Any environment (upload names it)" },
              ]}
            />
          </FormRow>
        </form>
      )}
    </Modal>
  );
}
