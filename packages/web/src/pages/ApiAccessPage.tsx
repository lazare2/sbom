import { useEffect, useState } from "react";
import { useLocation } from "react-router";
import { API_TOKEN_SECRET_PREFIX, type ApiTokenSummary } from "@sbom/shared";
import { useApiAccess, useApiTokens } from "../lib/queries.ts";
import { useAuth } from "../auth/AuthProvider.tsx";
import { PipelineTokens } from "./admin/AdminTokensPage.tsx";

import { ExportTableButton, exportDate, type ExportColumn } from "../components/ExportTable.tsx";
import { useCreateApiToken, useDeleteApiToken, useRenameApiToken, useRevokeApiToken } from "../lib/mutations.ts";
import { formatDate, formatRelative } from "../lib/format.ts";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Modal,
  Mono,
  PageHeader,
  SecretReveal,
  Select,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
  Tr,
} from "../components/ui.tsx";

/**
 * The API, for people who would rather not use the web app.
 *
 * There is no second API: every screen in this platform is drawn by calling the endpoints
 * documented here, so a token opens the surface the UI already uses rather than a new one. That
 * is worth saying on the page, because the first question a developer asks is "what can I get
 * at", and the honest answer is "whatever you can see".
 *
 * Reachable by every signed-in account, not just administrators. Self-service is the point -
 * a queue behind an administrator is how four engineers end up sharing one credential.
 */
export function ApiAccessPage() {
  const access = useApiAccess();
  const tokens = useApiTokens();
  const { isAdmin } = useAuth();
  const { hash } = useLocation();
  const ready = Boolean(access.data);

  // The old Admin -> CI tokens address lands here with #pipeline-tokens; take the reader there.
  useEffect(() => {
    if (ready && hash === "#pipeline-tokens") document.getElementById("pipeline-tokens")?.scrollIntoView();
  }, [ready, hash]);

  return (
    <div className="space-y-4">
      <PageHeader
        title="API Tokens"
        subtitle="Two kinds of token: your own, for scripts, and pipeline tokens, for CI uploading builds."
      />

      {access.isLoading ? (
        <LoadingBlock label="Loading API details" />
      ) : access.error ? (
        <ErrorBanner error={access.error} onRetry={() => void access.refetch()} />
      ) : access.data ? (
        <>
          <TokenSection
            title="My Tokens"
            use="a script of yours reads data, or changes it. A token acts as you: it reaches what your account reaches, and stops when your access does."
          >
            <EndpointCard
              baseUrl={access.data.baseUrl}
              specPath={access.data.specPath}
              docsPath={access.data.docsPath}
            />
            <TokenCard tokens={tokens} maxDays={access.data.maxExpiryDays} />
          </TokenSection>
          <div id="pipeline-tokens">
            {isAdmin ? (
              <PipelineTokens baseUrl={access.data.baseUrl} />
            ) : (
              <p className="text-xs text-text-faint">
                Pipelines upload builds with a pipeline token, which an administrator makes.
              </p>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}

/** A heading with the one line that says when this kind of token is the right one. */
function TokenSection({ title, use, children }: { title: string; use: string; children: React.ReactNode }) {
  return (
    <section className="space-y-3">
      <div>
        <h2 className="text-base font-semibold text-text-base">{title}</h2>
        <p className="text-sm text-text-muted">
          <strong className="text-text-base">Use this when</strong> {use}
        </p>
      </div>
      {children}
    </section>
  );
}

/** Where the API is, and a request that works as written. */
function EndpointCard({
  baseUrl,
  specPath,
  docsPath,
}: {
  baseUrl: string;
  specPath: string;
  docsPath: string;
}) {
  return (
    <Card>
      <CardHeader
        title="Where The API Is"
        subtitle="Every response is JSON. Authentication is a bearer token on each request - there is no sign-in step and no cookie."
      />
      <div className="space-y-4 p-4 pt-0">
        <FormRow
          label="Base URL"
          hint="Taken from this deployment's configured public address, not from your browser - so it is the address a script on another machine should use."
        >
          <Mono>{baseUrl}</Mono>
        </FormRow>

        <FormRow label="A request that works" hint="Replace the token with one from below.">
          <pre className="overflow-x-auto rounded-md border border-border-base bg-bg-subtle p-3 text-[11px] leading-relaxed text-text-base">
{`curl -s -H "Authorization: Bearer ${API_TOKEN_SECRET_PREFIX}…" \\
  "${baseUrl}/projects?limit=5"`}
          </pre>
        </FormRow>

        <div className="flex flex-wrap gap-2 border-t border-border-base pt-3">
          {/*
            Plain links rather than router navigation: both are served by the API, not by this
            single-page app, so routing to them would leave the SPA trying to render a path it
            has no route for.
          */}
          <a
            href={docsPath}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center rounded-md border border-border-base px-3 py-1.5 text-sm font-medium text-text-base transition-colors hover:bg-neutral-subtle"
          >
            Browse the endpoints ↗
          </a>
          <a
            href={specPath}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center rounded-md border border-border-base px-3 py-1.5 text-sm text-text-muted transition-colors hover:bg-neutral-subtle"
          >
            OpenAPI document ↗
          </a>
        </div>

        <p className="text-xs text-text-faint">
          A token acts as you. It reaches exactly the environments, groups and projects your
          account reaches - resolved on every request, so a change to your access applies to your
          tokens immediately.
        </p>
      </div>
    </Card>
  );
}

/** Never the secret, which is not stored: only what the table shows about each token. */
export const API_TOKEN_EXPORT_COLUMNS: ExportColumn<ApiTokenSummary>[] = [
  { header: "Name", value: (t) => t.name, width: 28 },
  { header: "Access", value: (t) => (t.scope === "write" ? "Read and write" : "Read only"), width: 14 },
  { header: "Ends In", value: (t) => t.tokenSuffix, width: 10 },
  { header: "Status", value: (t) => (t.active ? "active" : (t.inactiveReason ?? "inactive")), width: 16 },
  { header: "Created", value: (t) => exportDate(t.createdAt), width: 18 },
  { header: "Expires", value: (t) => exportDate(t.expiresAt), width: 18 },
  { header: "Last Used", value: (t) => exportDate(t.lastUsedAt), width: 18 },
  { header: "Revoked", value: (t) => exportDate(t.revokedAt), width: 18 },
];

function TokenCard({
  tokens,
  maxDays,
}: {
  tokens: ReturnType<typeof useApiTokens>;
  maxDays: number;
}) {
  const create = useCreateApiToken();
  const revoke = useRevokeApiToken();
  const remove = useDeleteApiToken();

  const [name, setName] = useState("");
  const [scope, setScope] = useState<"read" | "write">("read");
  const [expiry, setExpiry] = useState("90");
  /** Shown once, immediately after minting. Never cached. */
  const [issued, setIssued] = useState<{ name: string; secret: string } | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [renaming, setRenaming] = useState<ApiTokenSummary | null>(null);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setActionError(null);
    try {
      const result = await create.mutateAsync({
        name: name.trim(),
        scope,
        expiresInDays: expiry === "never" ? null : Number(expiry),
      });
      setIssued({ name: result.token.name, secret: result.secret });
      setName("");
      setScope("read");
      setExpiry("90");
    } catch {
      // Rendered from the mutation's error state.
    }
  }

  const rows = tokens.data?.tokens ?? [];

  return (
    <Card>
      <CardHeader
        title="Your Tokens"
        subtitle="Shown once at creation and stored only as a hash - a lost token cannot be recovered, only replaced."
        actions={
          rows.length > 0 ? (
            <ExportTableButton title="API tokens" filename="api-tokens" rows={rows} columns={API_TOKEN_EXPORT_COLUMNS} />
          ) : undefined
        }
      />

      <div className="space-y-4 p-4 pt-0">
        {issued ? (
          <div className="space-y-2 rounded-md border border-ok bg-ok-subtle p-3">
            <SecretReveal
              label={`Token “${issued.name}”`}
              value={issued.secret}
              note="Copy it now. It is stored only as a hash and will never be shown again."
            />
            <Button size="sm" onClick={() => setIssued(null)}>
              Done
            </Button>
          </div>
        ) : null}

        <form onSubmit={submit} className="grid items-end gap-3 sm:grid-cols-[1fr_auto_auto_auto]">
          <FormRow label="What it is for" htmlFor="token-name">
            <TextInput
              id="token-name"
              value={name}
              onChange={setName}
              placeholder="reporting script"
            />
          </FormRow>

          <FormRow label="Access" htmlFor="token-scope">
            <Select
              id="token-scope"
              value={scope}
              onChange={(v) => setScope(v as "read" | "write")}
              options={[
                { value: "read", label: "Read only" },
                { value: "write", label: "Read and write" },
              ]}
            />
          </FormRow>

          <FormRow label="Expires" htmlFor="token-expiry">
            <Select
              id="token-expiry"
              value={expiry}
              onChange={setExpiry}
              options={[
                { value: "30", label: "30 days" },
                { value: "90", label: "90 days" },
                { value: "365", label: `${maxDays} days` },
                { value: "never", label: "Never" },
              ]}
            />
          </FormRow>

          <Button type="submit" variant="primary" disabled={!name.trim() || create.isPending}>
            {create.isPending ? "Creating…" : "Create token"}
          </Button>
        </form>

        {/*
          Said at the point the choice is made, not in documentation nobody opens. A write
          token can do anything its owner can, which for an administrator is everything -
          and the common reason to want a token needs no write access at all.
        */}
        {scope === "write" ? (
          <p className="text-xs text-warn">
            A read-and-write token can change anything your account can change. If this is for
            pulling data out, read-only is enough.
          </p>
        ) : null}
        {expiry === "never" ? (
          <p className="text-xs text-warn">
            A token that never expires outlives the script it was made for. Prefer a date unless
            nothing can rotate it.
          </p>
        ) : null}

        <FormError error={create.error} />
        <FormError error={actionError} />

        {tokens.isLoading ? (
          <LoadingBlock label="Loading tokens" />
        ) : tokens.error ? (
          <ErrorBanner error={tokens.error} onRetry={() => void tokens.refetch()} />
        ) : rows.length === 0 ? (
          <p className="text-xs text-text-faint">
            You have no tokens yet. Create one above to call the API from a script.
          </p>
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <Tr>
                  <Th>Name</Th>
                  <Th>Access</Th>
                  <Th>Token</Th>
                  <Th>Last Used</Th>
                  <Th>Expires</Th>
                  <Th />
                </Tr>
              </thead>
              <tbody>
                {rows.map((token) => (
                  <TokenRow
                    key={token.id}
                    token={token}
                    busy={revoke.isPending || remove.isPending}
                    onRename={() => setRenaming(token)}
                    onRevoke={() => {
                      setActionError(null);
                      revoke.mutate(token.id, { onError: (err) => setActionError(err) });
                    }}
                    onDelete={() => {
                      // Confirmed in the browser rather than a dialog: it is the caller's own
                      // token, and the one thing worth saying is that it cannot be undone.
                      const live = token.revokedAt === null;
                      if (
                        !window.confirm(
                          live
                            ? `Delete "${token.name}"? It stops working immediately and cannot be restored.`
                            : `Delete "${token.name}"? The name becomes free to use again.`,
                        )
                      ) {
                        return;
                      }
                      setActionError(null);
                      remove.mutate(token.id, { onError: (err) => setActionError(err) });
                    }}
                  />
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </div>
      {renaming ? <RenameTokenModal token={renaming} onClose={() => setRenaming(null)} /> : null}
    </Card>
  );
}

/** Renames one of your own tokens. The secret stays, so the scripts using it keep working. */
function RenameTokenModal({ token, onClose }: { token: ApiTokenSummary; onClose: () => void }) {
  const rename = useRenameApiToken();
  const [name, setName] = useState(token.name);
  const changed = name.trim() !== "" && name.trim() !== token.name;
  const save = () => rename.mutate({ id: token.id, name: name.trim() }, { onSuccess: onClose });
  return (
    <Modal
      open
      onClose={onClose}
      title={`Rename Token ${token.name}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!changed || rename.isPending} onClick={save}>
            {rename.isPending ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <FormRow label="Name" htmlFor="token-rename" hint="The token itself stays the same, so scripts using it keep working.">
          <TextInput id="token-rename" value={name} onChange={setName} autoFocus />
        </FormRow>
        <FormError error={rename.error} />
      </div>
    </Modal>
  );
}

const INACTIVE_REASON: Record<string, string> = {
  revoked: "Revoked",
  expired: "Expired",
  account_inactive: "Account disabled",
};

function TokenRow({
  token,
  busy,
  onRename,
  onRevoke,
  onDelete,
}: {
  token: ApiTokenSummary;
  busy: boolean;
  onRename: () => void;
  onRevoke: () => void;
  onDelete: () => void;
}) {
  return (
    <Tr>
      <Td>
        <span className="font-medium text-text-base">{token.name}</span>
        {!token.active ? (
          <>
            {" "}
            <Badge tone="neutral">{INACTIVE_REASON[token.inactiveReason ?? ""] ?? "Inactive"}</Badge>
          </>
        ) : null}
      </Td>
      <Td>
        <Badge tone={token.scope === "write" ? "warn" : "neutral"}>
          {token.scope === "write" ? "read + write" : "read only"}
        </Badge>
      </Td>
      {/* The last four characters are all that is kept of the plaintext, and they exist purely
          so two tokens can be told apart in this list. */}
      <Td>
        <Mono>…{token.tokenSuffix}</Mono>
      </Td>
      <Td title={token.lastUsedAt ?? ""}>
        {/*
          "Never" is the useful answer here, not a dash: it is what makes an abandoned token
          safe to revoke, which is the question that otherwise stops anybody tidying up.
        */}
        {token.lastUsedAt === null ? (
          <span className="text-text-faint">Never used</span>
        ) : (
          formatRelative(token.lastUsedAt)
        )}
      </Td>
      <Td title={token.expiresAt ?? ""}>
        {token.expiresAt === null ? (
          <span className="text-warn">Never</span>
        ) : (
          formatDate(token.expiresAt)
        )}
      </Td>
      <Td align="right">
        <div className="flex justify-end gap-1.5">
          <Button size="sm" variant="ghost" disabled={busy} onClick={onRename}>
            Rename
          </Button>
          {token.revokedAt === null ? (
            <Button size="sm" variant="ghost" disabled={busy} onClick={onRevoke}>
              Revoke
            </Button>
          ) : null}
          {/* Revoking keeps the row, and with it the name; deleting frees the name. */}
          <Button size="sm" variant="ghost" disabled={busy} onClick={onDelete}>
            Delete
          </Button>
        </div>
      </Td>
    </Tr>
  );
}
