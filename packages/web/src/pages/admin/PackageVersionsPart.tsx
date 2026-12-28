import { useState } from "react";
import { OWN_REPOSITORY_LABELS, ownRepositoryKinds, type FixSourcesStatus, type OwnRepositoryKind, type PackageSourceState, type PackageSourceTest, type UpdatePackageRepository } from "@sbom/shared";
import { Button, FormError, FormRow, Modal, TextInput } from "../../components/ui.tsx";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format.ts";
import { useSetFixSources, useSetPackageRepository, useTestPackageSource } from "../../lib/mutations.ts";
import { Switch } from "./automatic-emails/parts.tsx";

const OWN = "Check versions in your own package repository";
const PUBLIC = "Check versions in the public registries";
const EXAMPLES: Record<OwnRepositoryKind, string> = {
  Maven: "https://repository.example.com/maven-all", npm: "https://repository.example.com/api/npm/npm-all", PyPI: "https://repository.example.com/api/pypi/pypi-all/simple",
  NuGet: "https://repository.example.com/api/nuget/v3/nuget-all/index.json", Packagist: "https://repository.example.com/api/composer/composer-all",
};

/** The last two sources of the card Fixes From Other Sources: whether a named version can be downloaded. */
export function PackageVersionsPart({ status }: { status: FixSourcesStatus }) {
  const save = useSetFixSources();
  const test = useTestPackageSource();
  const [editing, setEditing] = useState(false);
  const { versions } = status;
  const connected = versions.repositories.length > 0;
  const hosts = versions.publicHosts;
  return (
    <>
      <div className="space-y-1.5 border-t border-border-base p-4 pb-0">
        <p className="text-sm font-medium text-text-base">Whether a fixed version can be downloaded</p>
        <p className="text-xs text-text-muted">
          A version named as fixed is sometimes not released yet, or only sold. These two sources know which versions exist. A version known to be missing is no longer
          recommended: the next one known to have the fix is named instead, or the finding stops counting as "Can be fixed now". Only both together give the full
          answer. An error or an unknown package changes nothing.
        </p>
      </div>

      <div className="space-y-2 p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0 space-y-1.5">
            <p className="text-sm font-medium text-text-base">{OWN}</p>
            <p className="text-xs text-text-muted">
              Artifactory, Nexus and others. Nothing leaves your network. It also knows versions you have bought, but not whether a version is public.
            </p>
          </div>
          <Switch on={status.ownVersions} onChange={(ownVersions) => save.mutate({ ownVersions })} disabled={save.isPending || (!connected && !status.ownVersions)} label={OWN} />
        </div>
        {connected ? (
          <ul className="space-y-0.5 text-xs text-text-muted">
            {versions.repositories.map((r) => (
              <li key={r.kind} className="[overflow-wrap:anywhere]">
                <span className="font-medium text-text-base">{OWN_REPOSITORY_LABELS[r.kind]}</span> {r.url}
                {r.tokenConfigured ? ", with a token" : ""}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-xs text-text-muted">No repository is connected yet. Connect one first, then switch this on.</p>
        )}
        {status.ownVersions ? <State state={versions.own} /> : null}
        <Button onClick={() => setEditing(true)}>{connected ? "Edit the connection" : "Connect a repository"}</Button>
      </div>

      <div className="space-y-2 border-t border-border-base p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0 space-y-1.5">
            <p className="text-sm font-medium text-text-base">{PUBLIC}</p>
            <p className="text-xs text-warn">This tells the public source which packages you use.</p>
            <p className="text-xs text-text-muted">
              Only names of packages that a public advisory is about are sent, never versions, projects or your own packages. Asked are {hosts.slice(0, -1).join(", ")}
              {hosts.length > 1 ? " and " : ""}{hosts[hosts.length - 1]}, one package after the other: about two hours for the first 5,000, then once a week.
            </p>
          </div>
          <Switch on={status.publicVersions} onChange={(publicVersions) => save.mutate({ publicVersions })} disabled={save.isPending} label={PUBLIC} />
        </div>
        {status.publicVersions ? <State state={versions.public} /> : null}
        <Button onClick={() => test.mutate({ source: "public" })} disabled={test.isPending}>{test.isPending ? "Testing" : "Test the connection"}</Button>
        <Results test={test.data} />
        <FormError error={save.error ?? test.error} />
      </div>
      {editing ? <RepositoryDialog status={status} onClose={() => setEditing(false)} /> : null}
    </>
  );
}

function State({ state: s }: { state: PackageSourceState }) {
  const counts = [
    `${formatNumber(s.read)} read`,
    s.waiting > 0 ? `${formatNumber(s.waiting)} not asked yet` : null,
    s.unknown > 0 ? `${formatNumber(s.unknown)} not known there` : null,
    s.failed > 0 ? `${formatNumber(s.failed)} with an error` : null,
  ].filter(Boolean);
  return (
    <div className="space-y-1 text-xs text-text-muted" role="status">
      {s.packages === 0 ? (
        <p>No package has a fix to check yet. New ones are looked for every ten minutes.</p>
      ) : (
        <p>
          {formatNumber(s.packages)} {s.packages === 1 ? "package has" : "packages have"} a fix to check: {counts.join(", ")}.
          {s.lastReadAt ? <> Last list read <span title={formatDateTime(s.lastReadAt)}>{formatRelative(s.lastReadAt)}</span>.</> : null}
          {s.asking ? " Asking now." : s.nextAt && new Date(s.nextAt).getTime() > Date.now() ? ` Next: ${formatDateTime(s.nextAt)}.` : ""}
        </p>
      )}
      {s.lastError ? <p className="break-words text-warn">Last error, <span title={formatDateTime(s.lastError.at)}>{formatRelative(s.lastError.at)}</span>: {s.lastError.message}</p> : null}
    </div>
  );
}

function Results({ test }: { test: PackageSourceTest | undefined }) {
  if (!test) return null;
  return (
    <ul className="space-y-0.5 text-xs" role="status">
      {test.results.map((r) => <li key={r.host} className={`[overflow-wrap:anywhere] ${r.ok ? "text-text-muted" : "text-warn"}`}><span className="font-medium">{r.host}</span>: {r.message}</li>)}
    </ul>
  );
}

interface Draft {
  url: string;
  user: string;
  token: string;
}

function RepositoryDialog({ status, onClose }: { status: FixSourcesStatus; onClose: () => void }) {
  const save = useSetPackageRepository();
  const { repositories, caCertificate } = status.versions;
  const of = (kind: OwnRepositoryKind) => repositories.find((r) => r.kind === kind);
  const [drafts, setDrafts] = useState(() => Object.fromEntries(ownRepositoryKinds.map((k) => [k, { url: of(k)?.url ?? "", user: of(k)?.user ?? "", token: "" }])) as Record<OwnRepositoryKind, Draft>);
  const [removed, setRemoved] = useState<ReadonlySet<OwnRepositoryKind>>(new Set());
  const [certificate, setCertificate] = useState(caCertificate ?? "");
  /** Left out: the stored one stays. Null: removed. */
  const token = (kind: OwnRepositoryKind) => (drafts[kind].token !== "" ? { token: drafts[kind].token } : removed.has(kind) ? { token: null } : {});
  const submit = () => {
    const changed: NonNullable<UpdatePackageRepository["repositories"]> = {};
    for (const kind of ownRepositoryKinds) {
      const { url, user } = drafts[kind];
      const old = of(kind);
      if (url.trim() === "") {
        if (old) changed[kind] = null;
      } else changed[kind] = { url, user: user.trim() || null, ...token(kind) };
    }
    save.mutate({ caCertificate: certificate.trim() || null, repositories: changed }, { onSuccess: onClose });
  };
  return (
    <Modal open wide onClose={onClose} title="Your Package Repository" footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" onClick={submit} disabled={save.isPending}>Save</Button></>}>
      <div className="space-y-5">
        <p className="text-xs text-text-muted">
          The addresses your build tools use, one for each kind of package. Leave out what you do not have. A read-only token is enough. It is stored encrypted, never
          shown again, and sent to its own server only.
        </p>
        {ownRepositoryKinds.map((kind) => (
          <RepositoryFields
            key={kind} kind={kind} draft={drafts[kind]} stored={of(kind)?.tokenConfigured === true && !removed.has(kind)} token={token(kind)} certificate={certificate.trim() || null}
            onChange={(d) => setDrafts((all) => ({ ...all, [kind]: d }))}
            onRemoveToken={() => setRemoved((r) => new Set([...r, kind]))}
          />
        ))}
        <FormRow label="CA certificate (optional)" htmlFor="package-repository-ca" hint="Only when the certificate of the repository is signed by your own authority. PEM text.">
          <textarea
            id="package-repository-ca" rows={3} value={certificate} onChange={(e) => setCertificate(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----"
            className="w-full rounded-md border border-border-strong bg-surface px-2.5 py-1.5 font-mono text-xs text-text-base placeholder:text-text-faint"
          />
        </FormRow>
        <FormError error={save.error} />
      </div>
    </Modal>
  );
}

function RepositoryFields({ kind, draft, stored, token, certificate, onChange, onRemoveToken }: {
  kind: OwnRepositoryKind;
  draft: Draft;
  /** A token is stored, and stays. */
  stored: boolean;
  token: { token?: string | null };
  certificate: string | null;
  onChange: (d: Draft) => void;
  onRemoveToken: () => void;
}) {
  const test = useTestPackageSource();
  const id = `repository-${kind}`;
  return (
    <fieldset className="space-y-2 border-t border-border-base pt-3">
      <legend className="float-left w-full text-sm font-medium text-text-base">{OWN_REPOSITORY_LABELS[kind]}</legend>
      <div className="clear-both grid gap-2 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)]">
        <FormRow label="Address" htmlFor={`${id}-url`}>
          <TextInput id={`${id}-url`} value={draft.url} onChange={(url) => onChange({ ...draft, url })} placeholder={EXAMPLES[kind]} autoComplete="off" />
        </FormRow>
        <FormRow label="User (optional)" htmlFor={`${id}-user`}>
          <TextInput id={`${id}-user`} value={draft.user} onChange={(user) => onChange({ ...draft, user })} autoComplete="off" />
        </FormRow>
        <FormRow label="Token (optional)" htmlFor={`${id}-token`}>
          <TextInput id={`${id}-token`} type="password" value={draft.token} onChange={(t) => onChange({ ...draft, token: t })} placeholder={stored ? "Stored" : ""} autoComplete="new-password" />
        </FormRow>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={() => test.mutate({ source: "own", kind, url: draft.url, user: draft.user.trim() || null, ...token, caCertificate: certificate })} disabled={test.isPending || draft.url.trim() === ""}>
          {test.isPending ? "Testing" : "Test the connection"}
        </Button>
        {stored ? <Button variant="ghost" onClick={onRemoveToken}>Remove the token</Button> : null}
      </div>
      <Results test={test.data} />
      <FormError error={test.error} />
    </fieldset>
  );
}
